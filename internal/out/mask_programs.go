package out

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sgnd/komando/internal/policy"
)

// What some programs take as a secret or as a program of their own, where
// the word's text alone does not say so. A stored copy hides it (mask_script.go):
// komando reads the program's name from the words before (programBefore).

// programText are the options after which a program reads its next word
// as a program of its own language (python3 -c, mysql -e): the word is one
// value, and one that holds a secret-looking name is hidden whole, as a
// script, so a reader of the log can tell that statements were hidden.
var programText = map[string][]string{
	"python": {"-c"}, "perl": {"-e", "-E"}, "ruby": {"-e"}, "node": {"-e", "--eval", "-p", "--print"},
	"nodejs": {"-e", "--eval", "-p", "--print"}, "php": {"-r"}, "lua": {"-e"}, "osascript": {"-e"},
	"mysql": {"-e", "--execute"}, "mariadb": {"-e", "--execute"}, "psql": {"-c", "--command"},
	"mongo": {"--eval"}, "mongosh": {"--eval"}, "sqlite": {"-cmd"},
	// another shell's language: komando has no reader for it
	"powershell": {"-command", "-c"}, "pwsh": {"-command", "-c"}, "cmd": {"/c", "/k"},
}

// programSecrets are the short options whose value is a secret: the next
// word, or the rest of the same word (-pVALUE). glued only: the option
// takes its value only in the same word (mysql -p alone asks for it).
var programSecrets = map[string]struct {
	options string
	glued   bool
}{
	"mysql": {"p", true}, "mysqldump": {"p", true}, "mysqladmin": {"p", true}, "mysqlimport": {"p", true},
	"mysqlcheck": {"p", true}, "mysqlshow": {"p", true}, "mysqlpump": {"p", true}, "mariadb": {"p", true},
	"mariadb-dump": {"p", true}, "mariadb-admin": {"p", true},
	"sshpass": {"p", false}, "redis-cli": {"a", false}, "sqlcmd": {"P", false}, "bcp": {"P", false},
	"mongo": {"p", false}, "mongosh": {"p", false}, "mongodump": {"p", false}, "mongorestore": {"p", false},
	"mongoexport": {"p", false}, "mongoimport": {"p", false},
	"ldapsearch": {"w", false}, "ldapadd": {"w", false}, "ldapmodify": {"w", false}, "ldapdelete": {"w", false},
	"ldapwhoami": {"w", false}, "ldappasswd": {"ws", false},
}

// userPassword are the options of programs whose value is USER:PASSWORD
// (curl -u) or USER%PASSWORD (smbclient -U): what follows the first
// separator is the password.
var userPassword = map[string]struct {
	options []string
	sep     byte
}{
	"curl":      {[]string{"-u", "--user", "-U", "--proxy-user"}, ':'},
	"smbclient": {[]string{"-U", "--user"}, '%'},
}

// encodedOption is PowerShell's -EncodedCommand, which any unambiguous
// start names (-e, -ec, -enc ...): its value is a script in base64,
// which no reader of the log can read. It is always hidden.
func encodedOption(prog, w string) bool {
	if prog != "powershell" && prog != "pwsh" {
		return false
	}
	o := strings.ToLower(w)
	return o == "-ec" || len(o) >= 2 && strings.HasPrefix("-encodedcommand", o)
}

// programName is a word's program name as the tables above know it: the
// base name in lower case, without .exe and a version (python3.11 and
// /usr/bin/python3 are python, php8.2 is php).
func programName(w string) string {
	n := strings.ToLower(path.Base(strings.ReplaceAll(w, `\`, "/")))
	n = strings.TrimSuffix(n, ".exe")
	if t := strings.TrimRight(n, "0123456789."); t != "" && (programText[t] != nil || t == "python" || t == "php" || t == "lua") {
		return t
	}
	return n
}

// programBefore is the nearest of words that names a program the tables
// above know, as programName gives it, or "".
func programBefore(words []string) string {
	for i := len(words) - 1; i >= 0; i-- {
		n := programName(words[i])
		if programText[n] != nil || programSecrets[n].options != "" || userPassword[n].sep != 0 || positionalPrograms[n] {
			return n
		}
	}
	return ""
}

// positionalPrograms take a password as a plain word (positionalPassword).
var positionalPrograms = map[string]bool{"net": true, "htpasswd": true, "convertto-securestring": true, "redis-cli": true,
	"aws": true, "docker": true, "podman": true, "rabbitmqctl": true, "mysqladmin": true}

// readsText says that prog reads the word after option as a program of
// its own (programText).
func readsText(prog, option string) bool {
	windows := prog == "powershell" || prog == "pwsh" || prog == "cmd"
	for _, o := range programText[prog] {
		if o == option || windows && strings.EqualFold(o, option) {
			return true
		}
	}
	return false
}

// programValue is how a stored copy holds word w of a command whose
// program is prog (programBefore) and whose words before w are before:
// the value of a program's secret option hidden, the password of
// USER:PASSWORD hidden, a positional password (net user NAME PASSWORD,
// htpasswd -b FILE USER PASSWORD, ConvertTo-SecureString TEXT) hidden.
// ok is false when the program's rules say nothing about w.
func programValue(prog string, before []string, w string) (string, bool) {
	prev := ""
	if len(before) > 0 {
		prev = before[len(before)-1]
	}
	if s := programSecrets[prog]; s.options != "" {
		if !s.glued && len(prev) == 2 && prev[0] == '-' && strings.IndexByte(s.options, prev[1]) >= 0 && w != "" {
			return Hidden, true
		}
		if len(w) > 2 && w[0] == '-' && w[1] != '-' && strings.IndexByte(s.options, w[1]) >= 0 {
			return w[:2] + Hidden, true
		}
	}
	if u := userPassword[prog]; u.sep != 0 {
		for _, o := range u.options {
			v, glued := strings.CutPrefix(w, o)
			if prev == o || glued && len(o) == 2 && v != "" {
				if !glued {
					v = w
				}
				if user, _, ok := strings.Cut(v, string(u.sep)); ok {
					return w[:len(w)-len(v)] + user + string(u.sep) + Hidden, true
				}
			}
		}
	}
	return positionalPassword(prog, before, w)
}

// positionalPassword: the programs that take a password as a plain word.
func positionalPassword(prog string, before []string, w string) (string, bool) {
	at := -1
	for i, b := range before {
		if programName(b) == prog {
			at = i
		}
	}
	if at < 0 || w == "" {
		return "", false
	}
	args := before[at+1:]
	switch prog {
	case "net": // net user NAME PASSWORD
		if len(args) == 2 && strings.EqualFold(args[0], "user") && !strings.HasPrefix(w, "/") {
			return Hidden, true
		}
	case "htpasswd": // htpasswd -b[...] FILE USER PASSWORD, or -nb USER PASSWORD (no file)
		batch, stdout, plain := false, false, 0
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				batch = batch || strings.Contains(a, "b")
				stdout = stdout || strings.Contains(a, "n")
			} else {
				plain++
			}
		}
		if want := map[bool]int{false: 2, true: 1}[stdout]; batch && plain == want && !strings.HasPrefix(w, "-") {
			return Hidden, true
		}
	case "convertto-securestring": // the text before -AsPlainText
		if !strings.HasPrefix(w, "-") {
			return Hidden, true
		}
	case "redis-cli": // redis-cli CONFIG SET requirepass PASSWORD
		if n := len(args); n >= 2 && strings.EqualFold(args[n-2], "set") && redisPwName(args[n-1]) {
			return Hidden, true
		}
	case "aws": // aws configure set aws_secret_access_key SECRET
		if n := len(args); n >= 2 && slices.Contains(args, "configure") && awsSecretName(args[n-1]) {
			return Hidden, true
		}
	case "docker", "podman": // docker login -p PASSWORD
		if n := len(args); n >= 2 && slices.Contains(args, "login") && args[n-1] == "-p" {
			return Hidden, true
		}
	case "rabbitmqctl": // rabbitmqctl add_user USER PASSWORD, change_password USER PASSWORD
		if len(args) == 2 && (args[0] == "add_user" || args[0] == "change_password") {
			return Hidden, true
		}
	case "mysqladmin": // mysqladmin ... password NEW
		if n := len(args); n >= 1 && strings.EqualFold(args[n-1], "password") {
			return Hidden, true
		}
	}
	return "", false
}

// redisPwName is a Redis setting that holds a password.
func redisPwName(w string) bool {
	switch strings.ToLower(w) {
	case "requirepass", "masterauth", "primaryauth", "masteruser-password":
		return true
	}
	return false
}

// awsSecretName is an AWS CLI setting that holds a secret.
func awsSecretName(w string) bool {
	w = strings.ToLower(w)
	return strings.HasSuffix(w, "aws_secret_access_key") || strings.HasSuffix(w, "aws_session_token")
}

// sudoReadsPassword says that words run sudo -S (--stdin): it reads the
// password from its input.
func sudoReadsPassword(words []string) bool {
	at := slices.IndexFunc(words, func(w string) bool { return programName(w) == "sudo" })
	if at < 0 {
		return false
	}
	for _, w := range words[at+1:] {
		switch {
		case w == "--stdin" || len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.ContainsRune(w[1:], 'S'):
			return true
		case !strings.HasPrefix(w, "-"):
			return false // sudo's options end at the command
		}
	}
	return false
}

// inputPassword says that word i of line is a password on sudo's input:
// the word after <<< of sudo -S, or a word echo or printf prints into a
// pipe to sudo -S (echo PASSWORD | sudo -S CMD).
func inputPassword(line []policy.Token, i int, before []string) bool {
	if i > 0 && line[i-1].Op && line[i-1].Text == "<<<" {
		return sudoReadsPassword(before)
	}
	if len(before) == 0 || programName(before[0]) != "echo" && programName(before[0]) != "printf" || echoOption.MatchString(line[i].Text) {
		return false
	}
	for j := i + 1; j < len(line); j++ {
		if !line[j].Op || redirectOp(line[j].Text) {
			continue
		}
		if line[j].Text != "|" {
			return false
		}
		var next []string
		for k := j + 1; k < len(line) && !(line[k].Op && !redirectOp(line[k].Text)); k++ {
			if !line[k].Op {
				next = append(next, line[k].Text)
			}
		}
		return sudoReadsPassword(next)
	}
	return false
}

// echoOption is an option of echo, not a word it prints.
var echoOption = regexp.MustCompile(`^-[neE]+$`)
