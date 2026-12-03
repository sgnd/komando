package out

import (
	"path"
	"strings"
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
		if programText[n] != nil || programSecrets[n].options != "" || userPassword[n].sep != 0 || n == "net" || n == "htpasswd" || n == "convertto-securestring" {
			return n
		}
	}
	return ""
}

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
	case "htpasswd": // htpasswd -b[...] FILE USER PASSWORD
		batch, plain := false, 0
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				batch = batch || strings.Contains(a, "b")
			} else {
				plain++
			}
		}
		if batch && plain == 2 && !strings.HasPrefix(w, "-") {
			return Hidden, true
		}
	case "convertto-securestring": // the text before -AsPlainText
		if !strings.HasPrefix(w, "-") {
			return Hidden, true
		}
	}
	return "", false
}
