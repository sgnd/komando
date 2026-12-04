package policy

import (
	"path"
	"strings"
)

// CommandNames are the names of the programs cmd runs, as the policy's own
// reader finds them (commandsIn): the first word of each command after
// ; && || | & ( ) and a line break, in command substitutions and in the
// text cmd hands a shell (sh -c, eval, ssh, cmd /c, PowerShell's
// -Command), each line's commands before those of its substitutions and
// handed text. A wrapper and the program it runs are both named (sudo,
// systemctl; docker, the program in the container); keywords and variable
// settings are not. Each name is as written. whole is false when the
// reader stopped with text it could not read (a limit, a lone \r, an
// unclosed quote or substitution, a here-document whose end the shell may
// see elsewhere): more may have run than the names say. Best effort: the
// names are for a record of what ran, not for a check.
func CommandNames(cmd string) (names []string, whole bool) {
	_, bad := Lex(cmd)
	at, read := folder{}, true
	budget := readBudget(len(cmd))
	commandsIn(cmd, 0, &at, &read, &budget, &names)
	return names, read && bad == ""
}

// openingKeywords come before the command they start, and closingWords end
// a compound command or start one whose words are not commands (for x in
// a b, case x in).
var (
	openingKeywords = map[string]bool{"then": true, "do": true, "else": true, "elif": true, "if": true, "while": true, "until": true, "!": true, "{": true}
	closingWords    = map[string]bool{"fi": true, "done": true, "esac": true, "}": true, "for": true, "select": true, "case": true, "function": true, "in": true, "[[": true}
)

// programNames are the program names of one command's words: each wrapper
// unwrapOne takes off and the program it runs, without keywords and
// variable settings.
func programNames(args, reads []string) []string {
	all := args
	var names []string
	for n := 0; n <= wrapperLimit; n++ {
		for len(args) > 0 && isAssignment(args[0]) {
			args = args[1:]
		}
		if len(args) == 0 {
			return names
		}
		name := strings.ToLower(path.Base(args[0]))
		if closingWords[name] {
			return names
		}
		if !openingKeywords[name] {
			names = append(names, args[0])
		}
		// the drop is decided on the words as the rules' walk takes them
		// (Token.Read); a program variable is recorded as written ($GIT),
		// never as the program it is read as
		r := readsOf(all, reads, args)
		if len(r) > 1 && expansionOnly(r[0]) && programVariable(r[0]) != "" {
			return names
		}
		inner, _, wrapped := unwrapOne(r)
		if !wrapped {
			return names
		}
		args = asArgs(r, args, inner)
	}
	return names
}

// PSCommandNames are, best effort, the names of the commands a PowerShell
// script runs: the first word of each statement and of each part of a
// pipeline (after ; | && || a line break, { } ( ), the call operator &,
// and the = of a variable's assignment). A statement that starts with a
// value (a variable, a string, a number) names nothing. whole is false
// when a quote, a here-string or a block comment is left open.
func PSCommandNames(s string) (names []string, whole bool) {
	start, afterVar, call := true, false, false
	for i := 0; i < len(s); {
		c, next := s[i], byte(0)
		if i+1 < len(s) {
			next = s[i+1]
		}
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == ',':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '<' && next == '#':
			end := strings.Index(s[i:], "#>")
			if end < 0 {
				return names, false
			}
			i += end + 2
		case c == '&' && next != '&':
			start, afterVar, call = true, false, true // the call operator: the next word is the command
			i++
		case strings.IndexByte("\n;|{}()&", c) >= 0:
			start, afterVar, call = true, false, false
			i++
		case c == '=' && afterVar:
			start, afterVar = true, false
			i++
		default:
			w, end, ok := psWordAt(s, i)
			if !ok {
				return names, false
			}
			if end == i { // a lone = or ` that ends no word
				i, start = i+1, false
				continue
			}
			switch {
			case call || start && w == ".":
				if w != "." {
					names = append(names, psUnquote(w))
				}
				call = w == "."
			case start && !afterVar:
				switch {
				case w == "" || strings.ContainsAny(w[:1], "$'\"@0123456789[-.") && !strings.HasPrefix(w, ".\\") && !strings.HasPrefix(w, "./"):
					afterVar = strings.HasPrefix(w, "$")
				case !psKeywords[strings.ToLower(w)]:
					names = append(names, psUnquote(w))
				}
			}
			start, i = false, end
		}
	}
	return names, true
}

// psWordAt reads the word that starts at s[i]: up to a blank or an
// operator, with '...', "..." (` escapes in it) and @'...'@ here-strings
// read whole. ok is false when a quote is left open.
func psWordAt(s string, i int) (w string, end int, ok bool) {
	j := i
	for j < len(s) {
		c := s[j]
		switch {
		case c == '@' && j+1 < len(s) && (s[j+1] == '\'' || s[j+1] == '"'):
			close := strings.Index(s[j+2:], "\n"+string(s[j+1])+"@")
			if close < 0 {
				return "", 0, false
			}
			j += 2 + close + 3
		case c == '\'':
			k := strings.IndexByte(s[j+1:], '\'')
			if k < 0 {
				return "", 0, false
			}
			j += k + 2
		case c == '"':
			k := j + 1
			for k < len(s) && s[k] != '"' {
				if s[k] == '`' {
					k++
				}
				k++
			}
			if k >= len(s) {
				return "", 0, false
			}
			j = k + 1
		case c == '`':
			j += 2
		case strings.IndexByte(" \t\r\n;|&{}(),=", c) >= 0:
			return s[i:j], j, true
		default:
			j++
		}
	}
	return s[i:min(j, len(s))], min(j, len(s)), true
}

// psUnquote is a command name without the quotes of a quoted path
// ('C:\Program Files\x.exe').
func psUnquote(w string) string {
	if len(w) >= 2 && (w[0] == '\'' || w[0] == '"') && w[len(w)-1] == w[0] {
		return w[1 : len(w)-1]
	}
	return w
}
