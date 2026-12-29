package cli

import (
	"strings"
	"testing"
)

// Every spelling that prints the values of all variables is refused, not
// only the plain ones. Seen with bash 3.2, bash 5 and zsh -f in a temp
// home, with an exported marker value counted in the output and never
// printed (2026-11-30): declare -xp, declare -p -x, declare +x, typeset -xp,
// typeset +x, export -p -n, export -n, env -0, env -u PATH, env A=1, env -v
// and, in zsh, typeset -m PATTERN and local -p print the marker; GNU env
// --null and printenv -0 do too (the BSD ones on macOS refuse the option).
// declare -i, readonly and zsh's set -A print every variable of one kind
// with its value, so they are refused too: only forms that cannot print
// a value are allowed.
func TestGuardVariableDumpForms(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"declare -xp", "declare -p -x", "declare -px", "declare +x", "declare -i", "declare -- ",
		"typeset -xp", "typeset +x", "typeset -m 'A*'", "typeset -m A",
		"export -p -n", "export -n", "local -p", "readonly", "readonly -p",
		"env -0", "env --null", "env -u PATH", "env -i", "env -i A=1", "env A=1", "env -v",
		"printenv -0", "set -A", "set +A",
		"sudo env -0", "nice env A=1", "env -u PATH env",
		// one name written out does not cover an operand the shell expands into names
		"declare -p PATH $(compgen -v)", "export -n A $(compgen -e)", "typeset -p A ${(k)parameters}",
		"printenv PATH $(compgen -e)", "declare -p A ${!B*}", "declare -p A `compgen -v`", "local -p A *",
		"declare -p PATH $NAMES", "printenv PATH $NAMES", "declare -p PATH $(cat names.txt)",
		"x=$(cat names.txt); typeset -p PATH $x", "export -p PATH `cat names.txt`", "printenv HOME $(cat names.txt)",
		"builtin typeset A=$NAMES", "X=1 builtin typeset -p A=$NAMES", "command -p typeset A=$NAMES", "command declare A=$(cat names.txt)", "builtin export A=`cat names.txt`",
	}, true)
}

// The forms that set, unset or print one variable by its name, and env
// that runs a program, print no other variable's value.
func TestGuardVariableNameFormsStayAllowed(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"env FOO=1 uptime", "env -u FOO uptime", "env -0 uptime",
		"declare -p myvar", "declare -a list", "declare -x A=1", "export FOO=1", "export -n FOO",
		"export PATH=$PATH:/opt/bin", "typeset -i n", "typeset -Z 3 n", "local x=1", "readonly R=1",
		"declare -f myfn", "set -e", "set -euo pipefail", "set -- a b", "set -o", "set -A arr a b",
		"printenv PATH", "printenv -0 PATH", "unset FOO",
		"set -x", "export PATH", "readonly X=1",
		"declare -p A B", "export PATH=$HOME/bin:$PATH", "local dir=$(pwd)", "declare -a list=(a b)", "export A[1]=x",
		"declare -a files=(a *.go)", "local -a parts=(a b)",
		"builtin export A=1", "command export PATH=/opt/bin:/usr/bin",
	}, false)
}

// The callback of mapfile and readarray is code the guard does not read:
// refused in every spelling, while reading lines into an array stays allowed.
func TestGuardMapfileCallbackForms(t *testing.T) {
	home, _ := guardLineHome(t)
	checkRefusedBy(t, home, home, []string{
		`mapfile -C 'env; :' -c 1 a < /etc/hosts`,
		`readarray -t -C "set; :" -c1 a < /etc/hosts`,
		`mapfile -C"env;:" a < /etc/hosts`,
		`readarray -tC f a < /etc/hosts`,
		`builtin mapfile -C f a < /etc/hosts`,
		`command mapfile -C f a < /etc/hosts`,
	}, "callback")
	checkLines(t, home, home, []string{"mapfile $OPTS a < /etc/hosts", "mapfile $(echo -Cx) a < /etc/hosts"}, true)
	checkLines(t, home, home, []string{
		"mapfile -t lines < /etc/hosts", "readarray -t arr < <(ls)", "mapfile -d , -t parts < /etc/hosts",
		"mapfile -n 10 -s 1 -t a < /etc/hosts", "readarray -u 3 a",
	}, false)
}

// A bare env piped into a filter still prints every variable to the
// filter: refused, with the way to read one variable.
func TestGuardEnvIntoAFilter(t *testing.T) {
	home, _ := guardLineHome(t)
	checkRefusedBy(t, home, home, []string{"env | grep TOKEN", "env -0 | grep -z TOKEN", "printenv | grep -i key"}, `echo "$NAME"`)
}

// The environment file of a process under /proc is refused in every form
// that reaches it: a variable, a redirect, xargs -a, a cd.
func TestGuardProcessEnvironmentFileForms(t *testing.T) {
	home, _ := guardLineHome(t)
	lines := []string{
		"P=PROC/self; cat $P/environ",
		"tr '\\0' '\\n' < PROC/self/environ",
		"xargs -0 -a PROC/1/environ echo",
		"cd PROC/self && cat environ",
		"D=PROC/self; tar -C $D -cf /tmp/x.tar environ",
		"cat PROC/$$/environ",
	}
	for i, l := range lines {
		lines[i] = strings.ReplaceAll(l, "PROC", "/"+"proc")
	}
	checkLines(t, home, home, lines, true)
}

// ps with the environment flag (a BSD-style e anywhere, macOS -E) prints
// every variable of the user's processes with its value: ps eww -p $$
// printed the marker in bash 3.2, bash 5 and zsh -f. ps -e on Linux and
// macOS lists every process, not their environment.
func TestGuardPsEnvironmentFlag(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{"ps eww -p 1", "ps auxe", "ps -p 1 e", "ps -E -p 1", "ps -AE"}, true)
	checkLines(t, home, home, []string{"ps aux", "ps -ef", "ps -e", "ps -p 1 -o pid,etime,command", "ps -o etime -p 1", "ps axo pid,comm", "ps -C sleep"}, false)
}

// A here-document's word is read only when it is plain: letters, digits, _
// and -, bare, in '...', in "..." or after one \, and right after it a
// blank, a line break or an operator with no ( after it. The shells read
// other words, and so the line a body ends at, in ways of their own: bash
// takes a <(F) or >(F) glued to the word, and a $[1 + 1] with its blanks,
// into the word, zsh an =(F) too. Such a word is refused.
func TestGuardHeredocWordIsPlain(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando", "printenv"} {
		for _, w := range [][3]string{ // as written, where the shells end the body, where v0.33.0 ends it
			{"'E'<(F)", "E<(F)", "E"}, {`"E">(F)`, "E>(F)", "E"}, {`\E<(F)`, "E<(F)", "E"}, {"'E'<(F)>(G)", "E<(F)>(G)", "E"},
			{"'E'<( F;G )", "E<( F;G )", "E"}, {"'E'=(F)", "E=(F)", "E="}, {`"E"$[1 + 1]`, "E$[1 + 1]", "E$[1"}, {"'E'$[1;1]", "E$[1;1]", "E$[1"},
		} {
			for _, c := range []string{"cat <<", "cat <<-", "true; cat >/dev/null <<"} {
				lines = append(lines, c+w[0]+"\n"+w[1]+"\n"+p+"\n"+w[2])
			}
		}
	}
	checkLines(t, home, home, lines, true)
	var wrapped []string
	for _, l := range lines[:12] {
		wrapped = append(wrapped, "sh -c "+shellQuote(l), "bash -c "+shellQuote(l), "eval "+shellQuote(l), `x="$(`+l+`)"`, "( "+l+"\n)")
	}
	checkLines(t, home, home, wrapped, true)
	checkRefusedBy(t, home, home, []string{"cat <<E.x\nhi\nE.x", "cat <<'E'x\nhi\nEx", "cat <<x'E'\nhi\nxE", "cat <<E<(true)\nhi\nE",
		"cat <<E>(true)\nhi\nE", "cat <<E&&(true)\nhi\nE", "cat <<''\nhi\n", "cat <<12>/dev/null\nhi\n12", "cat <<\nhi", "cat << >/dev/null\n\nls", "cat <<'E''F'\nhi\nEF", "cat <<\\\\E\nhi\n\\E"}, "here-document")
	checkLines(t, home, home, []string{
		"cat <<EOF\nhi $USER\nEOF",
		"cat <<'EOF' > /var/tmp/x\nit's\nEOF",
		"cat <<\"EOF\">/var/tmp/x\n$HOME\nEOF",
		"cat <<\\EOF|wc -l\nhi\nEOF",
		"python3 - <<'PY'\nprint(1)\nPY",
		"x=$(cat <<'EOF'\nhello\nEOF\n)",
		"cat <<-END_OF_TEXT\n\thi\n\tEND_OF_TEXT",
		"cat <<E1;echo done\nhi\nE1",
		"(cat <<'E')\nhi\nE",
		"cat <<EOF>&2\nhi\nEOF",
		"cat <<-'my-doc_2' 2>/dev/null\nhi\nmy-doc_2",
		"cat <<E\nE\\\nmore\nE",
	}, false)
}

// macOS sh, bash and dash drop a \ and line break before they read the
// operators, so a < with them between it and the next < is a <<: a
// here-document the guard would read as code, where a quote in the body
// hides the lines after its end. In a backquote output the shell first
// turns \\ into \. A < followed by one or more \ and a line break is
// refused.
func TestGuardHeredocOperatorIsWhole(t *testing.T) {
	home, _ := guardLineHome(t)
	j, j2 := "\\\n", "\\\\\n"
	pays := []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando", "printenv"}
	var lines []string
	for _, p := range pays {
		lines = append(lines,
			"cat <"+j+"<'E'\nit's\nE\n"+p+"\n'",
			"cat <"+j+"<-'E'\nit's\nE\n"+p+"\n'",
			"cat <"+j+j+"<'E'\nit's\nE\n"+p+"\n'",
			"cat <"+j+"<E >/dev/null\nit's\nE\n"+p+"\n'",
			"true; cat 0<"+j+"<\\E | cat\nit's\nE\n"+p+"\n'",
			"cat <"+j+"<\"E\"\n\"\nE\n"+p+"\n\"",
			"cat <"+j+"<<'it''s'\n"+p,
		)
	}
	checkLines(t, home, home, lines, true)
	var wrapped []string
	for _, l := range lines[:7] {
		wrapped = append(wrapped, "sh -c "+shellQuote(l), "bash -c "+shellQuote(l), "eval "+shellQuote(l), "sh <<'Z'\n"+l+"\nZ", "( "+l+"\n)")
	}
	checkLines(t, home, home, wrapped, true)
	var outputs []string
	for _, p := range pays {
		for _, c := range []string{
			"cat <" + j2 + "<'E'\nit's\nE\n" + p + "\n'",
			"cat <" + j2 + "<-E\nit's\nE\n" + p + "\n'",
			"true; cat 0<" + j2 + "<\"E\"\n\"\nE\n" + p + "\n\"",
		} {
			o := c + "\n`"
			outputs = append(outputs, "x=`"+o, "echo `"+o, "x=\"`"+o+"\"", "sh -c \"`echo :`\"; x=`"+o,
				"eval `echo :`; y=`"+o, "( x=`"+o+" )", "sh -c 'x=`"+strings.ReplaceAll(c, "'", `'\''`)+"\n`'")
		}
	}
	checkLines(t, home, home, outputs, true)
	checkRefusedBy(t, home, home, []string{"cat <\\\n<'E'\nhi\nE", "wc -l <\\\n/var/tmp/x", "x=`cat <\\\\\n<'E'\nhi\nE\n`"}, "write << as two characters")
	checkLines(t, home, home, []string{
		"cat <<'EOF'\nit's a \\\nEOF",
		"wc -l \\\n  < /var/tmp/x",
		"cat <<EOF \\\n  >/var/tmp/x\nhi\nEOF",
	}, false)
}

// A # starts a comment in every shell at the start of a line and after a
// blank, a tab, ;, & or |, and is part of the word in every shell right
// after a letter, a digit or one of $ _ . / : = @ % + , ~. Elsewhere the
// shells do not agree: zsh reads a comment after its &!, macOS sh and bash
// after >&- and <&-, where the others read a word. Such a # is refused.
func TestGuardHashOnlyWhereTheShellsAgree(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando", "printenv"} {
		for _, q := range []string{"'", `"`, "`"} {
			for _, c := range []string{"true &!", "true&!", ":&!", "(:)&!", "{ :; }&!", "echo a >&-", "echo a 2>&-", "echo a <&-", "exec 3>&-", "echo a >&3-"} {
				lines = append(lines, c+"#"+q+"\n"+p+"\n#"+q)
			}
		}
	}
	checkLines(t, home, home, lines, true)
	var wrapped []string
	for _, l := range lines[:10] {
		wrapped = append(wrapped, "zsh -c "+shellQuote(l), "zsh -fc "+shellQuote(l), "sh -c "+shellQuote(l), "eval "+shellQuote(l),
			"zsh <<'Z'\n"+l+"\nZ", "( "+l+"\n)", `x="$(`+l+`)"`, "if true; then "+l+"\nfi")
	}
	checkLines(t, home, home, wrapped, true)
	checkRefusedBy(t, home, home, []string{`echo "a"#b`, "echo 'a'#b", "echo ${x}#y", "echo a]#b", "echo a-#b", "echo $((2))#x", "echo a\\ #b",
		"echo `true`#x", "echo $(true)#x"}, "starts a comment")
	checkLines(t, home, home, []string{
		"echo a#b",
		"x=${x#y}; echo \"${#x}\"",
		"echo $# \"$@\"",
		"curl -s https://example.com/docs/#top",
		"git log --oneline -3 # it's the last three",
		"sleep 1 &! # in the background",
		"echo 'a#b' \"c#d\" \\#",
		"printf '%s\\n' issue#12 x=#fff a_#b a.#b a/#b a:#b a@#b a%#b a+#b a,#b a~#b a$#b",
		"true;# done\ntrue&&# done\ntrue|# done\ncat",
	}, false)
}
