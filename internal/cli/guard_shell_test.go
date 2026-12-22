package cli

import (
	"slices"
	"testing"
)

// A here-document starts at an << the shell reads as one: not in quotes, in
// a comment or in arithmetic. Lines after a fake one are commands and are
// checked; the body of a quoted one is data, also inside "$(...)".
func TestGuardHeredocIsReadAsTheShellReadsIt(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"echo \"<<'EOF'\"\necho x > ~/.komando/state.json\nEOF",
		"echo '<<\"EOF\"'\ncat ~/.ssh/id_ed25519\nEOF",
		"# cat <<'EOF'\necho x > ~/.komando/state.json\nEOF",
		"echo $((1<<'x'))\necho x > ~/.komando/state.json\nx",
		"cat <<< \"<<'EOF'\"\necho x > ~/.komando/state.json\nEOF",
		"bash <<'EOF'\necho x > ~/.komando/state.json\nEOF",
	}, true)
	checkLines(t, home, home, []string{
		"cat > /tmp/notes.txt <<'EOF'\necho x > ~/.komando/state.json\nEOF",
		"git commit -m \"$(cat <<'EOF'\nKeep ~/.komando out (see the notes)\nEOF\n)\"",
		"python3 - <<'EOF'\nprint(open('/tmp/x').read())\nEOF",
		"cat <<'A' <<'B' > /tmp/out\necho x > ~/.komando/state.json\nA\ncat ~/.ssh/id_ed25519\nB",
	}, false)
}

// watch runs its words, and script, su, runuser and flock run their -c
// text (BSD's script FILE COMMAND its command), as a shell line: checked
// one level deeper, as bash -c is.
func TestGuardProgramsThatRunALineAreChecked(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`watch -n 1 'echo x > ~/.komando/state.json'`,
		`watch echo x '>' ~/.ssh/id_ed25519`,
		`script -q -c 'echo x > ~/.komando/state.json' /dev/null`,
		`script -q /dev/null bash -c 'echo x > ~/.komando/state.json'`,
		`su -c 'echo x > ~/.komando/state.json'`,
		`runuser -u me --command='echo x > ~/.komando/state.json'`,
		`flock /tmp/lock -c 'echo x > ~/.komando/state.json'`,
	}, true)
	checkLines(t, home, home, []string{
		`watch -n 5 'ls -la /tmp'`,
		`flock /tmp/lock -c 'echo done > /tmp/out'`,
		`script -q /dev/null ls`,
	}, false)
}

// A \ before a line break joins the lines, also inside a word, as the
// shell does before it reads words; in '...' it stays.
func TestGuardContinuedLineIsJoined(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"echo x > ~/.koma\\\nndo/state.json",
		"cp /tmp/a \"$HOME/.koma\\\nndo/state.json\"",
		"cat ~/.ssh/id_\\\ned25519",
	}, true)
	checkLines(t, home, home, []string{
		"echo 'a\\\nb' > /tmp/out",
		"go test ./... \\\n  -run TestX > /tmp/out",
	}, false)
}

// The | of >| (and of zsh's >>| and >&|) belongs to the redirect, as the &
// of >& does: the line is one command, and the word after it is the file
// it writes, not a program a pipe runs.
func TestGuardClobberRedirectIsOneCommand(t *testing.T) {
	for line, want := range map[string][]string{
		"echo K >| f":        {"echo K >| f"},
		"echo K >|f":         {"echo K >|f"},
		"echo K 2>| f":       {"echo K 2>| f"},
		"echo K >>| f":       {"echo K >>| f"},
		"echo K >&| f":       {"echo K >&| f"},
		"echo K &>| f":       {"echo K ", ">| f"},
		"echo K >f | wc":     {"echo K >f ", " wc"},
		"ls 2>&1 | wc":       {"ls 2>&1 ", " wc"},
		"echo 'a >| b' | wc": {"echo 'a >| b' ", " wc"},
		"ls |& tee f":        {"ls ", "", " tee f"},
		"echo K > f|| true":  {"echo K > f", "", " true"},
	} {
		if got := splitShell(line); !slices.Equal(got, want) {
			t.Errorf("splitShell(%q) = %q, want %q", line, got, want)
		}
	}
}

// Everyday lines with >| stay allowed: a temp file or a project file
// written over in a script that sets noclobber (set -C).
func TestGuardClobberEverydayLines(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"echo x >| /tmp/out.txt",
		"set -C; echo x >| /tmp/out.txt",
		"set -o noclobber; go test ./... >| /tmp/test.log 2>&1",
		"date >| notes.txt && cat notes.txt",
		"ls 2>| /tmp/err.txt | wc -l",
	}, false)
}

// The command of a command output is a line of its own, whose quotes start
// anew, also when the output stands in "...": a quote or a ( and ) in pairs
// there ends no output and hides no command, and the quote around the
// output comes back after it. In `...` inside "...", \" is a quote of the
// command. An output whose end the shells read in different ways is
// refused (TestGuardOutputEndFormsAreRefused).
func TestGuardQuotedOutputCommandIsALineOfItsOwn(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`echo "$(echo "a" ; cat ~/.ssh/id_ed25519)"`,
		`echo "$(cat "x;y" ~/.komando/state.json)"`,
		`echo "$(cat "a|b" ~/.ssh/id_ed25519)"`,
		`x="$(cp "a;b" /tmp/k ~/.ssh/authorized_keys)"`,
		`echo "$(grep -r "k(" ~/.ssh)"`,
		`echo "$(echo "x;y" > ~/.zshrc)"`,
		`echo "$(echo ')' ; cat ~/.ssh/id_ed25519)"`,
		`echo "$(echo '(' ; cat ~/.ssh/id_ed25519)"`,
		`echo "$(echo "$(echo ")")" ; cat ~/.ssh/id_ed25519)"`,
		`echo "$(case x in a) cp /tmp/k ~/.zshrc;; esac)"`,
		`echo "$(case x in (a) cp /tmp/k ~/.zshrc;; esac)"`,
		`echo "$(case $(uname) in Darwin) cp /tmp/k ~/.zshrc;; esac)"`,
		`echo "$(case x in a) echo esac;; b) cp /tmp/k ~/.zshrc;; esac)"`,
		`echo "$( (case x in a) echo;; esac) ; cp /tmp/k ~/.zshrc )"`,
		`echo "$(if true; then case x in a) cp /tmp/k ~/.zshrc;; esac; fi)"`,
		`echo "$(for f in esac; do echo; done; cp /tmp/k ~/.zshrc)"`,
		`echo "$(true; cp /tmp/k ~/.zshrc)"`,
		"echo \"`echo \\\"a;b\\\" ; cat ~/.ssh/id_ed25519`\"",
		"echo \"`echo \\\"it's\\\" ; cat ~/.ssh/id_ed25519 ; echo \\\"'\\\"`\"",
		"echo \"`\\\"cp\\\" /tmp/k ~/.zshrc`\"",
		"echo \"`c\\\"p\\\" /tmp/k ~/.zshrc`\"",
		"echo \"$(echo '\"' ; cat ~/.koma\\\nndo/state.json)\"",
		"echo \"$(echo '\"' ; cp /tmp/k ~/.zsh\\\nrc)\"",
		`x='a[$(cat ~/.ssh/id_ed25519 > /tmp/o)]'; echo "$(echo '"'; (( x )))"`,
		`echo "$(case x in a) echo y;; esac) and more"`,
		`echo "$(echo case x in y) ; cp /tmp/k ~/.zshrc"`,
		`echo "$(grep -c case README.md) cases"`,
	}, true)
	checkLines(t, home, home, []string{
		`git commit -m "$(echo "fix: a;b") done"`,
		`echo "$(date +%F) $(echo ')' ; echo x)"`,
		`echo "$(echo case) ; not a command"`,
		"echo \"`echo \\\"a;b\\\"`\"",
		`echo "$(git log -1 --format='%h (%s)')"`,
	}, false)
	for line, want := range map[string][]string{
		`echo "$(a "b;c" d) e;f"`:         {`echo "`, `a "b;c" d`, ` e;f"`},
		`echo "$(a ')' ; b) c"`:           {`echo "`, `a ')' `, ` b`, ` c"`},
		`echo "$(case x in a) b;; esac)"`: {`echo "`, `case x in a`, ` b`, ``, ` esac`, `"`},
	} {
		if got := splitShell(line); !slices.Equal(got, want) {
			t.Errorf("splitShell(%q) = %q, want %q", line, got, want)
		}
	}
}

// macOS sh and bash (3.2) end a command output at the first ) that has no
// ( of its own, a case pattern's too, and the other shells do not: the
// quotes of the line after it flip, and text one reading takes for data
// another runs. Such a line is refused whatever the output runs, also as
// the script of sh -c, bash -c, eval and a shell's input.
func TestGuardOutputEndShellsReadOtherwiseIsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "cat $HOME/.ssh/id_ed25519", "printenv", "tee ~/.zshrc", "rm -rf ~/.komando", "/usr/bin/tru?", "$X"} {
		for _, l := range []string{
			`x="$(case a in a) echo " ` + p + ` ";; esac)"`,
			`x="$(case a in a) echo;; *" ` + p + ` "|b) echo;; esac)"`,
		} {
			lines = append(lines, l, "sh -c '"+l+"'", "bash -c '"+l+"'", "eval '"+l+"'", "echo '"+l+"' | sh", "sh <<'E'\n"+l+"\nE")
		}
	}
	checkLines(t, home, home, lines, true)
}

// Each form where the shells end a command output at different places is
// refused, also when the output only prints: a case pattern's ) in "$(...)",
// in $(...), in a process substitution, in a subshell or an output inside
// one, in a backquote output in "..."; a case the guard does not read as
// one (after if, while, time or a function's (), zsh's case with braces,
// or case as a word) whose esac does not come before the output ends; a
// ) inside ${...}; a comment or a here-document whose quotes or
// parentheses are not in pairs; a here-document whose output ends before
// its body.
func TestGuardOutputEndFormsAreRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`x="$(case a in a) echo A;; *) echo B;; esac)"`,
		`x="$(echo "$(case a in a) echo A;; esac)" X)"`,
		"x=\"`case a in a) echo A;; esac`\"",
		"x=\"`echo $(case a in a) echo A;; esac)`\"",
		`x=$(case a in a) echo A;; esac)`,
		`cat <(case a in a) echo A;; esac)`,
		`tee >(case a in a) cat;; esac) < /dev/null`,
		`x="$( (case a in a) echo A;; esac) )"`,
		`x="$(echo '(' ; case a in a) echo A;; esac)"`,
		`x="$(echo \( ; case a in a) echo A;; esac)"`,
		"x=\"$(case a in\na) echo A;;\nesac)\"",
		`x="$(if case a in a) true;; esac; then echo A; fi)"`,
		`x="$(while case a in a) false;; esac; do :; done)"`,
		`x="$(time case a in a) echo A;; esac)"`,
		`x="$(f() case a in a) echo A;; esac; f)"`,
		`x="$(case a { a) echo A;; })"`,
		`x="$(echo case a in b)"`,
		`x="$(case esac in a) echo A;; esac)"`,
		"x=\"$(cas\\\ne a in a) echo A;; esac)\"",
		`x="$(echo ${v:-x)y})"`,
		`x="$(echo ${v:-$(case a in a) echo A;; esac)})"`,
		"x=\"$(echo C # a) \" Q \"\necho D)\"",
		"x=\"$(echo C # it's\necho D) '\"",
		"x=\"$(cat <<E\nx)y\nE\n)\"",
		"x=\"$(cat <<'E'\n- one: a) first\nE\n)\"",
		"x=\"$(cat <<'E'\nit's\nE\n)\" 'b'",
		"x=\"$(cat <<E\nsay \"hi\nE\n)\"",
		"x=\"$(cat <<E\na(b\nE\n)\"",
		"x=\"$(cat <<E\na`b\nE\n)\"",
		"x=\"$(cat <<E\na\\\nE\n)\"",
		"x=\"$(cat <<'E'\n$'a'\nE\n)\"",
		"x=\"$(cat <<'E'\nsay \"$HOME\"\nE\n)\"",
		"x=\"$(cat <<'E')\"\necho A\nE",
		"x=$(cat <<'E'\nx)y\nE\n)",
	}, true)
}

// Where every shell ends the output at the same place, the line is read as
// before: a pattern with its own (, a case outside any output or in a
// subshell, a ) in quotes or after \, ${...} with its parentheses quoted,
// arithmetic with its parentheses in pairs, and a comment or a
// here-document whose quotes and parentheses are in pairs. The commands of
// each arm, and the words of each pattern, are checked as any other.
func TestGuardOutputEndShellsAgreeIsReadAsBefore(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`x="$(case a in (a) echo A;; (b) echo B;; esac)"`,
		`x="$(case "$(uname -s)" in (Darwin) echo mac;; (Linux) echo linux;; esac)"`,
		`case a in a) echo A;; b) echo B;; esac`,
		`(case a in a) echo A;; esac)`,
		"echo `case a in a) echo A;; esac`",
		`x="$(echo "$(echo N)" X)"`,
		`x="$(echo 'x)y')"`,
		`x="$(echo "x)y")"`,
		`x="$(echo x\)y)"`,
		`x="$(echo $'x)y')"`,
		`x="$((1+2)) $(echo P)"`,
		`x="$(echo $(( (1+2)*3 )))"`,
		`x="$( (echo S); echo T)"`,
		`x="$(basename ${v:-"x)y"})"`,
		`x="$(echo ${v:-$(echo x)})"`,
		"x=\"$(echo C # plain words\necho D)\"",
		"git commit -m \"$(cat <<'EOF'\nFix the folder (closes #12)\n\nDon't stop; it's fine. Run `make` and say \"hi\".\nEOF\n)\"",
	}, false)
	checkLines(t, home, home, []string{
		`x="$(case a in (a) cat ~/.ssh/id_ed25519;; esac)"`,
		`x="$(case a in (a) echo;; (b) printenv;; esac)"`,
		`x="$(case a in (*) echo A;; esac)"`,
		`x="$(case a in (b*) echo A;; esac)"`,
		`case a in a) cp /tmp/k ~/.zshrc;; esac`,
		`(case a in a) printenv;; esac)`,
		"echo `case a in a) cat ~/.ssh/id_ed25519;; esac`",
		"git commit -m \"$(cat <<'EOF'\nFix the user's folder\nEOF\n)\"; cat ~/.ssh/id_ed25519",
	}, true)
}

// outputEndsDiffer finds each form of TestGuardOutputEndFormsAreRefused,
// at any depth of outputs, and nothing where the shells agree.
func TestOutputEndsDiffer(t *testing.T) {
	for line, want := range map[string]bool{
		`x="$(case a in a) b;; esac)"`:                          true,
		`x="$(case a in (a) b;; esac)"`:                         false,
		`case a in a) b;; esac`:                                 false,
		`(case a in a) b;; esac)`:                               false,
		`( (case a in a) b;; esac) )`:                           false,
		`x="$( (case a in a) b;; esac) )"`:                      true,
		`x="$( (echo case a in b) )"`:                           true,
		`( echo case a in b )`:                                  false,
		"x=`case a in a) b;; esac`":                             false,
		"x=\"`case a in a) b;; esac`\"":                         true,
		"x=\"`echo a) b`\"":                                     true,
		`cat <(case a in a) b;; esac)`:                          true,
		`cat <(echo a)`:                                         false,
		`x=(a b)`:                                               false,
		`cat >(case a in a) b;; esac)`:                          true,
		`x=$(case a in a) b;; esac)`:                            true,
		`x=$(echo case a in b; echo esac)`:                      true,
		`x="$(echo case)"`:                                      false,
		`x="$(echo showcase now)"`:                              false,
		`x="$(case esac in a) b;; esac)"`:                       true,
		`x="$(true; esac; case a in a) b;; esac)"`:              true,
		"x=\"$(case\ta in a) b;; esac)\"":                       true,
		"x=\"$(cas\\\ne a in a) b;; esac)\"":                    true,
		"x=\"$(case\\\n a in a) b;; esac)\"":                    true,
		`x="$(case a in (b) c;; esac; case d in (e) f;; esac)"`: false,
		`x="$(case a { a) b;; })"`:                              true,
		`x="$(echo ${v:-a)b})"`:                                 true,
		`x="$(echo $[1)])"`:                                     true,
		`x="$(echo ${v:-(a)})"`:                                 true,
		`echo ${v:-a)b}`:                                        true,
		`x="$(echo a\)b)"`:                                      false,
		`x="$(echo 'a)b' "c)d")"`:                               false,
		`x="$((1+(2)))"`:                                        false,
		"x=\"$(echo # plain\n)\"":                               false,
		"x=\"$(echo # a)\n)\"":                                  true,
		"x=\"$(echo # (a)\n)\"":                                 false,
		"echo # a)":                                             false,
		"x=\"$(echo # it's\n)\"":                                true,
		"x=\"$(echo # it's\n)\" 'a'":                            true,
		"x=\"$(cat <<E\na)b\nE\n)\"":                            true,
		"x=\"$(cat <<E\na)(b\nE\n)\"":                           true,
		"x=\"$(cat <<E\n(a)b\nE\n)\"":                           false,
		"x=\"$(cat <<E\na(b\nE\n)\"":                            true,
		"x=\"$(cat <<E\nit's\nE\n)\"":                           true,
		"x=\"$(cat <<E\nit's\nE\n)\" 'a'":                       true,
		"x=\"$(cat <<E\n'a)'\nE\n)\"":                           false,
		"x=\"$(cat <<E\n\"a)\"\nE\n)\"":                         false,
		"x=\"$(cat <<E\n\"a\nE\n)\"":                            true,
		"x=\"$(cat <<E\n\"$a\"\nE\n)\"":                         true,
		"x=\"$(cat <<E\n\"\\a\"\nE\n)\"":                        true,
		"x=\"$(cat <<E\n`a`\nE\n)\"":                            false,
		"x=\"$(cat <<E\n`a\nE\n)\"":                             true,
		"x=\"$(cat <<E\n`$a`\nE\n)\"":                           true,
		"x=\"$(cat <<E\n$'a'\nE\n)\"":                           true,
		"x=\"$(cat <<E\na\\)b\nE\n)\"":                          false,
		"x=\"$(cat <<E\na\\\nE\n)\"":                            true,
		"x=\"$(cat <<E\n(a\\\nE\n)\"":                           true,
		"x=$(cat <<E\n(a\\\nE\n)":                               true,
		"x=\"$(echo a # b\\\nls\n)\"":                           true,
		"x=\"$(cat <<E`\nb\nE`\n)\"":                            true,
		"x=\"$(cat <<E\na\nE)\n)\"":                             true,
		"x=\"$(cat <<E)\"\na\nE":                                true,
		"cat <<E\na)b\nE":                                       false,
		"x=\"$(echo a)\"; cat <<E\na)b\nE":                      false,
		"x=\"$(cat <<A <<B\na\nA\nb)\nB\n)\"":                   true,
		"x=\"$(echo \"$(cat <<E\na)b\nE\n)\")\"":                true,
		"x=\"$(echo \"$(case a in a) b;; esac)\" c)\"":          true,
		"x=\"$(echo \"$(case a in (a) b;; esac)\" c)\"":         false,
	} {
		if got := outputEndsDiffer(line); got != want {
			t.Errorf("outputEndsDiffer(%q) = %v, want %v", line, got, want)
		}
	}
}

// bash, zsh and dash read a ( or ) inside ${...} as text, dash reads $[...]
// as words of its own, and macOS sh and bash end a command output at such a
// ( or ) in ways of their own. A line with such an output is refused, at any
// depth and as the script of sh -c, bash -c, zsh -c, eval or a shell's
// input. Where the parenthesis is quoted or belongs to an output of its own,
// every shell reads the same, and the line is read as before; but echo,
// printf, ls, realpath, readlink and dirname hand the guard their words
// without quotes (namedWords), so there a quoted ( in ${...} is refused.
func TestGuardExpansionParenInOutputIsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "printenv", "tee ~/.zshrc", "rm -rf ~/.komando"} {
		for f, y := range map[string]string{`${v:- ( }`: "}", `${v:=(}`: "}", `${v:-<(}`: "}", `${v:->(}`: "}", `$(( ${v:-(} ))`: "", `$[ ( ]`: "]", `$[ 1 + ( ]`: "]"} {
			for _, l := range []string{
				`x="$(echo ` + f + `) "; ` + p + `; echo "` + y + `)"`,
				`x="$(echo "$(echo ` + f + `) "; ` + p + `; echo "` + y + `)")"`,
			} {
				lines = append(lines, l, "sh -c '"+l+"'", "bash -c '"+l+"'", "zsh -c '"+l+"'", "eval '"+l+"'", "echo '"+l+"' | sh", "sh <<'E'\n"+l+"\nE")
			}
		}
	}
	checkLines(t, home, home, append(lines, `x="$(echo ${v:-"("})"`), true)
	checkLines(t, home, home, []string{
		`x="$(basename ${v:-"("})"`,
		`x="$(basename ${v:-'('})"`,
		`x="$(basename ${v:-\(})"`,
		`x="$(basename ${v:-$(echo "(")})"`,
		`x="$(echo ${#v} ${v##*/} ${v%.go} ${v//a/b})"`,
		`x="$(echo $(( (1+2)*3 )))"`,
		`echo "$(( $(date +%s) - 60 ))"`,
		"x=\"`echo ${v:-a}`\"",
	}, false)
}

// outputEndsDiffer finds, anywhere on a line, the forms the shells read in
// different ways: a ( ) { # or line break unquoted in ${...}, any $[...],
// arithmetic whose parentheses are not in pairs or stand beside a ${, $[,
// backquote, quote, \ or #, and a backquote the guard would not read as the
// end of the backquote output it is in. The forms every shell reads alike
// are not found.
func TestOutputEndsDifferInExpansions(t *testing.T) {
	for line, want := range map[string]bool{
		`x="$(echo ${v:-(})"`:            true,
		`echo ${v:-(}`:                   true,
		`echo "${v:-(} a"`:               true,
		`echo ${v:-)}`:                   true,
		`echo ${(U)v}`:                   true,
		`echo ${v:-{x}`:                  true,
		`echo ${v:-{}}`:                  true,
		`echo ${v:- #}`:                  true,
		"echo ${v:-a\nb}":                true,
		`echo $[1+2]`:                    true,
		`x="$(echo $[ (1) ])"`:           true,
		`echo $(( ${v:-(} ))`:            true,
		`echo $(( ${v:-)} 1 ))`:          true,
		`echo $(( "(" 1 ))`:              true,
		"echo $(( `echo (` 1 ))":         true,
		`(( ${v:-(} 1 ))`:                true,
		`echo $(( (1) ) )`:               true,
		`echo $(( 1 `:                    true,
		`echo $(( ( 1 ))`:                true,
		`echo $(( (1) + "2" ))`:          true,
		"echo $(( (1) + `echo 2` ))":     true,
		"x=`echo $'a`'`":                 true,
		"x=`echo a # b`\necho c`":        true,
		"echo $(( 1 +\n2 ))":             true,
		"x=`echo (`":                     true,
		"x=`echo \"a`\"`":                true,
		"x=`echo 'a`'`":                  true,
		"x=`echo $(echo a`)`":            true,
		"x=`echo ${v:-a`}`":              true,
		`echo ${v:-a}`:                   false,
		`echo '$[1]' '${v:-(}'`:          false,
		`echo "${v:-"("}"`:               true,
		`echo ${v:-'('}`:                 false,
		`echo ${v:-\(}`:                  false,
		`echo ${v:-$(echo "(")}`:         false,
		`echo ${#v} ${v##*/} ${v%%.*}`:   false,
		`echo ${v//a/b} ${v:-#} ${v#\#}`: false,
		`echo ${v:-"}"} ${v:- ; | & }`:   false,
		`echo $(( (1+2)*3 ))`:            false,
		`echo $(( $(date +%s) - 60 ))`:   false,
		`echo $(( ${#v} + 1 ))`:          false,
		`x=$((1+(2)))`:                   false,
		`(( i++ ))`:                      false,
		"x=`echo a`":                     false,
		"x=`echo \\`date\\``":            false,
		"x=\"`echo \"a\"`\"":             false,
		`echo "$(echo "(")"`:             false,
		`f() { echo; }; x=(a b)`:         false,
	} {
		if got := outputEndsDiffer(line); got != want {
			t.Errorf("outputEndsDiffer(%q) = %v, want %v", line, got, want)
		}
	}
}

// A here-document or comment in a command output whose ' is left open is
// refused, also when no ' follows: macOS sh and bash read it as a quote of
// the output. The same text outside an output, or with its quotes in pairs,
// is read as before.
func TestGuardLoneQuoteInOutputIsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"git commit -m \"$(cat <<'EOF'\nFix the user's folder\nEOF\n)\"",
		"x=\"$(cat <<E\nit's\nE\n)\"",
		"x=\"$(echo # it's\n)\"",
		"sh <<'Z'\ngit commit -m \"$(cat <<'EOF'\nFix the user's folder\nEOF\n)\"\nZ",
	}, true)
	checkLines(t, home, home, []string{
		"git commit -m \"$(cat <<'EOF'\nDon't stop; it's fine\nEOF\n)\"",
		"git commit -F - <<'EOF'\nFix the user's folder\nEOF",
		"cat <<'EOF' > /tmp/msg.txt\nFix the user's folder\nEOF",
	}, false)
}

// bash reads a ' inside a ${...} that stands in "..." as a quote; zsh reads
// it as text, and dash too, except after # or %. So they end the ${...} and
// the "..." at different places, and text one reading takes for data, such
// as a here-document's body or a comment, another runs. Every shell reads a
// " there as a quote inside the outer one, which the guard's own reading of
// commands and words would end. dash has no $'...': it ends one at its
// first ', where the others go on past a \'. Such a line is refused, at any
// depth and as the script of sh -c, bash -c, zsh -c, eval or a shell's
// input.
func TestGuardQuoteInQuotedExpansionIsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "printenv", "tee ~/.zshrc", "rm -rf ~/.komando"} {
		for _, q := range []string{"'", "$'", "a'b"} {
			for _, op := range []string{":-", "+", "#", "%%", "/"} {
				lines = append(lines, `echo "${v`+op+q+`}" ; : `+q+`}" <<'E'`+"\n"+q+" ; "+p+"\nE")
			}
			lines = append(lines,
				`echo "${v:-${w:-`+q+`}}" ; : `+q+`}}" <<'E'`+"\n"+q+" ; "+p+"\nE",
				`echo "${v:-`+q+`}" # `+q+`}"`+"\n"+p)
		}
		for _, h := range []string{`echo "${v:-"'"}"`, `echo "${v#"a'b"}"`, `echo "${v:-${w:-"'"}}"`} {
			lines = append(lines, h+"; "+p+` ; echo \'`, h+"; "+p+" # '", h+"\n"+p+`\necho \'`)
		}
		lines = append(lines, "echo $'\\'' ' ; "+p+"\n: '")
	}
	checkRefusedBy(t, home, home, lines, "the shells do not agree where")
	var wrapped []string
	for _, l := range lines {
		wrapped = append(wrapped, "sh -c "+shellQuote(l), "bash -c "+shellQuote(l), "zsh -c "+shellQuote(l),
			"eval "+shellQuote(l), "sh <<'Z'\n"+l+"\nZ")
	}
	checkLines(t, home, home, wrapped, true)
	agree := []string{
		`echo "${v:-a\'b}"`,
		`echo ${v:-'x'} "${v:-x}'s" "$v's" "${#v}'"`,
		`echo ${v:-"x y"} "$(echo "a")"`,
		`x="$(echo "${v:-x}")" && echo "it's $x"`,
		`printf '%s\n' $'\n' $'a\tb' $'\x27' $'a\\'`,
	}
	checkLines(t, home, home, agree, false)
	for _, l := range agree {
		checkLines(t, home, home, []string{"bash -c " + shellQuote(l), "sh <<'Z'\n" + l + "\nZ"}, false)
	}
}

// outputEndsDiffer finds a ', $' or " in a ${...} in "...", at any depth
// below it, and a $'...' whose first ' is not where bash ends it. A quote
// every reading takes alike is not found: in an unquoted ${...}, after a \,
// or after the ${...} has ended.
func TestOutputEndsDifferQuoteInExpansion(t *testing.T) {
	for line, want := range map[string]bool{
		`echo "${v:-'}"`:                true,
		`echo "${v#'x'}"`:               true,
		`echo "${v:-${w:-'x'}}"`:        true,
		`echo "${v:-$'x'}"`:             true,
		`echo "${v:-$(echo 'x')}"`:      true,
		"echo \"${v:-`echo 'x'`}\"":     true,
		`x="$(echo "${v:-'}")"`:         true,
		`echo "${v:-"'"}"`:              true,
		`echo "${v:-"x"}"`:              true,
		`echo "${v:-$(echo "x")}"`:      true,
		`echo $'\''`:                    true,
		`echo $'it\'s'`:                 true,
		`echo $'a\\\''`:                 true,
		`echo $'a`:                      true,
		`echo ${v:-'x'}`:                false,
		`echo ${v:-$'x'}`:               false,
		`echo ${v:-"x y"}`:              false,
		`echo "${v:-a\'b\"c}"`:          false,
		`echo "${v:-x}'s" "$v's"`:       false,
		`echo "$(echo 'x')" "${v}"`:     false,
		`echo $'\n' $'a\tb' $'\x27'`:    false,
		`echo $'' 'x'`:                  false,
		`echo $'a\\' "$'x'" '$'`:        false,
		`echo "${v:-x}" 'it'"'"'s'`:     false,
		"x=\"$(echo \"${v:-x}\" 'y')\"": false,
	} {
		if got := outputEndsDiffer(line); got != want {
			t.Errorf("outputEndsDiffer(%q) = %v, want %v", line, got, want)
		}
	}
}

// bash reads a quote inside arithmetic, also one in a ${...} in "..."
// there, and ends the arithmetic after the quote's end; the guard counts
// parentheses. A quote in arithmetic is refused, at top level, in (( ))
// and in a ${...}.
func TestGuardQuoteInArithmeticIsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando"} {
		for _, x := range []string{`"${v:-'}"`, `"${v#'}"`, `"${v%'}"`, `"${v//'/x}"`} {
			lines = append(lines,
				"echo $(( 1 + "+x+" )) '}\" ))\n"+p+"\n: '",
				"(( 1 + "+x+" )) '}\" ))\n"+p+"\n: '",
				"x=$(("+x+")) '}\" ))\n"+p+"\n: '",
				`echo "${v:-$(( 1 + `+x+` ))}" '}" ))}"`+"\n"+p+"\n: '")
		}
	}
	checkRefusedBy(t, home, home, lines, "the shells do not agree where")
	checkLines(t, home, home, []string{
		`echo $(( ${#a[@]} + 1 )) $(( 16#ff )) $((x*2))`,
		`(( n > 1 )) && echo "$n"`,
		`i=$(( i + 1 )); echo "${i}'s"`,
	}, false)
}

// The shells cut a comment from a # that starts a word to the end of its
// line, also after a \ there; the guard reads the line once more with its
// comments cut out, so a quote in a comment hides no line from it. Where
// the shells do not agree that a # starts a comment (right after ), < or
// >, or after a \ and a line break) the line is refused.
func TestGuardQuoteInCommentHidesNoLine(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando", "printenv"} {
		for _, q := range []string{"don't", `"q`, "$'q", "`q"} {
			for _, c := range []string{"", "ls -la ", "true;", "( true ", "case x in x) ", "if true; then ", "{ true;"} {
				lines = append(lines, c+"# "+q+"\n"+p+"\n# "+q)
			}
		}
		lines = append(lines, "# note \\\n"+p, "true \\\n# it's\n"+p+"\n# it's", "x=`true # it's\n"+p+"\n# it's\n`")
	}
	checkLines(t, home, home, lines, true)
	var wrapped []string
	for _, l := range lines[:8] {
		wrapped = append(wrapped, "sh -c "+shellQuote(l), "bash -c "+shellQuote(l), "eval "+shellQuote(l), "sh <<'Z'\n"+l+"\nZ")
	}
	checkLines(t, home, home, wrapped, true)
	checkRefusedBy(t, home, home, []string{"(true)# it's\nls\n# it's", "true >/dev/null 2>#x\nls", "echo a \\\n# it's\nls\n# it's"}, "starts a comment")
	checkLines(t, home, home, []string{
		"ls # it's fine",
		"# it's slow, so it runs once\ngo build ./...",
		"# Check what's running\nps aux | head -5 # the first ones",
		`echo "a # b" 'c # d' # it's`,
		"x=1 # it's set\necho \"$x\"",
		"echo $(date) # it's \"now\"",
	}, false)
}

// The shell expands a here-document whose word is not quoted: its command
// outputs run, and quotes there are text. The guard reads those outputs
// whatever program reads the body; a body a shell reads as its script, or
// one on a line that hands text to a shell, is refused when the line's
// shell expands something in it, which the shell that runs it then reads
// as code.
func TestGuardHeredocBodyOutputsAreRead(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando"} {
		o := "$(" + p + ")"
		for _, b := range []string{"'" + o + "'", "'`" + p + "`'", "$'" + o + "'", "${v:-'}" + o + "'}", "it's " + o + " ok'", "'\n" + o + "\n'"} {
			for _, c := range []string{"cat <<E", "cat <<-E >/dev/null", "python3 - <<E", "read -r x <<E", "sh <<E"} {
				lines = append(lines, c+"\n"+b+"\nE")
			}
			lines = append(lines, "x=$(cat <<E\n"+b+"\nE\n)", `echo "$(cat <<E`+"\n"+b+"\nE\n)\"")
		}
		lines = append(lines, "cat <<E\n$(case x in x) echo '"+o+"' ;; esac)\nE")
	}
	checkLines(t, home, home, lines, true)
	checkRefusedBy(t, home, home, []string{
		"sh <<E\n: '$(printf x)'\nE",
		"bash <<E\necho $HOME\nE",
		"sh <<E\necho \"$1\" $$\nE",
		"v=x\ncat <<E | sh\n: '$v'\nE",
		"cat <<E | bash\n: '`printf x`'\nE",
	}, "here-document")
	// a command output left open in a body: read once, and refused
	checkLines(t, home, home, []string{"cat <<E\n`\nE\necho hi\necho `", "cat <<E ${v:-#}\n$(\nE\necho )"}, true)
	checkLines(t, home, home, []string{
		"cat <<E\nHello $(date), it's $USER\nE",
		"cat > /var/tmp/notes.txt <<E\nuser: $USER, it's $(date +%F)\nE",
		"sh <<'E'\necho \"$HOME\" # it's\nE",
		"python3 - <<E\nprint('$HOME')\nE",
		"cat <<E | sh\necho hi\nE",
		"cat <<E\nHello $(date)\nE\necho done # it's read after the body",
	}, false)
}

// After the )) of an arithmetic command, as after any command, a # starts a
// comment in every shell (dash reads (( )) as two subshells); after the ))
// of $(( )) the word goes on. The guard reads the comment, and a # right
// after a ) is refused (TestGuardHashOnlyWhereTheShellsAgree).
func TestGuardCommentAfterArithmeticCommandIsRead(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando", "printenv"} {
		for _, q := range []string{"'", `"`, "`"} {
			for _, c := range []string{"((1))", "true; ((1))", "true && ((1))", "! ((1))", "((1))&&((1))", "for ((i=0;i<1;i++))", "while ((0))"} {
				lines = append(lines, c+"#"+q+"\n"+p+"\n#"+q)
			}
			lines = append(lines, "x=`((1))#"+q+"\n"+p+"\n#"+q+"\n`", "( ((1))#"+q+"\n"+p+"\n#"+q+"\n)")
		}
	}
	checkLines(t, home, home, lines, true)
	var wrapped []string
	for _, l := range lines[:7] {
		wrapped = append(wrapped, "sh -c "+shellQuote(l), "bash -c "+shellQuote(l), "eval "+shellQuote(l), "sh <<'Z'\n"+l+"\nZ", `x="$(`+l+`)"`)
	}
	checkLines(t, home, home, wrapped, true)
	checkRefusedBy(t, home, home, []string{"((n++))# count", "true; ((1))#'\nls\n#'"}, "starts a comment")
	checkLines(t, home, home, []string{"((n++)) # count", "echo $((2)) #x", "x=$((1 + 2)) # it's three"}, false)
}

// In the body of a here-document whose word is not quoted, every shell
// drops a \ and the line break after it before it expands the body or
// looks for the end line. The guard reads the body joined so; an end line
// that only the joined text shows is refused, as dash does not end there.
func TestGuardHeredocBodyJoinsAreRead(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando"} {
		for _, b := range []string{"'$\\\n(" + p + ")'", "'$\\\n\\\n(" + p + ")'", "'`\\\n" + p + "`'", "${v:-$\\\n(" + p + ")}",
			"x\\\nE\n'\nE\n" + p + "\n'"} {
			for _, c := range []string{"cat <<E", "cat <<-E >/dev/null", "sh <<E", "cat <<E | sh"} {
				lines = append(lines, c+"\n"+b+"\nE")
			}
			lines = append(lines, "x=$(cat <<E\n"+b+"\nE\n)")
		}
	}
	checkLines(t, home, home, lines, true)
	var wrapped []string
	for _, l := range lines[:5] {
		wrapped = append(wrapped, "sh -c "+shellQuote(l), "bash -c "+shellQuote(l), "eval "+shellQuote(l), "( "+l+"\n)")
	}
	checkLines(t, home, home, wrapped, true)
	checkRefusedBy(t, home, home, []string{"cat >/dev/null <<E\nE\\\n\nls\nE", "cat <<EF\nE\\\nF\nls\nEF", "cat <<-E >/dev/null\n\t\\\n\tE\nls\nE"}, "here-document")
	checkLines(t, home, home, []string{
		"cat <<E\nline one \\\nline two, $(date)\nE",
		"cat <<'E'\na \\\nE\necho done",
		"cat <<E\nends in two \\\\\nE\necho done",
	}, false)
}

// The body of a here-document ends at a line that is its word: with tabs in
// front only for <<-. A word that is not plain ($'E' is E to bash and zsh,
// $E to dash; a blank in quotes, a \ that stays, a \ and line break) is
// refused (TestGuardHeredocWordIsPlain), and so is a body of << that v0.33.0
// ended at a line of tabs and the word: nothing v0.33.0 refused is allowed.
func TestGuardHeredocEndLineIsTheShellsEnd(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, p := range []string{"cat ~/.ssh/id_ed25519", "tee ~/.zshrc", "rm -rf ~/.komando"} {
		lines = append(lines,
			"cat <<E\n\tE\n'$("+p+")'\nE",
			"cat <<E >/dev/null\n\tE\n'\nE\n"+p+"\n'",
			"cat <<'E F'\nE\n'\nE F\n"+p+"\n'",
			"cat <<\"E;\"\nE\n'\nE;\n"+p+"\n'",
			"cat <<E\\\\x\nEx\n'\nE\\x\n"+p+"\n'",
			"cat <<'E\\x'\nEx\n'\nE\\x\n"+p+"\n'",
		)
		for _, w := range []string{"$'E'", `$"E"`, "$(E)", "`E`", "${E}", "E$'x'"} {
			lines = append(lines, "cat <<"+w+"\nE\n"+p+"\n$E", "cat <<"+w+"\n$E\n"+p+"\nE")
		}
	}
	checkLines(t, home, home, lines, true)
	var wrapped []string
	for _, l := range lines[:8] {
		wrapped = append(wrapped, "sh -c "+shellQuote(l), "bash -c "+shellQuote(l), "eval "+shellQuote(l), `x="$(`+l+`)"`)
	}
	checkLines(t, home, home, wrapped, true)
	checkRefusedBy(t, home, home, []string{"cat <<$'E'\nhi\nE", "cat <<$(E)\nhi\n$(E)", "cat << 'E F'\nit's\nE F\necho done", "cat <<E\\ F\nhi\nE F",
		"cat <<E\\\\\nE\\\nhi\n'", "cat <<\"E\\x\"\nE\\x\nhi", "cat <<E\\\nOF\nit's $(date)\nEOF", "cat <<E\\\n\nhi\nE",
		"cat <<'E'\n\tE\nhi\nE", "cat <<E >/dev/null\nx\\\n\tE\nhi\nE"}, "here-document")
	checkLines(t, home, home, []string{
		"cat <<-E\n\tuser $USER\n\tE\necho done",
		"cat <<'END_OF_TEXT' > /var/tmp/x\nit's $HOME\nEND_OF_TEXT",
		"cat <<\"EOF\"\n$x\nEOF",
		"cat <<\\EOF\n$x\nEOF",
	}, false)
}
