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
		`echo "${v:-"("}"`:               false,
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
