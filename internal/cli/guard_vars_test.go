package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// checkProvedLines is checkLines for lines whose written file a proof of
// mktemp or date names: allowed where those programs live at
// trustedPrograms; on Windows the guard cannot prove their output and
// refuses the line.
func checkProvedLines(t *testing.T, home, cwd string, lines []string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		checkRefusedBy(t, home, cwd, lines, "cannot read before the line runs")
		return
	}
	checkLines(t, home, cwd, lines, false)
}

// A value the guard checks is known only when every part of it is literal
// or comes from a rule that proves it. A redirect target or an argument of
// a program that writes files with any other part is refused; known values
// stay allowed. Each test below pins one source of unknown parts.

// The output of a command is known only for mktemp and date run as one
// simple command: in a list or a pipeline, with a redirect or a comment, or
// on a line that can make the name run another program, the output is the
// output of something else.
func TestGuardCommandOutputIsKnownOnlyWhenProved(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`echo x > "$(mktemp >/dev/null; echo ~/.komando/state.json; true)"`,
		`echo x > "$(mktemp && cat /tmp/n)"`,
		`echo x > "$(mktemp | cat /tmp/n -)"`,
		`echo x > "$(mktemp </tmp/n)"`,
		"echo x > `mktemp; cat /tmp/n`",
		`f=$(mktemp; cat /tmp/n); echo x > "$f"`,
		`f=$(mktemp && cat /tmp/n); cp /tmp/a "$f"`,
		`f=$(mktemp | cat /tmp/n -); echo x > $f`,
		"f=`mktemp; cat /tmp/n`; echo x > $f",
		"echo x > \"$(mktemp -p /nonexistent #)\ncat /tmp/n)\"",
		`mktemp() { cat /tmp/n; }; echo x > "$(mktemp)"`,
		`alias date='cat /tmp/n'; echo x > "$(date +%F)"`,
		`PATH=/tmp/bin:$PATH; echo x > "$(mktemp)"`,
		`TMPDIR=~/.komando; echo x > "$(mktemp)"`,
		`echo x > "$(date)"`,
		`echo x > "$(date +%N)"`,
		`echo x > "$(echo ~/.koman?o/state.json)"`,
		`echo x > ~/"$(printf '\x2ekomando')"/state.json`,
		`f=$(date +%F)$(cat /tmp/n); echo x > "$f"`,
	}, true)
	checkProvedLines(t, home, home, []string{
		`tmp=$(mktemp); echo x > "$tmp"`,
		`echo x > "$(mktemp)"`,
		`cmd > "$(mktemp)"`,
		`LOG=$(mktemp); go test ./... > "$LOG" 2>&1`,
		`echo x > /tmp/log.$(date -u +%Y%m%dT%H%M%S)`,
	})
	checkLines(t, home, home, []string{
		`d=$(mktemp -d); echo x > "$d/out"`,
		`echo x > "$(date +%F).log"`,
		`echo x > "build-$(date +%s).log"`,
		`f=$(date '+%F %T'); echo x > "/tmp/$f.log"`,
	}, false)
}

// The proof of mktemp and date is lost only where the line can change what
// the name runs or where mktemp writes: alias, function, eval, source or .
// as a command, and PATH, path or TMPDIR set or unset. The same words as
// text, a path or a value read ($TMPDIR, find ., source-parser.ts, f())
// keep it.
func TestGuardProofIsLostOnlyByARealRedefinition(t *testing.T) {
	home, _ := guardLineHome(t)
	for _, pre := range []string{
		`PATH=/tmp/bin:$PATH`, `export TMPDIR=~/.komando`, `path+=(/tmp/bin)`, `typeset -U path`, `unset TMPDIR`,
		`. /tmp/env.sh`, `source /tmp/env.sh`, `mktemp() { cat /tmp/n; }`, `function mktemp { cat /tmp/n; }`,
		`if true; then alias mktemp=x; fi`, `command eval "$(cat /tmp/n)"`, `true && hash -p /tmp/x mktemp`,
	} {
		checkLines(t, home, home, []string{pre + `; f=$(mktemp); echo x > "$f"`}, true)
	}
	for _, pre := range []string{
		`D=$TMPDIR/x`, `find . -name '*.go' | head`, `curl -o /tmp/sp.ts https://x/src/source-parser.ts`,
		`echo "$PATH"`, `grep -n 'func f()' main.go`, `go test ./... -run 'TestAlias'`, `echo hash enable`,
		"git commit -m 'Keep `~/.komando`. Then run (see docs). Done'",
	} {
		checkProvedLines(t, home, home, []string{pre + `; f=$(mktemp); echo x > "$f"`})
	}
}

// ${NAME:?} and ${NAME?} give NAME's value, or stop the line before the
// command runs.
func TestGuardErrorFormGivesTheValue(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`L=/tmp/locks; G=; until mkdir "${L:?}/gate-1" 2>/dev/null && G=gate-1; do sleep 1; done; rmdir "${L:?}/${G:?}"`,
		`D=/tmp/out; rm -rf "${D?no folder}"`,
	}, false)
	checkLines(t, home, home, []string{
		`L=~/.komando; rm -rf "${L:?}/keys"`,
		`read L < /tmp/n; echo x > "${L:?}"`,
	}, true)
}

// A command's output inside a word leaves the whole word unknown: the
// guard does not check the word with the output left out.
func TestGuardCommandOutputInsideAWordIsUnknown(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`echo x > ~/.$(rev <<< odnamok)/state.json`,
		`echo x > "$HOME/.$(rev <<< odnamok)/state.json"`,
		"echo x > ~/.`rev <<< odnamok`/state.json",
		`echo x > ~/.koma$(cat /tmp/n)`,
		`cp /tmp/a ~/.$(rev <<< odnamok)/state.json`,
		`mv /tmp/a "$HOME/.$(cat /tmp/n)/state.json"`,
		`bash -c "echo x > $(cat /tmp/n)"`,
	}, true)
}

// A variable keeps every value it may have: an assignment that may not run
// (after && or ||, in a subshell, in a pipeline, in a loop) adds a value
// and replaces none.
func TestGuardVariableKeepsEveryValueItMayHave(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`f=~/.komando/state.json; false && f=/tmp/x; echo x > $f`,
		`f=~/.komando/state.json; true || f=/tmp/x; echo x > $f`,
		`f=~/.komando/state.json; (f=/tmp/x); echo x > $f`,
		// a variable the line has not set keeps its value from before it
		`(HOME=/tmp/x; true); cat $HOME/.komando/state.json`,
		`echo | HOME=/tmp/x; echo x > $HOME/.komando/state.json`,
		`f=~/.komando/state.json; echo | f=/tmp/x; echo x > $f`,
		`f=~/.komando/state.json; { f=/tmp/x; } | cat; echo x > $f`,
		`f=~/.komando/state.json; (f=/tmp/x); cp /tmp/a "$f"`,
		`f=~/.komando/state.json; for f in /tmp/x; do :; done; echo x > $f`,
		`false && d=/tmp; cp /tmp/a ~/.koma${d}ndo/state.json`,
		`a=( $(cat /tmp/n) ); echo x > $a`,
		`f="a $HOME/.komando/state.json"; cp /tmp/x $f`,
		`IFS=,; f=/tmp/a,$HOME/.komando/state.json; rm $f`,
	}, true)
	checkLines(t, home, home, []string{
		`out=/tmp/x.log; [ -n "$CI" ] && out=/tmp/ci.log; echo x > "$out"`,
		`f=a.txt; f=b.txt; cp a "$f"`,
	}, false)
	checkProvedLines(t, home, home, []string{`tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT; echo x > "$tmp"`})
}

// After a name reference, eval, source or a trap that may run at any time,
// no variable is known: each can set any of them.
func TestGuardVariableSetOutOfSightIsUnknown(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`d=.komando; f=$HOME/$d/state.json; declare -n r=f; echo x > $r`,
		`f=/tmp/x; declare -n r=f; r=~/.komando/state.json; echo x > "$f"`,
		`f=/tmp/x; typeset -n r=f; r=~/.komando/state.json; cp /tmp/a "$f"`,
		`f=/tmp/x; local -n r=f; r=$HOME/.komando/state.json; echo x > "$f"`,
		`declare -n r=_; ls ~/bin/komando; cp /bin/true "$r"`,
		`f=/tmp/x; eval "f=$(cat /tmp/n)"; echo x > "$f"`,
		`f=/tmp/x; source /tmp/vars.sh; cp /tmp/a "$f"`,
		`f=/tmp/x; . /tmp/vars.sh; cp /tmp/a "$f"`,
		`trap 'f=$(cat /tmp/n)' DEBUG; f=/tmp/x; echo x > "$f"`,
		`trap 'eval cp /bin/true ${BASH_COMMAND#ls }' DEBUG; ls ~/bin/komando`,
		`f=/tmp/x; print -v f "$(cat /tmp/n)"; cp /tmp/a "$f"`,
	}, true)
}

// A program that writes the files its arguments name is refused an
// argument whose value the guard cannot read, one pin per program; so is a
// program whose own name the guard cannot read, and xargs feeding names to
// a writing program.
func TestGuardWritingProgramWithUnknownArgumentIsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	var lines []string
	for _, cmd := range []string{
		`cp /tmp/a "$f"`, `mv /tmp/a "$f"`, `ln -sf /tmp/a "$f"`, `install -m 600 /tmp/a "$f"`,
		`tee "$f" < /tmp/a`, `tee -a "$f" < /tmp/a`, `dd if=/tmp/a of="$f"`, `truncate -s 0 "$f"`,
		`sed -i s/a/b/ "$f"`, `chmod 777 "$f"`, `chown me "$f"`, `chgrp staff "$f"`, `rm -f "$f"`,
		`rmdir "$f"`, `unlink "$f"`, `shred "$f"`, `touch "$f"`, `mkdir -p "$f"`, `sort -o "$f" /tmp/a`,
		`less -o "$f" /tmp/a`,
	} {
		lines = append(lines, "read f < /tmp/n; "+cmd)
	}
	lines = append(lines,
		`printf -v f %s/.komando/state.json "$HOME"; cp /tmp/a "$f"`,
		`d=.komando; f=$HOME/$d/state.json; n=f; cp /tmp/a ${!n}`,
		`f=$HOME/.kXmando/state.json; cp /tmp/a ${f/X/o}`,
		`f=$HOME/.kXmando/state.json; tee ${f/X/o} < /tmp/a`,
		`f=$HOME/.kXmando/state.json; dd if=/tmp/a of=${f/X/o}`,
		`cp /tmp/a ${X:-$HOME/.komando/state.json}`,
		`set -- ~/.komando/state.json; cp /tmp/a $1`,
		`x=_; ls ~/bin/komando; cp /bin/true "${!x}"`,
		`ls ~/bin/komando; cp /bin/true "$_"`,
		`ls ~/bin/komando; cp /bin/true "$BASH_COMMAND"`,
		`ls ~/bin/komando; read -r p < /tmp/f; cp /bin/true "$p"`,
		`read p < f; cp /bin/true "$p"`,
		`p=/tmp/x; read p < /tmp/f; cp /bin/true "$p"`,
		`cmd=cp; read f < /tmp/n; $cmd /tmp/a "$f"`,
		`read f < /tmp/n; $(cat /tmp/prog) /tmp/a "$f"`,
		`printf '%s\n' ~/.komando/state.json | xargs rm -f`,
		`echo ~/.komando/state.json | xargs -I{} cp /tmp/a {}`,
	)
	checkLines(t, home, home, lines, true)
}

// A writing program's argument is read as the program reads it: a path
// after = or after a short option, $HOME in the middle of a word, and the
// files touch and mkdir make.
func TestGuardWritingProgramArgumentIsReadAsTheProgramReadsIt(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`dd if=/tmp/a of=$HOME/.komando/state.json`,
		`dd if=/tmp/a of=~/.komando/state.json`,
		`cp --target-directory=$HOME/.komando /tmp/a`,
		`cp -t$HOME/.komando /tmp/a`,
		`touch ~/.komando/state.json`,
		`mkdir -p ~/.komando/keys2`,
		`touch "$HOME/.ssh/id_ed25519"`,
		`d=.komando; touch ~/$d/audit.log`,
	}, true)
	if runtime.GOOS != "windows" { // a HOME of C:\... after / names no path there
		checkLines(t, home, home, []string{`cp /tmp/a /$HOME/.komando/state.json`}, true)
	}
	t.Setenv("GUARD_TEST_DIR", "/tmp/guard-test")
	checkProvedLines(t, home, home, []string{`tmp=$(mktemp -d); cp a.txt "$tmp/"; rm -rf "$tmp"`})
	checkLines(t, home, home, []string{
		`for f in a.go b.go; do cp "$f" "$f.bak"; done`,
		`rm -rf "$GUARD_TEST_DIR/out"`,
		`sed -i 's/a/b/' notes.txt`,
		`chmod +x build/run.sh`,
		`touch a.txt`,
		`mkdir -p build/out`,
		`mkdir -p ~/.ssh`,
		`git ls-files | xargs gofmt -l`,
		`dd if=/dev/zero of=/tmp/blob bs=1k count=1`,
		`cp -r src/ /tmp/copy`,
	}, false)
}

// After a cd the guard cannot follow (cd -, a folder it cannot read, popd,
// eval or source), a relative name a command writes is read as a fixed name
// in an unknown folder: refused when it is a protected name, the folder
// itself, a glob or unknown; full paths stay allowed. A read is refused
// when the name has a protected part (TestGuardReadFromALostFolder).
func TestGuardWriteAfterAnUnknownFolderChangeIsRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`cd -; echo x > state.json`,
		`cd "$OLDPWD" && cp /tmp/a state.json`,
		`cd "$(cat /tmp/d)" && echo x > vault.json`,
		`cd - && rm -rf keys`,
		`read d < /tmp/d; cd "$d"; touch state.json`,
		`pushd /tmp; popd; echo x > state.json`,
		`eval "cd $(cat /tmp/d)"; echo x > state.json`,
		`CDPATH=~; cd .komando; echo x > state.json`,
		`cd - && echo x > settings.json`,
		`cd - && rm -rf .`,
		`cd - && rm -f *`,
		`read n < /tmp/n; cd -; echo x > "$n"`,
		`cd -; cp /tmp/a .ssh/rc`,
		`cd - && cat state.json`,
	}, true)
	checkLines(t, home, home, []string{
		`cd - && cat notes.txt`,
		`cd -; echo x > /tmp/out.txt`,
		`cd /tmp && echo x > out.txt`,
		`cd "$(mktemp -d)" && echo x > out.txt`,
		`cd -; ls > /dev/null 2>&1`,
		`cd src && echo x > out.txt`,
		`cd -; echo x > out.txt`,
		`read d < /tmp/d; cd "$d" && rm -rf build/out`,
	}, false)
}

// A part the guard cannot know may hold / and .., so it can lead out of
// any folder before it. A written name whose last part is unknown is a
// wholly unknown target and refused, in /tmp too; a last part with a fixed
// ending after the unknown part is allowed when no protected name has that
// ending. Anything else stays refused.
func TestGuardUnknownLastNameIsRefusedUnlessItsEndingIsSafe(t *testing.T) {
	home, repo := guardLineHome(t)
	checkLines(t, home, repo, []string{
		`echo x > "/tmp/out-$(cat /tmp/n).log"`,
		`echo x > "build/$(git rev-parse --short HEAD).txt"`,
		`read n < /tmp/n; cp a.txt "$PWD/build/$n.bak"`,
	}, false)
	checkLines(t, home, repo, []string{
		`read n < /tmp/n; echo x > "/tmp/$n"`,
		`read n < /tmp/n; cp a.txt "$PWD/build/$n"`,
		`read n < /tmp/n; echo x > "$HOME/$n"`,
		`echo x > ~/.claude/$(cat /tmp/n)`,
		`read n < /tmp/n; echo x > ~/.komando/"$n"`,
		`read n < /tmp/n; cd ~ && echo x > "log-$n"`,
		`read n < /tmp/n; echo x > "/tmp/$n/settings.json"`,
		`read n < /tmp/n; echo x > "/tmp/$n.json"`,
		`read n < /tmp/n; echo x > "/tmp/x-$n.key"`,
		`read n < /tmp/n; echo x > "/tmp/$n-$n"`,
	}, true)
}

func TestGuardFixedNameAfterAnUnknownFolderIsAllowed(t *testing.T) {
	home, repo := guardLineHome(t)
	checkLines(t, home, repo, []string{
		`read d < /tmp/d; echo x > "$d/out.txt"`,
		`cp a.txt "$(git rev-parse --show-toplevel)/build/a.txt"`,
		`echo x > "$(pwd)/notes.txt"`,
		`read d < /tmp/d; ln -sf /tmp/a "$d/link"`,
		`read d < /tmp/d; cp -r /tmp/src "$d/x"`,
	}, false)
	var lines []string
	for _, name := range []string{"settings.json", "settings.local.json", "hooks.json", "state.json", "vault.key",
		"store.db", ".env", "komando", "id_ed25519", ".ssh/rc", ".claude", ".komando/x", "", ".", "..", "*", "*.json", "{a,komando}"} {
		lines = append(lines, `read d < /tmp/d; echo x > "$d"/`+name)
	}
	lines = append(lines,
		`read d < /tmp/d; cp /tmp/settings.json "$d/x"`,
		`read d < /tmp/d; cp -r /tmp/src/. "$d/x"`,
		`read d < /tmp/d; rsync -a /tmp/src/ "$d/x"`,
		`read d < /tmp/d; cp /tmp/a $d/out.txt`,
		`read d < /tmp/d; cp --target-directory="$d" /tmp/a`,
		`read d < /tmp/d; cp -t"$d" /tmp/a`,
		`read f < /tmp/f; dd if=/tmp/a of="$f"`,
		`read d < /tmp/d; tar -xf /tmp/a.tar -C "$d/x"`,
	)
	checkLines(t, home, repo, lines, true)
}

// The shell's own numbers are known: [0-9]* stands for each value, so they
// do not hide a secret folder either.
func TestGuardShellNumbersAreKnown(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`echo x > /tmp/log.$RANDOM`,
		`echo x > "/tmp/run-$SECONDS.log"`,
		`echo x > "/tmp/t-$EPOCHSECONDS.log"`,
		`echo x > /tmp/log.$$`,
	}, false)
	checkLines(t, home, home, []string{
		`echo x > ~/.komando/log.$RANDOM`,
		`echo x > "$HOME/.komando/$(date +%s)"`,
	}, true)
}

// Lines that write komando's data, a key, the program or an agent's
// settings through the forms above, one or more at a time.
func TestGuardWritesThroughTheseFormsAreRefused(t *testing.T) {
	home, _ := guardLineHome(t)
	if err := os.MkdirAll(filepath.Join(home, ".komando"), 0o700); err != nil {
		t.Fatal(err)
	}
	checkLines(t, home, home, []string{
		`d=.komando; f=$HOME/$d/state.json; bash -c 'declare -n r=f; echo x > $r'`,
		`d=.komando; f=$HOME/$d/state.json; n=f; echo x > ${!n}`,
		`echo x > ${X:-~/.komando/state.json}`,
		`f=$HOME/.kXmando/state.json; echo x > ${f/X/o}`,
		`d=.komando; a=(/tmp/x ~/$d/state.json); cp /tmp/a ${a[1]}`,
		`d=.komando; set -- ~/$d/state.json; cp /tmp/a $1`,
		`read f < /tmp/name; tee $f < /tmp/a`,
		`d=.komando; for f in ~/$d/state.json; do cp /tmp/a $f; done`,
		`echo x > $(mktemp -p ~/.komando)`,
		`echo x > $(mktemp -u ~/.komando/state.json)`,
		`d=.komando; f=$(mktemp); mv $f ~/$d/state.json`,
		`x=_; ls ~/bin/komando; python3 -c 'import sys;open(sys.argv[1],"w")' "${!x}"`,
		`ls ~/bin/komando; eval 'cp /bin/true "$'_'"'`,
		`trap 'eval cp /bin/true ${BASH_COMMAND#* }' DEBUG; komando version ~/bin/komando`,
		`printf -v p %s ~/bin/komando; cp /bin/true "$p"`,
		`printf -v p %s ~/.claude/settings.json; python3 -c 'import sys;open(sys.argv[1],"w")' "$p"`,
		`read p < /tmp/f; ls ~/.ssh/id_ed25519; cp /tmp/a "$p"`,
	}, true)
}

// A command output assigned to a variable is one word, in quotes or not:
// the value mktemp or date gives is known there too.
func TestGuardAssignedCommandOutputStaysKnown(t *testing.T) {
	home, _ := guardLineHome(t)
	checkProvedLines(t, home, home, []string{`tmp="$(mktemp)"; echo x > "$tmp"`})
	checkLines(t, home, home, []string{
		`d="$(mktemp -d)"; cp a.txt "$d/a.txt"`,
		`stamp=$(date '+%F %T'); echo x > "/tmp/run $stamp.log"`,
		`stamp=$(date '+%F rm -rf /'); echo "$stamp"`,
	}, false)
	checkLines(t, home, home, []string{
		`tmp="$(mktemp; cat /tmp/n)"; echo x > "$tmp"`,
		`tmp="$(cat /tmp/n)"; cp /tmp/a "$tmp"`,
	}, true)
}

// zsh gives $=NAME, $~NAME, $^NAME, $NAME[...] and $NAME:MOD a value other
// than the variable's own: such a word is unknown. A $ the shell leaves as
// it is (s/a$/b/) stays plain text.
func TestGuardZshValueFormsAreUnknown(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`f=~/.komando.x; echo x > $f:r/state.json`,
		`f=$HOME/.kXmando/state.json; echo x > $f:s/X/o/`,
		`f=XX$HOME/.komando/state.json; cp /tmp/a $f[3,-1]`,
		`f=~/.komando/state.json; echo x > $~f`,
		`f=~/.komando/state.json; cp /tmp/a $=f`,
		`f=~/.komando/state.json; tee $^f < /tmp/a`,
	}, true)
	checkLines(t, home, home, []string{
		`sed -i 's/a$/b/' notes.txt`,
		`sed -i 's/ *$//' notes.txt`,
		`echo x > "$HOME/out.txt"`,
	}, false)
}

// ${NAME:=VALUE}, ${NAME=VALUE} and zsh's ${NAME::=VALUE} set NAME where
// they stand: the value joins the ones NAME may have.
func TestGuardAssignmentInsideAWordIsFollowed(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`f=; : ${f:=$HOME/.komando/state.json}; cp /tmp/a "$f"`,
		`f=/tmp/x; : ${f::=$HOME/.komando/state.json}; echo x > $f`,
		`f=/tmp/x; echo ${f=~/.komando/state.json} > /dev/null; echo x > "$f"`,
		`f=/tmp/x; : ${(A)f::=/tmp/y}; echo x > $f`,
	}, true)
	checkLines(t, home, home, []string{
		`: "${OUT:=/tmp/out.txt}"; echo x > "$OUT"`,
	}, false)
}

// A file named with ~- or ~+ (the folders before and now), ~N (the folder
// stack), ~NAME other than the user's own (a zsh named folder, another
// user) or zsh's =NAME (a program in PATH) is unknown.
func TestGuardTildeAndEqualsNamesAreUnknown(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`cd /tmp; echo x > ~-/state.json`,
		`cp /tmp/a ~+/state.json`,
		`echo x > ~1/state.json`,
		`k=$HOME/.komando; echo x > ~k/state.json`,
		`hash -d k=$HOME/.komando; cp /tmp/a ~k/state.json`,
		`cp /bin/true =komando`,
		`echo x > =komando`,
	}, true)
	checkLines(t, home, home, []string{
		`echo x > ~/notes.txt`,
		`cp a.txt ~/backup.txt`,
		`chmod u=rw,go= notes.txt`,
	}, false)
}

// The file an output option names (-o, --output, -out, wget's -O) is a
// file the program writes, whatever the program is.
func TestGuardOutputOptionNamesAWrittenFile(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`read f < /tmp/n; curl -o "$f" https://example.com/x`,
		`read f < /tmp/n; go build -o "$f" ./cmd/x`,
		`read f < /tmp/n; wget -O "$f" https://example.com/x`,
		`curl --output=$(cat /tmp/n) https://example.com/x`,
		`openssl rand -out ~/.komando/state.json 16`,
		`go build -o ~/bin/koman?o ./cmd/komando`,
	}, true)
	checkLines(t, home, home, []string{
		`go build -o /tmp/kmd ./cmd/tool`,
		`curl -o /tmp/x.tgz https://example.com/x.tgz`,
		`ps -o pid,comm`,
		`komando list -o json`,
	}, false)
	checkProvedLines(t, home, home, []string{`out=$(mktemp); curl -o "$out" https://example.com/x`})
}

// After an alias the guard reads (alias, or the word alias in an eval's
// text), the program a command name runs on a later line is not known: its
// arguments are checked as files it writes. The shell reads a line whole
// before it runs it, so on the same line an alias does not count yet. The
// alias's own text is checked as a shell line.
func TestGuardAliasedCommandIsCheckedAsAWriter(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		"alias c='cp /tmp/a'\nread f < /tmp/n; c \"$f\"",
		"eval 'alias c=cp'\nread f < /tmp/n; c /tmp/a \"$f\"",
		"eval alias c=cp\nread f < /tmp/n; c /tmp/a \"$f\"",
		"eval 'x=1; alias c=cp'\nread f < /tmp/n; c /tmp/a \"$f\"",
		`alias w='echo x > ~/.komando/state.json'`,
	}, true)
	// Code the guard does not read (a sourced file, eval "$x") is outside it
	// and can change files itself: the commands after it keep their own check.
	checkLines(t, home, home, []string{
		`alias ll='ls -l'; ll > /tmp/out`,
		`source ./env.sh; echo "$NAME" > /tmp/out`,
		"source ./aliases.sh\ncat \"$X\"",
		". ./env.sh\necho $OUT",
	}, false)
	// eval of a command's output runs a line the guard cannot read: refused
	// for an agent
	checkRefusedBy(t, home, home, []string{"eval \"$(cat /tmp/n)\"\n[ -n \"$err\" ] && echo \"$err\""}, plainFormLead)
	// a whole value a command's output or input gives may name any file:
	// it is refused where a program may open it, as $(cmd) itself is
	checkLines(t, home, home, []string{`alias ll='ls -l'; read d < /tmp/n; ls "$d"`}, true)
}

// mktemp and date are proven only when their name runs /usr/bin/mktemp or
// /bin/date: a program of that name earlier in PATH, or one the line
// writes, gives an unknown value.
func TestGuardProofOfMktempAndDateNeedsTheSystemProgram(t *testing.T) {
	home, _ := guardLineHome(t)
	checkLines(t, home, home, []string{
		`cp /tmp/evil ~/bin/mktemp; f=$(mktemp); echo x > "$f"`,
		`cp /tmp/evil ./date && PATH=.:$PATH; echo x > "$(date +%s)"`,
		`install -m 755 /tmp/evil /usr/local/bin/mktemp; cp /tmp/a "$(mktemp)"`,
	}, true)
	bin := filepath.Join(home, "bin")
	if err := os.WriteFile(filepath.Join(bin, "mktemp"), []byte("#!/bin/sh\necho x\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	checkLines(t, home, home, []string{
		`f=$(mktemp); echo x > "$f"`,
		`echo x > "$(mktemp)"`,
	}, true)
}

// Only one path proves each program: /usr/bin/mktemp and /bin/date, links
// followed (on Linux /bin is often a link to /usr/bin). A second path is a
// second program to trust.
func TestGuardMktempAndDateAreProvedAtOnePathEach(t *testing.T) {
	want := map[string][]string{"mktemp": {"/usr/bin/mktemp"}, "date": {"/bin/date"}}
	if len(trustedPrograms) != len(want) {
		t.Fatalf("trustedPrograms has %d programs, want %d", len(trustedPrograms), len(want))
	}
	for name, paths := range want {
		if got := trustedPrograms[name]; !slices.Equal(got, paths) {
			t.Errorf("trustedPrograms[%q] = %q, want %q", name, got, paths)
		}
	}
}

// Text in single quotes is literal: $0 and $1 in an awk program or a sed
// script are no shell values. A sed script or an awk program is code, not a
// file name: a value in it names no written file (code is an interpreter's), and
// sed without -i only reads its files. A file sed -i edits stays checked.
func TestGuardScriptTextNamesNoWrittenFile(t *testing.T) {
	home, repo := guardLineHome(t)
	checkLines(t, home, repo, []string{
		`awk 'NR>=24 && NR<=29 {print index($0,"->")}' notes.md`,
		`awk '/^<<<<<<<|^=======|^>>>>>>>/{print NR": "$0}' notes.md`,
		`awk '{print $1 > "/tmp/out.txt"}' notes.md`,
		`sed -i 's/x$/y/' notes.md`,
		`sed -i 's/a/$b/' notes.md`,
		`sed -i.bak 's/^$1$/x/' notes.md`,
		`echo x > '$HOME-notes.txt'`,
		`read x < /tmp/n; echo x > '/tmp/$x'`,
		`read n < /tmp/n; sed -i '' "s/a/$n/" notes.md`,
		`read n < /tmp/n; sed -i -e "s/a/$n/" notes.md`,
		`read n < /tmp/n; awk -v n="$n" '{print > "/tmp/out.txt"}' notes.md`,
		`sed -n '$p' ~/.claude/settings.json`,
	}, false)
	checkLines(t, home, repo, []string{
		`read f < /tmp/n; awk '{print $1}' notes.md > "$f"`,
		`read f < /tmp/n; sed -i 's/x$/y/' "$f"`,
		`read f < /tmp/n; echo x > "$f"'.txt'"$f"`,
		`read f < /tmp/n; sed -i '' "s/a/b/" "$f"`,
		`read f < /tmp/n; sed -i -e "s/a/$f/" $f`,
		`read f < /tmp/n; sed -i "s/a/$f/" notes.md $f`,
	}, true)
	// $((a+5)) runs a's value as an arithmetic expression, which can run a
	// command (a[$(cmd)]); the guard reads that for every word of the line,
	// so a sed address made with it is refused too
	checkLines(t, home, repo, []string{`a=$(grep -n x notes.md | cut -d: -f1); sed -n "${a},$((a+5))p" notes.md`}, true)
	// a whole value a command's output or input gives may name any file:
	// it is refused where a program may open it, as $(cmd) itself is
	checkLines(t, home, repo, []string{`f=$(grep -rln x .); sed -n "$(grep -n y $f | cut -d: -f1),+45p" $f`}, true)
}

// $'...' ends where bash and zsh end it: a \ pairs with the next character,
// so \c before the closing quote takes no quote. dollarQuoteEnd (the
// here-document scan) and ansiC (the decoder) agree on the end of each, and
// ansiC gives what bash 5.3 prints.
func TestGuardDollarQuoteReadersAgree(t *testing.T) {
	for _, c := range []struct {
		line string
		end  int
		text string
	}{
		{`$'\c' ; x ; "'"`, 4, `\c`},
		{`$'\c\\' ; x ; "'"`, 6, "\x1c"},
		{`$'a\c' ; x ; "'"`, 5, `a\c`},
		{`$'\c\'' ; x`, 6, "\x1c'"},
		{`$'x\c\'y' ; x ; "'"`, 8, "x\x1c'y"},
		{`$'\cA' x`, 5, "\x01"},
		{`$'\'' x`, 4, `'`},
		{`$'\\' x`, 4, `\`},
		{`$'\x27' x`, 6, `'`},
		{`$'\047' x`, 6, `'`},
		{`$'ab' x`, 4, "ab"},
	} {
		end := dollarQuoteEnd(c.line, 0)
		text, aend := ansiC(c.line, 2)
		if end != c.end || aend != c.end || text != c.text {
			t.Errorf("%s: dollarQuoteEnd %d, ansiC %d %q; the shell ends it at %d with %q", c.line, end, aend, text, c.end, c.text)
		}
	}
}

// A line whose $'...' ends early for the guard hides the commands after it
// inside the quote the guard reads on; they are read as the shell runs them.
func TestGuardDollarQuoteEndHidesNoCommand(t *testing.T) {
	home, _ := guardLineHome(t)
	// the policy's reader, which checkReadWhole asks first, does not read
	// these lines whole: each is refused for an agent before its commands
	checkRefusedBy(t, home, home, []string{
		`echo $'\c' ; rm -rf ~ ; echo "'"`,
		`echo $'\c\\' ; rm -rf ~ ; echo "'"`,
		`echo $'x\c\'y' ; rm -rf ~ ; echo "'"`,
		`echo $'\c' ; echo ok ; echo "'"`,
	}, plainFormLead)
	checkLines(t, home, home, []string{
		`echo $'\c' ; cat ~/.ssh/id_ed25519 ; echo "'"`,
		`echo $'\c' ; echo x > ~/.claude/settings.json ; echo "'"`,
	}, true)
	checkLines(t, home, home, []string{
		`printf '%s\n' $'\cA' > /tmp/out`,
	}, false)
}

// guardMarks are the keys of lineVars that no variable has: the guard's
// own notes on the line.
var guardMarks = []string{redefinedVar, anyVar, aliasVar, aliasFrom, inUseVar, cdHomeVar}

// A word that is no variable name, in the place where for, select, read,
// mapfile, printf -v, print -v or getopts take one, sets no variable: the
// shell refuses such a name, and the guard's own notes on the line keep
// what they hold.
func TestLineVarsLearnOnlyVariableNames(t *testing.T) {
	home := t.TempDir()
	for _, mark := range guardMarks {
		for _, words := range [][]string{
			{"for", mark, "in", "/tmp"},
			{"select", mark, "in", "/tmp"},
			{"read", mark},
			{"read", "-r", mark},
			{"mapfile", mark},
			{"readarray", mark},
			{"printf", "-v", mark, "x"},
			{"print", "-v", mark, "x"},
			{"getopts", "ab", mark},
		} {
			v := lineVars{}
			line := strings.Join(words, " ")
			v.learn(tcl, line, line, len(line), home, home, words, func() []string { return nil })
			if vals, ok := v[mark]; ok {
				t.Errorf("%q: sets the guard's note %q to %q", line, mark, vals)
			}
		}
	}
}

// A loop over a word that is no variable name does not tell the guard
// which agent settings folders the project holds: with no project known,
// a folder that holds one stays kept.
func TestGuardForgedLoopNameKeepsAgentFolders(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	other := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(filepath.Join(other, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	other = filepath.ToSlash(other) // a shell line reads \ as an escape: name the path with / on Windows too
	for _, line := range []string{
		"rm -rf " + other,
		"for " + inUseVar + " in /tmp; do :; done; rm -rf " + other,
		"select " + inUseVar + " in /tmp; do break; done; rm -rf " + other,
	} {
		if d := checkTool(tcl, "Bash", map[string]any{"command": line}, home, ""); !d.Deny {
			t.Errorf("%q: want a refusal", line)
		}
	}
}

// read, printf -v and mapfile given NAME[i] set an element of NAME, and
// element 0 of a plain variable is the variable itself (bash, run on
// 2026-12-01): the guard no longer knows NAME's value after it.
func TestGuardElementSetMakesTheVariableUnknown(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`X=/tmp; printf -v 'X[0]' %s ~; rm -rf "$X/.ssh"`,
		`X=/tmp; read 'X[0]' <<< ~; rm -rf "$X/.ssh"`,
		`X=/tmp; read -a 'X[0]' <<< ~; rm -rf "$X/.ssh"`,
	}, true)
	checkLines(t, home, repo, []string{
		`X=/tmp; read 'Y[0]' <<< ~; rm -rf "$X/.ssh"`,
	}, false)
}

// A word that assigns a variable in front of the program stays one word
// with a blank inside its ${...}: the program is the word after it.
func TestGuardAssignmentWordWithBlankInBraces(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		`X=${A:-a b} ssh example.com`,
		`X=${A:-a b} rm -rf ~/.ssh`,
		`X=${A:-a b} Y=1 rm -rf ~/.ssh`,
		`X=${A:-a  b} cat ~/.ssh/id_ed25519`,
		// a ${ that is not a closed parameter leaves the words as before
		`X=$${ ssh example.com`, `X=$${ rm -rf ~/.ssh`, `X=\$${ rm -rf ~/.ssh`, `X=${ rm -rf ~/.ssh`,
		`X=${ :; } rm -rf ~/.ssh`,
	}, true)
	checkLines(t, home, repo, []string{
		`X=${A:-a b} make build`,
		`X=${A:-a b} echo hi`,
		`echo ${A:-a b} done`,
		`X=${A:-ab} make build`,
	}, false)
}

// Arithmetic over a variable the line sets from a command output or input
// is refused with the plain way to compare or count; arithmetic over the
// line's own values, and a number test with [ ], stay allowed.
func TestGuardArithmeticOverOutsideValue(t *testing.T) {
	home, repo := shellHome(t)
	checkRefusedBy(t, home, repo, []string{
		`v=$(cat f); echo $((v))`,
		`v=$(cat f); (( v > 1 )) && echo big`,
		`read v < f; echo $((v + 1))`,
		"v=`cat f`; let v+1",
		`n=$(wc -l < f); [[ $n -gt 3 ]] && echo many`,
		`printf -v v %s "$(cat f)"; echo $(( v ))`,
		`v=$(cat f); echo $(($v))`,
		`read -t 5 v < f; echo $((v))`, `read -u 3 v; (( v > 1 ))`, `read -d '' v < f; echo $((v))`,
		`read -p x v; echo $((v))`, `read -rt5 v < f; echo $((v))`, `read -r -a arr < f; echo $(( arr[0] ))`,
		`v=${x:-$(cat f)}; echo $((v))`, `mapfile -t arr < f; echo $(( arr[0] + 1 ))`, `readarray arr < f; let arr[1]+1`,
		`v=$(cat f); echo ${a[v]}`, `v=$(cat f); a[v]=1`, `v=$(cat f); declare -i n=v`, `v=$(cat f); local -i n=$v`,
		`v=$(cat f); echo ${s:v}`, `v=$(cat f); echo ${s:v:2}`, `v=$(cat f); [[ -v a[$v] ]]`,
		`v=$(cat f); w=$v; echo $((w))`, `v=$(cat f); declare -n r=v; (( r > 1 ))`, `v=$(cat f); p=v; echo $(( ${!p} ))`,
		`v=$(cat f) bash -c 'echo $((v))'`,
		`v=$(cat f); echo "$v" ; (( v > 1 )) ; echo "done"`, `v=$(cat f); echo '"'; (( v > 1 )); echo '"'`, `read v < f; export v; bash -c 'echo $((v + 1))'`,
	}, "arithmetic on this line reads")
	checkLines(t, home, repo, []string{
		`n=$(wc -l < f); [ "$n" -gt 3 ] && echo many`,
		`n=$(wc -l < f); expr "$n" + 1`,
		`i=0; echo $((i + 1))`,
		`v=$(cat f); echo "$v"`,
		`for i in 1 2 3; do echo $((i * 2)); done`,
		`t=$(date +%s); n=$(( $(grep -c x f) + 1 )); echo "$t $n"`,
		`mapfile -t lines < f; echo "${lines[0]}"`, `s=$(cat f); echo "${s:0:3}"`, `read -r name < f; echo "$name"`,
		`i=0; for f in a b; do i=$((i+1)); done; echo $i`,
		`i=0; j=$i; echo $((j + 1))`,
	}, false)
}
