package cli

import (
	"path/filepath"
	"testing"
)

// The program a wrapper runs is read as the program: parallel's command and
// its ::: values, flock's command, a wrapper named by a value, the folder
// env -C runs it in, the names env -u takes away and the names xargs is fed.
func TestGuardWrapperRunsAreRead(t *testing.T) {
	home, repo := shellHome(t)
	checkLines(t, home, repo, []string{
		// parallel
		`parallel ::: 'rm -rf ~/.ssh'`,
		`parallel git init ::: ~/.ssh`,
		`parallel rm -rf ::: ~/.ssh`,
		`parallel -j2 rm -rf ::: ~/.ssh`,
		`parallel cat ::: ~/.ssh/id_ed25519`,
		// flock
		`flock /tmp/l rm -rf ~/.ssh`,
		`flock /tmp/l git init --separate-git-dir ~/.ssh x`,
		`GIT_DIR=~/.ssh flock /tmp/l git init`,
		`flock -w 5 /tmp/l rm -rf ~/.ssh`,
		`flock -x /tmp/l cat ~/.ssh/id_ed25519`,
		// env -u
		`env -u KZP bash -c 'rm -rf ~/"$KZP"'`,
		`env --unset=KZP bash -c 'rm -rf ~/"$KZP"'`,
		`env -u KZP sh -c 'rm -rf ~/"$KZP"'`,
		`KZP=x env -u KZP bash -c 'rm -rf ~/"$KZP"'`,
		// a wrapper named by a value
		`W=nice; GIT_DIR=~/.ssh $W git init`,
		`W=timeout; GIT_DIR=~/.ssh $W 5 git init`,
		`W=nice; GIT_WORK_TREE=~/.ssh $W git checkout -- .`,
		`W=nice; GIT_TEMPLATE_DIR=~/.ssh $W git init /tmp/out`,
		`W=nice; GIT_DIR=~/.ssh $W bash -c 'git init'`,
		`W=nice; KZP= $W bash -c 'rm -rf ~/"$KZP"'`,
		`S=busybox; $S sh <<< 'rm -rf ~/.ssh'`,
		`S=toybox; $S sh <<< 'rm -rf ~/.ssh'`,
		`S=nice; $S bash <<< 'rm -rf ~'`,
		// env -C
		`env -C ~/.ssh rm -rf .`,
		`env -C ~/.ssh cat id_ed25519`,
		// chroot
		`chroot / rm -rf ~/.ssh`,
		`chroot / cat ~/.ssh/id_ed25519`,
		// xargs fed names
		`echo ~/.ssh/id_ed25519 | xargs cat`,
		`printf '%s\n' ~/.ssh/id_ed25519 | xargs cat`,
		`echo ~/.komando/store | xargs cat`,
		`echo ~/.ssh | xargs rm -rf`,
		// flock reads -c only right after FILE
		`flock /tmp/l head ~/.ssh/id_ed25519 -c 4096`,
		// parallel: values from a file, replacement strings, values from a pipe
		`parallel -a list.txt rm`,
		`parallel rm :::: list.txt`,
		`parallel --arg-file list.txt rm`,
		`parallel --rpl '{x} s/a/b/' rm {x} ::: a`,
		`parallel rm -rf ~/{} ::: .ssh`,
		`parallel rm -rf ~/{1} ::: .ssh ::: x`,
		`parallel cat ~/{.}/id_ed25519 ::: .ssh.x`,
		`echo ~/.ssh | parallel rm -rf`,
		`echo .ssh | parallel rm -rf ~/{}`,
		`parallel rm -rf < list.txt`,
		// xargs: its own quoting, printf's format, replacement strings, unread input
		`echo \'$HOME/.ssh/id_ed25519\' | xargs cat`,
		`echo $HOME/.s\\sh/id_ed25519 | xargs cat`,
		`printf '%s/.ssh/id_ed25519\n' ~ | xargs cat`,
		`printf '%d %s\n' 1 x | xargs cat`,
		`echo .ssh | xargs -I{} cat ~/{}/id_ed25519`,
		`echo .ssh | xargs -I % rm -rf ~/%`,
		`xargs cat <<< x`,
		`xargs -a list.txt cat`,
		`xargs cat < list.txt`,
		`echo ~/.ssh/id_ed25519 | tr a a | xargs cat`,
		`printf '%s/\x2essh/id_ed25519\n' ~ | xargs cat`,
		`printf '%s/\056ssh/id_ed25519\n' ~ | xargs cat`,
		`echo -e '\x7e/.ssh/id_ed25519' | xargs cat`,
		`cd "$X" && xargs rm -rf < list.txt`,
		`cd "$X" && xargs -a list.txt rm -rf`,
		// a value naming a wrapper that holds a value of its own
		`W='nice $X'; $W git status`,
	}, true)
}

// The same wrappers with ordinary folders and files still run.
func TestGuardWrapperRunsStillWork(t *testing.T) {
	home, repo := shellHome(t)
	other := filepath.ToSlash(t.TempDir())
	checkLines(t, home, repo, []string{
		`parallel echo ::: a b c`,
		`parallel gzip ::: ` + other + `/a.txt`,
		`flock /tmp/l echo hi`,
		`flock -w 5 /tmp/l make`,
		`flock /tmp/l -c 'echo hi'`,
		`env -u PAGER git log`,
		`env -u FOO bash -c 'echo "$FOO"'`,
		`W=nice; $W git status`,
		`W=timeout; $W 5 make`,
		`env -C ` + other + ` git init`,
		`env -C ` + other + ` ls`,
		`echo a.txt | xargs cat`,
		`ls | xargs wc -l`,
		`find . -name '*.go' | xargs grep -n TODO`,
		`ls | xargs -I{} echo {}`,
		`echo a b | xargs -n1 echo`,
		`printf '%s\n' a.txt | xargs wc -l`,
		`seq 3 | xargs echo`,
		`parallel -j 2 gzip ::: a.txt`,
		`parallel echo {} ::: a b`,
		`parallel echo {1} {2} ::: a ::: b`,
		`parallel grep -i x ::: a.txt`,
		`echo a.txt | parallel wc -l`,
		`flock -n /tmp/l -c 'make build'`,
	}, false)
}
