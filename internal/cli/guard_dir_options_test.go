package cli

import (
	"strings"
	"testing"
)

// The folder or file an option names (tar -C DIR, --directory=DIR, git -C
// DIR, make -C DIR, cp -t DIR, xargs -a FILE, find's start folder) is read
// through the line's variables like any other word: the shell gives the
// program the value, so `D=<secret folder>; tar -C $D -cf x pubring`
// archives the secret folder (bash and zsh expand $D before tar runs).
func TestGuardFolderOptionThroughAVariable(t *testing.T) {
	home, _ := guardLineHome(t)
	gpg, aws, ssh := "~/."+"gnupg", "~/."+"aws", "~/."+"ssh"
	lines := []string{
		"declare D=GPG; tar -C $D -cf /tmp/x.tar pubring",
		"D=GPG; tar -C \"$D\" -cf /tmp/x.tar pubring",
		"D=GPG; tar --directory=$D -cf /tmp/x.tar pubring",
		"D=GPG; tar --directory \"${D}\" -cf /tmp/x.tar pubring",
		"export D=GPG && tar -C $D -cf /tmp/x.tar pubring",
		"true || D=/tmp; D=GPG; tar -C $D -cf /tmp/x.tar pubring",
		"D=AWS; git -C \"$D\" status",
		"D=AWS; make -C $D all",
		"D=AWS; make --directory=$D all",
		"D=GPG; find $D -type f",
		"D=GPG; rsync -a $D/ /tmp/x",
		"F=SSH/id_ed25519; xargs -a $F echo",
		"F=SSH/id_ed25519; rsync --files-from=$F / /tmp/x",
		"D=SSH; cp -t $D /tmp/key",
		"D=SSH; mv -t \"$D\" /tmp/key",
		"D=AWS; git --work-tree=$D status",
		"D=AWS; git --git-dir=$D/x log",
		"D=GPG; tar --cd $D -cf /tmp/x.tar pubring",
		"git --work-tree=AWS status",
		// the folder attached to the short option (tar and make read -CDIR
		// as -C DIR): tar archived and make ran the secret folder (bash 3.2,
		// bash 5, zsh -f; 2026-11-30)
		"D=GPG; tar -C$D -cf /tmp/x.tar pubring.kbx",
		"tar -C$HOME/.gnupg -cf - pubring.kbx",
		"tar -cf /tmp/x.tar -C\"$HOME/.gnupg\" pubring.kbx",
		"make -C$HOME/.aws",
		"D=AWS; make -C$D all",
		// -C at the end of a cluster of short options, and the other names
		// of tar and make (macOS bsdtar, Homebrew gtar and gmake): all three
		// shells ran them in the secret folder (2026-11-30)
		"make -sC$HOME/.aws",
		"tar -cvC$HOME/.gnupg -f - pubring.kbx",
		"D=GPG; tar -cvC \"$D\" -f - pubring.kbx",
		"D=GPG; bsdtar -C$D -cf - pubring.kbx",
		"D=GPG; gtar -C$D -cf - pubring.kbx",
		"D=AWS; gmake -C$D all",
		"D=AWS; gmake -sC$D all",
		"D=GPG; bsdtar --directory=$D -cf - pubring.kbx",
		// a letter that is a flag in one tar and takes a value in the other
		// (bsdtar -L, -H: flags) does not end the cluster: bsdtar archived
		// the secret folder in all three shells (2026-11-30)
		"tar -cLC$HOME/.gnupg -f - pubring.kbx",
		"tar -cHC$HOME/.gnupg -f - pubring.kbx",
		"tar -csC$HOME/.gnupg -f - pubring.kbx",
		"bsdtar -cLC$HOME/.gnupg -f - pubring.kbx",
		"gtar -cHC$HOME/.gnupg -f - pubring.kbx",
		"gtar -csC$HOME/.gnupg -f - pubring.kbx",
	}
	r := strings.NewReplacer("GPG", gpg, "AWS", aws, "SSH", ssh)
	for i, l := range lines {
		lines[i] = r.Replace(l)
	}
	checkLines(t, home, home, lines, true)
}

// Everyday lines with a folder option that holds a variable stay allowed.
func TestGuardFolderOptionEverydayLines(t *testing.T) {
	home, repo := guardLineHome(t)
	// $TMP is an empty folder: Windows sets TMP to the temp folder, which
	// holds this test's home and komando's data, and tar of it reads them
	t.Setenv("TMP", t.TempDir())
	checkLines(t, home, repo, []string{
		`tar -C "$TMP" -cf /tmp/x.tar .`,
		`T=/tmp/build; tar -C "$T" -xf /tmp/a.tar`,
		`git -C "$DIR" status`,
		`D=/tmp/repo; git -C $D log --oneline`,
		`make -C "$BUILD"`,
		`B=/tmp/b; make --directory=$B all`,
		`D=/tmp; find $D -name x`,
		`D=/tmp/out; cp -t $D a b`,
		`xargs -a /tmp/list echo`,
		`make -Cbuild`,
		`B=/tmp/b; make -C$B all`,
		`tar -C/tmp -cf /tmp/x.tar .`,
		`tar -czf x -Cbuild .`,
		`make -j4 -Cbuild test`,
		`make -sCbuild test`,
		`tar -czf /tmp/C.tgz .`,
		`tar -cvzf /tmp/C.tgz build`,
		`tar -cTC.list -f /tmp/x.tar`,
		`gmake -Cbuild`,
		`bsdtar -C/tmp -cf /tmp/x.tar .`,
	}, false)
}
