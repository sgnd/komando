package policy

import (
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The names a stored record lists: each command's program, wrappers and
// what they run, in substitutions and handed text, without keywords and
// settings.
func TestCommandNames(t *testing.T) {
	for _, c := range []struct {
		cmd   string
		names []string
		whole bool
	}{
		{"uptime", []string{"uptime"}, true},
		{"df -h / | tail -1", []string{"df", "tail"}, true},
		{"a;b&&c||d|e&f\ng", []string{"a", "b", "c", "d", "e", "f", "g"}, true},
		{"PGPASSWORD=x psql -c 'select 1'", []string{"psql"}, true},
		{"X=1", nil, true},
		{"sudo -u app systemctl restart nginx", []string{"sudo", "systemctl"}, true},
		{"cd /srv && ls", []string{"cd", "ls"}, true},
		{"if grep -q x f; then rm y; else touch z; fi", []string{"grep", "rm", "touch"}, true},
		{"for f in a b; do gzip $f; done", []string{"gzip"}, true},
		{"echo $(date) > /tmp/x", []string{"echo", "date"}, true},
		{"sh -c 'rm -rf /data; ls'", []string{"sh", "rm", "ls"}, true},
		{"docker exec -i web ls /x", []string{"docker", "ls"}, true},
		{"echo 'unclosed", []string{"echo"}, false},
		{"/usr/bin/env -i FOO=1 /bin/ls", []string{"/usr/bin/env", "/bin/ls"}, true},
		// the drop is decided as the rules' walk decides it; each name as written
		{`"$x"rm -rf /d`, []string{"$xrm"}, true},
		{"$GIT status", []string{"$GIT"}, true},
		{"$UNSET rm -rf /d", []string{"$UNSET", "rm"}, true},
		{"xargs rm -f", []string{"xargs", "rm"}, true},
		{"${a:-${b:-${c:-/bin}}}/rm /srv/app/data.db", []string{"${a:-${b:-${c:-/bin}}}/rm"}, true},
	} {
		names, whole := CommandNames(c.cmd)
		if !reflect.DeepEqual(names, c.names) || whole != c.whole {
			t.Errorf("CommandNames(%q) = %q, %v; want %q, %v", c.cmd, names, whole, c.names, c.whole)
		}
	}
}

func TestPSCommandNames(t *testing.T) {
	for _, c := range []struct {
		script string
		names  []string
		whole  bool
	}{
		{"Get-Process | Sort-Object CPU", []string{"Get-Process", "Sort-Object"}, true},
		{"$env:PGPASSWORD='x'; psql -h db", []string{"psql"}, true},
		{"$x = Get-Item C:\\a; Remove-Item $x", []string{"Get-Item", "Remove-Item"}, true},
		{"& 'C:\\Program Files\\x.exe' -a; . .\\setup.ps1", []string{"C:\\Program Files\\x.exe", ".\\setup.ps1"}, true},
		{"if ($a) { Stop-Service w3svc } else { Start-Service w3svc }", []string{"Stop-Service", "Start-Service"}, true},
		{"1..3 | ForEach-Object { Write-Output $_ }", []string{"ForEach-Object", "Write-Output"}, true},
		{"cmd1 && cmd2 || cmd3", []string{"cmd1", "cmd2", "cmd3"}, true},
		{"Write-Host 'open", []string{"Write-Host"}, false},
		{"# a comment\nGet-Date <# block #> ; hostname", []string{"Get-Date", "hostname"}, true},
		{"$a == 1", nil, true},
	} {
		names, whole := PSCommandNames(c.script)
		if !reflect.DeepEqual(names, c.names) || whole != c.whole {
			t.Errorf("PSCommandNames(%q) = %q, %v; want %q, %v", c.script, names, whole, c.names, c.whole)
		}
	}
}

// The names a stored record lists come from the walk the policy judges
// (commandsIn): every program the checks see is named, in the same order,
// but the words of a for, case or select statement, which are no program.
func TestCommandNamesAreThePolicysWalk(t *testing.T) {
	for _, cmd := range []string{
		"sudo -u app sh -c 'rm -rf /srv/x; systemctl restart app' && echo ok",
		"echo $(docker exec web cat /etc/passwd) | ssh other 'reboot'",
		"for f in a b; do gzip $f; done; xargs rm < list; env -i FOO=1 kubectl exec p -- rm /d",
		"timeout 5 nice -n 3 dd if=/dev/zero of=/dev/sda; eval 'mkfs.ext4 /dev/sdb'",
		"bash -lc \"psql -c 'drop table t'\" || cmd /c del x",
	} {
		names, _ := CommandNames(cmd)
		cmds, _ := simpleCommands(cmd)
		at := 0
		for _, c := range cmds {
			if closingWords[strings.ToLower(path.Base(c.args[0]))] {
				continue
			}
			i := slices.IndexFunc(names[at:], func(n string) bool { return n == c.args[0] })
			if i < 0 {
				t.Errorf("%q: the policy reads %q, which the names %q lack after %d", cmd, c.args[0], names, at)
				break
			}
			at += i + 1
		}
	}
}
