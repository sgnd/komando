package gatehere

// The server mode runs few commands, and fails closed: a command runs only
// when runs names it, so one added later is refused until someone decides
// it belongs on a phone's key (rule d). exec and the other commands that
// take a program to run are a shell on this server: refused in phase 1,
// whatever the key's line says. The dangerous tier is refused by the cli,
// which reads the command's words (risk table). Every key here is a
// command's key in the tree, and every passthrough command (a Use with
// `-- COMMAND...`) is in shells (TestGateHereKeysNameTheTree in
// internal/cli); the other shells are listed by hand.

type key struct{ typ, area, verb string }

// runs are the commands a key runs on this server: readings, the typed
// package commands and the file reads.
var runs = map[key]bool{
	{"host", "", "logs"}:    true,
	{"host", "file", "cat"}: true, {"host", "file", "list"}: true, {"host", "file", "stat"}: true,
	{"host", "package", "installed"}: true, {"host", "package", "upgradable"}: true, {"host", "package", "security"}: true,
	{"host", "package", "install"}: true, {"host", "package", "update"}: true, {"host", "package", "upgrade"}: true,
	{"host", "package", "rm"}:  true,
	{"ssh-gate", "", "status"}: true, {"", "", "version"}: true,
}

// shells take a program or a script to run: on this server that is a shell.
var shells = map[key]bool{
	{"host", "", "exec"}: true, {"host", "", "shell"}: true,
	{"host", "docker", "exec"}: true, {"host", "docker", "raw"}: true, {"host", "docker", "compose"}: true,
	{"snippet", "", "exec"}: true, {"credential", "", "run"}: true,
	{"cluster", "", "exec"}: true, {"cluster", "", "shell"}: true, {"cluster", "", "raw"}: true,
	{"cache", "", "raw"}: true, {"database", "", "shell"}: true,
}

// Keys are the (type, area, verb) keys the server mode names: those it
// runs and the shells it refuses. TestGateHereKeysNameTheTree in
// internal/cli holds them to the command tree.
func Keys() (run, shell [][3]string) {
	for k := range runs {
		run = append(run, [3]string{k.typ, k.area, k.verb})
	}
	for k := range shells {
		shell = append(shell, [3]string{k.typ, k.area, k.verb})
	}
	return run, shell
}

// Runs says whether the command with this safety key runs in server mode,
// and why not.
func Runs(typ, area, verb string) (bool, string) {
	k := key{typ, area, verb}
	switch {
	case shells[k]:
		return false, "it runs a program of your choosing, which is a shell on this server; a phone's key opens no shell"
	case runs[k]:
		return true, ""
	}
	return false, "a phone's key runs only readings and the package and file-read commands on this server"
}

// ThisServer is how a command through the server mode names the server
// it runs on: the only target there.
const ThisServer = "localhost"

// Target says why word is no target in server mode, or "".
func Target(word string) string {
	if word == ThisServer {
		return ""
	}
	return "the target " + word + " is not this server: through this key komando acts on this server only, named " + ThisServer
}
