package cli

// The questions for the Servers area: commands.

func init() {
	addFormHints(withWinRM(srvRunHints))
}

// Answers several hints share.
var (
	srvServers = formArg{ask: "Which server?", pick: "host", free: true,
		help: "Pick one from your list, or type @group, tag:prod or several names separated by spaces or commas."}
	srvSudo = formFlag{name: "sudo", ask: "Run it with sudo (as root)?",
		help: "Say yes when it needs admin rights, like changing system files or services."}
	srvReadOnly = formFlag{name: "read-only", ask: "Does it only look, and change nothing on the server?",
		help: "Not sure? Say no. Yes is only for commands that read, like df -h or cat."}
	srvDir = formFlag{name: "dir", ask: "In which folder on the server should it run?",
		help: "Leave empty for the login user's home folder.", example: "/srv/app"}
)

// exec runs a command, or with no command a script file from here.
func srvNoCommand(a formAnswers) bool  { return a["arg1"] == "" }
func srvWithScript(a formAnswers) bool { return a["flag:script"] != "" }

var srvRunHints = map[string]formHint{
	"host ssh exec": {
		args: []formArg{srvServers, {ask: "What command should it run?", example: "df -h /",
			help: "Type it as you would on the server itself, pipes and all. Leave it empty to run a script file from this computer instead.",
			need: func(a formAnswers) bool { return a["flag:script"] == "" }}},
		flags: []formFlag{
			{name: "script", ask: "Which script on this computer?", example: "./deploy.sh", local: true, show: srvNoCommand,
				help: "A file on this computer. komando sends it to the server and runs it there; nothing is left on disk."},
			{name: "arg", ask: "Anything to pass to the script?", example: "v1.2.3", show: srvWithScript,
				help: "One value the script gets as its first argument. Leave empty for none."},
			srvSudo, srvReadOnly, srvDir},
		hide: []string{"cmd"},
	},
	"host ssh shell": {
		args: []formArg{{ask: "Which server?", pick: "server",
			help: "One server. You type on it as if you were there; type exit to come back."}},
	},
}

// Next: lines for the server commands (server and ops areas).
func init() {
	addFormHints(map[string]formHint{
		"host ssh exec":   {next: []string{"host ssh exec {} --attach ID"}},
		"host winrm exec": {next: []string{"host winrm exec {} -- Get-Date"}},
		"snippet list":    {next: []string{"snippet exec NAME TARGET"}},
		"snippet create":  {next: []string{"snippet exec {} TARGET --dry-run"}},
		"snippet exec":    {next: []string{"snippet list"}},
	})
}
