package cli

// The questions for the Servers area: commands, logs and packages.

func init() {
	addFormHints(withWinRM(srvRunHints))
	addFormHints(srvPkgHints)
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
	// a time back from now is 1h for every source (komando writes -1h for
	// journalctl itself)
	srvSince = formFlag{name: "since", ask: "From how long ago?", example: "1h",
		help: "30m or 2h means that long ago; the journal (a service or the whole system) also takes today or 2026-01-02 10:00. Leave empty for the latest lines."}
	srvUntil = formFlag{name: "until", ask: "Up to when?", example: "10m",
		help: "Like 10m (ten minutes ago), or a time like 2026-01-02 11:00. Leave empty for up to now."}
	srvGrep = formFlag{name: "grep", ask: "Only lines that contain a word?",
		help: "Big and small letters count the same. Several words: error|fail. Leave empty for every line.", example: "error"}
	srvLogSudo = formFlag{name: "sudo", ask: "Read with sudo (as root)?",
		help: "Say yes for the whole system journal or a log file only root may read."}
	srvPkgs = formArg{ask: "Which packages?", example: "htop jq",
		help: "Their names as the server's package manager (apt, dnf, apk ...) knows them. Several: separate them with spaces."}
	srvPkgsAll = formArg{ask: "Which packages? (leave empty for all)", example: "nginx openssl",
		help: "Several: separate them with spaces."}
)

// The logs command takes one source: the file and container questions
// come only while no source was given, and a file has no time to filter on.
func srvNoUnit(a formAnswers) bool     { return a["flag:unit"] == "" }
func srvNoUnitFile(a formAnswers) bool { return a["flag:unit"] == "" && a["flag:file"] == "" }
func srvNoFile(a formAnswers) bool     { return a["flag:file"] == "" }

// exec runs a command, or with no command a script file from here.
func srvNoCommand(a formAnswers) bool  { return a["arg1"] == "" }
func srvWithScript(a formAnswers) bool { return a["flag:script"] != "" }

// srvWithShow is f asked only while show says true.
func srvWithShow(f formFlag, show func(formAnswers) bool) formFlag {
	f.show = show
	return f
}

var srvRunHints = map[string]formHint{
	"host ssh exec": {
		area: "Servers",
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
		area: "Servers",
		args: []formArg{{ask: "Which server?", pick: "server",
			help: "One server. You type on it as if you were there; type exit to come back."}},
	},
	"logs": {
		args: []formArg{srvServers},
		flags: []formFlag{
			{name: "unit", ask: "Which service's log?", example: "nginx",
				help: "A systemd service, like nginx or ssh. Leave empty to read a file, a container or the whole system journal."},
			{name: "file", ask: "Or which log file?", example: "/var/log/nginx/error.log", show: srvNoUnit,
				help: "The full path of a log file on the server. Leave empty for the system journal or a container."},
			{name: "container", ask: "Or which Docker container?", example: "api", show: srvNoUnitFile,
				help: "Its name or ID. Leave empty for the whole system journal."},
			srvWithShow(srvSince, srvNoFile), srvWithShow(srvUntil, srvNoFile), srvGrep, srvLogSudo,
		},
	},
}

var srvPkgHints = map[string]formHint{
	"pkg install":   {args: []formArg{srvServers, srvPkgs}},
	"pkg installed": {args: []formArg{srvServers, srvPkgsAll}},
	"pkg rm":        {args: []formArg{srvServers, srvPkgs}},
	"pkg security": {args: []formArg{srvServers}, flags: []formFlag{
		{name: "refresh", ask: "Refresh the package list first?",
			help: "Yes asks the package sources what is new, so the list is current."}}},
	"pkg update": {args: []formArg{srvServers}},
	"pkg upgradable": {args: []formArg{srvServers, srvPkgsAll}, flags: []formFlag{
		{name: "refresh", ask: "Refresh the package list first?",
			help: "Yes asks the package sources what is new, so the list is current."}}},
	"pkg upgrade": {args: []formArg{srvServers, srvPkgsAll}, flags: []formFlag{
		{name: "security", ask: "Only the security updates, one server at a time?",
			help: "Yes installs only security fixes and stops when a server comes out of it different. Leave the packages empty then."}}},
}

// Next: lines for the server commands (server and ops areas).
func init() {
	addFormHints(map[string]formHint{
		"host ssh exec":   {next: []string{"host ssh exec {} --attach ID", "logs {}"}},
		"host winrm exec": {next: []string{"logs {}"}},
		"logs":            {next: []string{"logs {} --unit UNIT --follow"}},
		"pkg upgradable":  {next: []string{"pkg upgrade {} --dry-run", "pkg security {}"}},
		"pkg security":    {next: []string{"pkg upgrade {} --security --dry-run"}},
		"pkg update":      {next: []string{"pkg upgradable {}"}},
		"pkg install":     {next: []string{"pkg installed {} PACKAGE"}},
		"pkg rm":          {next: []string{"pkg installed {} PACKAGE"}},
		"snippet list":    {next: []string{"snippet exec NAME TARGET"}},
		"snippet create":  {next: []string{"snippet exec {} TARGET --dry-run"}},
		"snippet exec":    {next: []string{"snippet list"}},
	})
}
