package cli

// The Files area as questions: copy files between this computer, servers
// and file storage.

// formCopyFrom and formCopyTo are the two sides of copy.
var formCopyFrom = formArg{ask: "Copy from where?", example: "./site",
	help: "A file or folder on this computer (./site), or on a server as SERVER:PATH (web1:/var/log/app)."}

var formCopyTo = formArg{ask: "Copy to where?", example: "web1:/var/www/site",
	help: "SERVER:PATH on servers (@web:/var/www/site for a group), or a folder on this computer (./logs/)."}

func init() {
	addFormHints(formTransferHints)
}

// formTransferHints copy files between this computer, servers and storage.
var formTransferHints = map[string]formHint{
	"copy": {args: []formArg{formCopyFrom, formCopyTo},
		flags: []formFlag{
			{name: "sync", ask: "Send only what is new or changed? (a folder, like a deploy)",
				help: "Compares size, mode and time, and leaves the rest alone. Try it with --dry-run first."},
			{name: "recursive", show: func(a formAnswers) bool { return a["flag:sync"] != "true" }, ask: "Is it a folder? (copy everything in it)",
				help: "Ending the source with / copies what is in the folder, not the folder itself."},
			{name: "sudo", ask: "Run it with sudo (as root)?",
				help: "Yes for system files, like /etc. Works for single files."},
			{name: "exclude", show: func(a formAnswers) bool { return a["flag:sync"] == "true" }, ask: "Skip some names?", example: ".git",
				help: "Files or folders to leave out, like .git or *.log. Empty copies everything."},
		}},
}
