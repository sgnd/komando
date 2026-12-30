package capability

import "strings"

// Words is how a person is asked for one argument or option on the
// interactive form: its short label (a noun, the one line "Name, like
// web1:"), the question and a help line (shown after ?), and an example of
// a typed answer. One source for every command that has the argument or
// option, so sibling commands ask the same thing in the same words.
type Words struct {
	Label, Ask, Help, Example string
}

// WordsFor is the words for one argument (its Use name, NAME) or option
// (its name, limit) of l: each part from the most exact entry that has
// it, for l's type, area and verb, then its type and verb, its type and
// area, its type, its verb, the name alone; the option's own Ask and Help
// go first. An add form's own question key (port, notes) is looked up the
// same way.
func (l Leaf) WordsFor(name string) Words {
	var w Words
	if name == "" {
		return w
	}
	var keys []string
	if l.Area != "" {
		keys = append(keys, l.Type+" "+l.Area+" "+l.Verb+" "+name)
	}
	keys = append(keys, l.Type+" "+l.Verb+" "+name)
	if l.Area != "" {
		keys = append(keys, l.Type+" "+l.Area+" "+name)
	}
	keys = append(keys, l.Type+" "+name, l.Verb+" "+name, name)
	for _, k := range keys {
		found := words[k]
		w = Words{firstOf(w.Label, labels[k]), firstOf(w.Ask, found.Ask), firstOf(w.Help, found.Help), firstOf(w.Example, found.Example)}
	}
	if o, ok := l.Option(name); ok {
		w.Ask = firstOf(o.Ask, w.Ask)
		w.Help = firstOf(o.Help, w.Help)
	}
	return w
}

func firstOf(s ...string) string {
	for _, x := range s {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}

// words are the questions of the arguments and options a form asks
// without a hand-written question of its own command. The help line is
// the option's own help (Option.Help, else the flag's help), unless an
// entry gives one. Keys as WordsFor reads them: "TYPE AREA VERB NAME",
// "TYPE VERB NAME", "TYPE AREA NAME", "TYPE NAME", "VERB NAME" or "NAME".
var words = map[string]Words{
	// what a person changes on any saved entry (edit)
	"add-group":    {Ask: "Put it in which groups?", Example: "web"},
	"rm-group":     {Ask: "Take it out of which groups?", Example: "web"},
	"add-tag":      {Ask: "Add which tags?", Example: "prod"},
	"rm-tag":       {Ask: "Remove which tags?", Example: "old"},
	"label":        {Ask: "Add which labels? (KEY=VALUE)", Example: "team=billing"},
	"unset":        {Ask: "Clear which settings?", Example: "notes"},
	"notes":        {Example: "the billing team's server"},
	"append-notes": {Ask: "Add which line to its notes?", Example: "moved to the new network"},
	"protected":    {Ask: "Should every change need a person's yes?"},
	"credential": {Ask: "Which saved credential does it log in with?", Example: "web1-pass",
		Help: "A credential's name, as komando credential list shows it. The password itself is never typed here."},
	"login":  {Ask: "How does komando log in?", Example: "ask"},
	"option": {Ask: "Any option of this provider? (KEY=VALUE)", Example: "sslmode=require"},
	"mfa":    {Ask: "Does a person answer a second factor at each connect?"},
	"port":   {Example: "2222"},
	"end":    {Ask: "End the session your login keeps open?"},
	"limit":  {Ask: "Show at most how many?", Example: "20"},
	"env":    {Ask: "Export which variables first? (KEY=VALUE)", Example: "LANG=C"},

	// servers
	"host winrmport":    {Example: "5986"},
	"host key":          {Help: "A key komando made or saved; komando credential key list shows them."},
	"host os":           {Ask: "Which system does the server run?", Example: "windows"},
	"identity":          {Ask: "Which private key file?", Example: "~/.ssh/id_ed25519"},
	"proxy-command":     {Ask: "Which program on this computer makes the connection?", Example: "cloudflared access ssh --hostname %h"},
	"sudo-credential":   {Ask: "Which credential holds the sudo password?", Example: "web1-sudo"},
	"sudo-user":         {Ask: "Run as which user? (sudo -u)", Example: "postgres"},
	"forward-agent":     {Ask: "Lend the server your ssh-agent while komando is connected?"},
	"fail-fast":         {Ask: "Start no more servers after the first failure?"},
	"interpreter":       {Ask: "Which interpreter runs it on the server?", Example: "bash"},
	"pty":               {Ask: "Ask for a pseudo-terminal? (some tools need one)"},
	"stdin-file":        {Ask: "Send which file as the command's input?", Example: "./input.txt"},
	"stream":            {Ask: "Print the output as events while it runs?"},
	"attach":            {Ask: "Read the rest of which session?", Example: "a1b2c3d4"},
	"log-max":           {Ask: "Keep at most how many bytes of output on the server?", Example: "10MiB"},
	"offset":            {Ask: "Start at which byte of the log?", Example: "4096"},
	"remove":            {Ask: "Remove the finished session's log from the server?"},
	"signal":            {Ask: "Which signal does stopping send?", Example: "TERM"},
	"stop":              {Ask: "Stop the session's command?"},
	"wait":              {Ask: "Wait how long for the run to end?", Example: "30s"},
	"resume":            {Ask: "Come back to which shell session?", Example: "a1b2c3d4"},
	"fingerprint":       {Ask: "Pin the key only when the server shows which fingerprint?", Example: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"},
	"dynamic":           {Ask: "Open a SOCKS5 proxy on which port? ([bind:]PORT)", Example: "1080"},
	"remote":            {Ask: "Forward which port of the server? ([rbind:]RPORT:LHOST:LPORT)", Example: "8080:localhost:80"},
	"host COMMAND":      {Ask: "Which command should run? (leave empty for a shell)", Example: "htop", Help: "It runs in the shell of the server and ends with it."},
	"cluster namespace": {Ask: "Which namespace?", Example: "default"},
	"cluster container": {Ask: "Which container in the pod?", Example: "app"},
	"cluster file":      {Example: "~/.kube/config"},

	// data
	"database flavor":      {Help: "Atlas gives a mongodb+srv address; a server of your own takes a host and a port."},
	"database authsource":  {Example: "admin"},
	"database db":          {Example: "app"},
	"database max-bytes":   {Ask: "Read at most how many bytes?", Example: "50GB"},
	"cache setup":          {Help: "One server, Sentinel or Cluster: it decides which addresses komando asks next."},
	"queue management":     {Example: "15672"},
	"queue limit":          {Example: "20"},
	"queue partition":      {Ask: "Which partition? (numbered from 0)", Example: "0"},
	"queue max-bytes":      {Ask: "Read at most how many bytes?", Example: "4MiB"},
	"queue idle":           {Ask: "Stop after how long with no new message?", Example: "5s"},
	"queue header":         {Ask: "Any message headers? (KEY=VALUE)", Example: "source=billing"},
	"storage all-versions": {Ask: "Every old version and delete marker too?"},
	"storage head":         {Ask: "Only the first how many lines?", Example: "50"},
	"storage max-remove":   {Ask: "Refuse when more than how many objects would go?", Example: "100"},
	"storage max-bytes":    {Ask: "Read at most how many bytes?", Example: "4MiB"},
	"storage mode":         {Ask: "Change the mode instead, as chmod does? (SFTP only)", Example: "0644"},
	"storage endpoint":     {Ask: "Sign the link for which address?", Example: "https://files.example.com"},

	// copy
	"mode":     {Ask: "Which file mode on the server?", Example: "0755"},
	"continue": {Ask: "Go on with a single file that was cut off?"},
	"delete":   {Ask: "Also remove files the source does not have?"},
	"emptied":  {Ask: "Which folder of the source is empty on purpose?", Example: "logs/"},
	"parents":  {Ask: "Create missing parent folders on the server?"},
	"progress": {Ask: "Show how far the copy is?"},
	"size":     {Ask: "How many bytes does the input send?", Example: "10MiB"},

	// access
	"vpn portal":           {Ask: "Which VPN server or portal?", Example: "vpn.example.com"},
	"vpn server":           {Ask: "Which VPN server? (host or host:port)", Example: "vpn.example.com"},
	"vpn psk-credential":   {Ask: "Which credential holds the pre-shared key?", Example: "office-psk"},
	"vpn legacy-crypto":    {Ask: "Also offer old, weak ciphers for an old server?"},
	"vpn id":               {Ask: "Which group name or identity?", Example: "office"},
	"vpn proxy-address":    {Ask: "Where is the proxy? (host:port)", Example: "127.0.0.1:1080"},
	"vpn allow-pap":        {Ask: "Let the server use a login that does not prove who it is?"},
	"vpn ca":               {Ask: "Which CA certificate signed the server's? (a PEM file)", Example: "./vpn-ca.pem"},
	"vpn remote-id":        {Ask: "What is the server's identity?", Example: "vpn.example.com"},
	"vpn auth-group":       {Ask: "Which group do you sign in to?", Example: "staff"},
	"vpn service":          {Ask: "What is it called in your computer's network settings?", Example: "Office VPN"},
	"vpn auth":             {Help: "A certificate, or a user name and password, as the VPN's admin set it up."},
	"credential from-env":  {Ask: "Read the value from which environment variable?", Example: "DB_PASSWORD"},
	"credential new":       {Ask: "Only save it when the name is not taken yet?"},
	"credential cert":      {Ask: "Which OpenSSH user certificate goes with the key?", Example: "~/.ssh/id_ed25519-cert.pub"},
	"credential bits":      {Ask: "Which key size?", Example: "4096"},
	"credential comment":   {Ask: "Which comment goes on the public key?", Example: "deploy@laptop"},
	"credential all-users": {Ask: "Edit every user's authorized_keys on the server? (uses sudo)"},
	"credential expires":   {Example: "90d"},
	"registry kind":        {Help: "Each registry logs in its own way: pick yours, or every login docker saved on this computer."},
	"registry login":       {Help: "The token itself is never typed here: the command asks for it hidden, or reads a saved credential."},
	"registry match":       {Ask: "Only tags that match which pattern?", Example: "v1.*"},

	"cache db":          {Example: "0"},
	"storage expires":   {Example: "1h"},
	"registry file":     {Example: "~/.docker/config.json"},
	"credential NAME":   {Example: "office-ca"},
	"overwrite":         {Ask: "Replace what is already there?"},
	"snippet overwrite": {Ask: "Replace a snippet with the same name?", Help: "The saved snippet of that name is replaced by this one."},

	// check, inventory, setup
	"command":               {Ask: "Only commands that start with which words?", Example: "database.postgres"},
	"until":                 {Ask: "Only entries before when?", Example: "2026-12-01"},
	"short":                 {Ask: "One short line for your shell prompt?"},
	"for-phone":             {Ask: "Seal the file to the iPhone app's key, passwords in it?"},
	"sealed":                {Ask: "Seal the file with a passphrase, passwords in it?"},
	"with-keys":             {Ask: "Also the private keys the servers use?"},
	"accept-old-copy":       {Ask: "Use the komando folder as it is, though it is older than the keychain remembers?"},
	"reseal-meta":           {Ask: "Check the store with your key and seal its settings row again?"},
	"credential-duplicates": {Ask: "List the credential names two records share?"},
	"remove-old-copies":     {Ask: "Remove the old copies of the store komando left?"},
	"doctor rename":         {Ask: "Which record gets which new name?", Example: "0123456789abcdef0123456789abcdef=db-pass-key"},
	"conn-kind":             {Ask: "Rate it for which kind of entry instead?", Example: "postgres"},
	"rm-server":             {Ask: "Switch the rule on again on which servers?", Example: "web1"},
	"category":              {Ask: "Only which category?", Example: "saved"},
}

// labels are the short labels of the arguments and options, the first
// word of the field's one line ("Database:", "Groups:"). An option whose
// name reads as a word needs none: its name is its label ("Port",
// "Namespace"). Keys as in words.
var labels = map[string]string{
	// the entry an argument names, by the noun of the command
	"host NAME": "Server", "host TARGET": "Servers", "host SERVER": "Server", "host TUNNEL": "Tunnels",
	"database NAME": "Database", "database TARGET": "Databases", "database SQL": "Query", "database USER": "User",
	"cache NAME": "Cache", "cache TARGET": "Caches",
	"queue NAME": "Queue", "queue TARGET": "Queues", "queue TOPIC": "Topic", "queue PATTERN": "Names like",
	"queue CONSUMER": "Consumer group",
	"storage NAME":   "Storage", "storage TARGET": "Storages", "storage OBJECT": "File", "storage PREFIX": "Folder",
	"storage PATH": "Path", "storage SRC": "File", "storage DST": "Move to",
	"cluster NAME": "Cluster", "cluster TARGET": "Clusters", "cluster POD": "Pod", "cluster OBJECT": "Object",
	"cluster PORT":  "Ports",
	"registry NAME": "Registry", "registry TARGET": "Registries", "registry REPO": "Repository", "registry IMAGE": "Image",
	"registry SRC_CONN:IMAGE": "From image", "registry DST_CONN[:IMAGE]": "To registry",
	"vpn NAME": "VPN", "vpn TARGET": "VPNs",
	"credential NAME": "Credential", "credential TARGET": "Servers", "credential FILE": "Key file",
	"group GROUP": "Group", "group OLD": "Group", "group TARGET": "Members",
	"snippet NAME": "Snippet", "snippet TARGET": "Servers", "snippet COMMAND": "Command",
	"policy RULE": "Rule", "policy REGEX": "Pattern", "policy COMMAND": "Command",
	"config SETTING": "Setting", "config VALUE": "Value",
	"copy SOURCE": "From", "copy DESTINATION": "To",
	"list SELECTOR": "Kind or name", "export FILE": "File", "import FILE": "File", "test NAME": "Targets",
	"NEW": "New name", "TARGET": "Targets", "COMMAND": "Command",
	// a new name: add and create make one
	"credential add NAME": "Name", "credential create NAME": "Name", "snippet create NAME": "Name",
	"database add NAME": "Name", "queue create TOPIC": "New topic", "storage create PATH": "New folder",

	// options whose name does not read as a word
	"append-notes": "Add to notes", "database query db": "Other database", "database backup db": "Other database", "unset": "Clear", "rm-group": "Leave groups", "add-group": "Join groups", "rm-tag": "Remove tags",
	"add-tag": "Add tags", "label": "Labels", "end": "End session", "via": "Reached", "url": "URL",
	"option": "Options", "mfa": "Second factor", "arg": "Script argument", "overwrite": "Replace",
	"max-bytes": "Byte limit", "from": "From file", "tail": "Last lines", "head": "First lines",
	"prefix": "Folder", "max-remove": "Most to remove", "replicas": "Copies", "oldest": "Oldest first",
	"internal": "Internal topics", "idle": "Stop when idle", "header": "Headers", "env": "Variables",
	"config": "Settings", "to": "To file", "off": "Switch off", "psk-credential": "Pre-shared key",
	"expires": "Valid for", "endpoint": "Link address", "stream": "Live events", "stdin-file": "Input file",
	"pty": "Terminal", "proxy-address": "Proxy", "passphrase-credential": "Passphrase", "new": "Only new",
	"legacy-crypto": "Old ciphers", "id": "Identity", "from-env": "From variable", "fail-fast": "Stop on failure",
	"dir": "Folder", "cert": "Certificate", "with-keys": "Private keys", "var": "Variable",
	"sudo-credential": "Sudo password", "short": "Short line", "service": "Settings name",
	"rm-server": "Leave servers", "add-server": "Add servers", "resume": "Session", "reseal-meta": "Reseal settings",
	"remote-id": "Server identity", "auth-group": "Sign-in group", "remote": "Remote forward", "local": "Local forward", "dynamic": "SOCKS port",
	"parents": "Parent folders", "os": "System", "no-sudo": "Without sudo", "match": "Tag pattern",
	"log-max": "Log size", "identity": "Key file", "hosts": "Servers", "for-phone": "For the iPhone app",
	"failed": "Failures only", "emptied": "Empty folders", "desc": "Newest first", "continue": "Resume copy",
	"conn-kind": "Entry kind", "ca": "CA certificate", "bits": "Key size", "attach": "Session",
	"allow-pap": "Weak login", "accept-old-copy": "Older folder", "ask-password": "Ask the password",
	"run-on": "Run on", "read-only": "Read only", "schema-only": "Schema only", "set-default": "Make default",
	"delete-file": "Delete the file", "older-than": "Older than", "all-versions": "All versions",
	"queue key": "Message key", "queue value": "Message", "queue type": "Queue type", "queue all": "All messages",
	"storage mode": "Permissions", "registry kind": "Registry",
	// the same thing as the add forms name it, word for word
	"protected": "Production",
}
