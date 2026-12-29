package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// lookups keeps, while a guard check runs (beginLookups), what the check
// reads from the system: where the existing part of a path ends and its
// links lead (linkEndOf, evalLinks), what a link says (linkTextOf), where the
// protected places really are (realPlaces), a file's identity (statOf)
// and the komando programs (guardPrograms). A
// check reads the same few paths again for every word of a line, and on
// Windows each read is slow: following links opens every part of the
// path, and the search for komando tries every PATH folder with every
// PATHEXT extension, so a long line took seconds there. A check only reads
// files, so within it each answer stays the same.
var lookups struct {
	mu    sync.Mutex
	users int
	memo  *lookupMemo
	// reads counts the reads that reached the system while checks ran;
	// last is that count when the last check ended (the tests read it).
	// scans and lastScans count the same for the reads of the whole line
	// (countScan), each made once however many commands ask for it.
	reads, last, scans, lastScans int
}

// lookupMemo is what the running checks read from the system.
type lookupMemo struct {
	ends     map[string]linkEnd
	evals    map[string]evaled
	links    map[string]linkText
	places   map[string][]string
	stat     map[string]os.FileInfo
	progs    []string
	progsSet bool
	kept     map[keptKey]any
}

// keptKey names a value a running check builds once for a home folder
// (keptFor). It holds everything such a value depends on besides the files
// themselves (whose links are read once per check, as every lookup here):
// name says which set, home is the home folder it is built for (each HOME
// value of a line has its own), and a and b are the variables of the call
// the set reads: KOMANDO_HOME for the protected folders, GH_CONFIG_DIR and
// XDG_CONFIG_HOME for the GitHub CLI's hosts file, an agent's folder name
// for its hook files, the folders the agents' variables name; "" when the
// set reads none. The run folders read the variables of this process,
// which stay the same through a check. No set reads the working folder
// but the moved agent folders, whose relative value it resolves.
// A set built from a line (the text a check reads, in a): the line is the
// key, so it is read once however many commands the line has.
type keptKey struct{ name, home, a, b string }

// keptFor is build's answer for key in the running checks, built the first
// time (and every time when no check runs). It lives as long as the check
// (beginLookups, one hook call): nothing is kept between calls or lines.
// The protected places of a home folder are joined and resolved once per
// check, not for every word of a line. The answer is shared: a caller never
// changes it (keptPlaces clips).
func keptFor[V any](key keptKey, build func() V) V {
	lookups.mu.Lock()
	m := lookups.memo
	if m != nil {
		if v, ok := m.kept[key]; ok {
			lookups.mu.Unlock()
			return v.(V)
		}
	}
	lookups.mu.Unlock()
	v := build()
	if m != nil {
		lookups.mu.Lock()
		if m.kept == nil {
			m.kept = map[keptKey]any{}
		}
		m.kept[key] = v
		lookups.mu.Unlock()
	}
	return v
}

// keptPlaces is keptFor for a list of homePlaces, clipped so that an
// append by a caller makes a new list.
func keptPlaces(key keptKey, build func() []homePlace) []homePlace {
	return slices.Clip(keptFor(key, build))
}

// beginLookups starts keeping lookups for a check; the function it returns
// ends that, and the last end drops what was kept.
func beginLookups() (end func()) {
	lookups.mu.Lock()
	if lookups.users == 0 {
		lookups.memo = &lookupMemo{ends: map[string]linkEnd{}, evals: map[string]evaled{}, links: map[string]linkText{}, places: map[string][]string{}, stat: map[string]os.FileInfo{}}
		lookups.reads, lookups.scans = 0, 0
	}
	lookups.users++
	lookups.mu.Unlock()
	return func() {
		lookups.mu.Lock()
		if lookups.users--; lookups.users == 0 {
			lookups.memo, lookups.last, lookups.lastScans = nil, lookups.reads, lookups.scans
		}
		lookups.mu.Unlock()
	}
}

// keptLookup is the answer for key in the table of the running checks,
// read with read the first time (and every time when no check runs).
func keptLookup[V any](table func(*lookupMemo) map[string]V, key string, read func(string) V) V {
	lookups.mu.Lock()
	m := lookups.memo
	if m != nil {
		if v, ok := table(m)[key]; ok {
			lookups.mu.Unlock()
			return v
		}
	}
	lookups.mu.Unlock()
	v := read(key)
	if m != nil {
		lookups.mu.Lock()
		table(m)[key] = v
		lookups.mu.Unlock()
	}
	return v
}

// keptPrograms is guardPrograms' answer for the running checks, found with
// find the first time.
func keptPrograms(find func() []string) []string {
	lookups.mu.Lock()
	m := lookups.memo
	if m != nil && m.progsSet {
		l := m.progs
		lookups.mu.Unlock()
		return slices.Clip(l)
	}
	lookups.mu.Unlock()
	l := find()
	if m != nil {
		lookups.mu.Lock()
		m.progs, m.progsSet = l, true
		lookups.mu.Unlock()
	}
	return slices.Clip(l)
}

// countRead notes one read of the system (followLinks, statFile,
// findGuardPrograms).
func countRead() {
	lookups.mu.Lock()
	lookups.reads++
	lookups.mu.Unlock()
}

// evalLinks is filepath.EvalSymlinks, counted as a read of the system. A
// running check reads each path once: a path with .. is followed part by
// part (kernelPath, afterUnknownUp), for each place and reading of a word.
func evalLinks(p string) (string, error) {
	e := keptLookup(func(m *lookupMemo) map[string]evaled { return m.evals }, p, func(p string) evaled {
		countRead()
		real, err := filepath.EvalSymlinks(p)
		return evaled{real, err}
	})
	return e.real, e.err
}

// evaled is what filepath.EvalSymlinks gave for a path.
type evaled struct {
	real string
	err  error
}

// linkEnd says where the existing part of a path ends: its first n bytes
// name a folder or file that exists, whose real path is real; the rest
// does not exist.
type linkEnd struct {
	real string
	n    int
}

// linkEndOf is the linkEnd of the clean absolute path p. It reads p, then
// walks up to the first folder whose end is known (or that exists, or the
// root) and back down: a folder below a missing one is missing without a
// read. A running check keeps the end of each folder it passed, keyed by
// the folder's part of p (no copy), so a line that names ever deeper paths
// reads each folder once, and a deep path costs memory in its length.
func linkEndOf(p string) linkEnd {
	lookups.mu.Lock()
	m := lookups.memo
	lookups.mu.Unlock()
	known := func(q string) (linkEnd, bool) {
		if m == nil {
			return linkEnd{}, false
		}
		lookups.mu.Lock()
		defer lookups.mu.Unlock()
		e, ok := m.ends[q]
		return e, ok
	}
	keep := func(q string, e linkEnd) {
		if m != nil {
			lookups.mu.Lock()
			m.ends[q] = e
			lookups.mu.Unlock()
		}
	}
	if e, ok := known(p); ok {
		return e
	}
	if real, err := evalLinks(p); err == nil {
		e := linkEnd{real, len(p)}
		keep(p, e)
		return e
	}
	// up: p is missing; find the deepest folder above it with a known end
	top := parentPath(p)
	e, ok := known(top)
	for !ok {
		if up := parentPath(top); up != top {
			top = up
			e, ok = known(top)
			continue
		}
		e, ok = linkEnd{top, len(top)}, true // the root
		if real, err := evalLinks(top); err == nil {
			e.real = real
		}
		keep(top, e)
	}
	// down: each folder from top to p, read only while the one above exists
	for i := len(top); i < len(p); {
		j := i
		if p[j] == filepath.Separator {
			j++
		}
		end := len(p)
		if k := strings.IndexByte(p[j:], filepath.Separator); k >= 0 {
			end = j + k
		}
		q := p[:end]
		if e.n == i && end < len(p) { // the folder above q exists; p itself was read above
			if real, ok := readPart(q); ok {
				e = linkEnd{real, end}
			}
		}
		keep(q, e)
		i = end
	}
	return e
}

// parentPath is the folder of the clean absolute path p, a part of p (no
// copy), or p when p is the root.
func parentPath(p string) string {
	root := len(filepath.VolumeName(p)) + 1
	if len(p) <= root {
		return p
	}
	k := strings.LastIndexByte(p, filepath.Separator)
	if k < root {
		return p[:root]
	}
	return p[:k]
}

// readPart is the real path of q, a path whose folder exists, and whether
// q exists. A missing q costs one read, which also tells whether it is a
// link to a place not made yet (linkTextOf).
func readPart(q string) (string, bool) {
	if !linkTextOf(q).exists {
		return "", false
	}
	real, err := evalLinks(q)
	return real, err == nil
}

// linkText is what the system holds at a path: whether anything is there,
// and, for a symbolic link, the path it leads to as written in it.
type linkText struct {
	exists bool
	to     string
}

// linkTextOf is the linkText of the clean absolute path p; a running check
// reads each path once.
func linkTextOf(p string) linkText {
	return keptLookup(func(m *lookupMemo) map[string]linkText { return m.links }, p, readLinkText)
}

func readLinkText(p string) linkText {
	countRead()
	fi, err := os.Lstat(p)
	if err != nil {
		return linkText{}
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return linkText{exists: true}
	}
	countRead()
	to, err := os.Readlink(p)
	if err != nil {
		return linkText{exists: true}
	}
	return linkText{exists: true, to: to}
}

// maxLinkHops is how many links realPath follows to places not made yet
// in one path, as Linux follows links (macOS stops at 32): a loop of links
// ends there.
const maxLinkHops = 40

// realPath is p with its links followed as the system follows them when
// it writes p, so link/state.json counts when link leads to komando's
// folder: the real path of the deepest folder of p that exists, and the
// rest of p. A link whose target is not there yet still leads to its
// target, which writing through the link makes: the guard reads it there.
// A running check reads each folder once (linkEndOf, linkTextOf).
func realPath(p string) string {
	hops := maxLinkHops
	return realPathHops(p, &hops)
}

// realPathHops is realPath with the links it may still follow to places
// not made yet; kernelPathHops shares them, so a link that leads through
// itself ends too.
func realPathHops(p string, hops *int) string {
	if !filepath.IsAbs(p) {
		return p
	}
	p = filepath.Clean(p)
	for *hops > 0 {
		*hops--
		e := linkEndOf(p)
		if e.n == len(p) {
			return e.real
		}
		// the first part of p that is missing may be a link to a place not
		// made yet
		from := e.n
		if from < len(p) && p[from] == filepath.Separator {
			from++
		}
		end := len(p)
		if k := strings.IndexByte(p[from:], filepath.Separator); k >= 0 {
			end = from + k
		}
		to := linkTextOf(p[:end]).to
		if to == "" {
			return filepath.Join(e.real, p[e.n:])
		}
		if !filepath.IsAbs(to) {
			to = e.real + string(filepath.Separator) + to
		}
		if hasDotDot(to) {
			to = kernelPathHops(to, hops) // a .. goes up from where a link before it leads
		}
		p = filepath.Clean(to + p[end:])
	}
	return p
}

// realPlaces are the places paths really are (realPath), one for each
// path in its order; a running check reads a set once.
func realPlaces(paths []string) []string {
	return keptLookup(func(m *lookupMemo) map[string][]string { return m.places }, strings.Join(paths, "\x00"), func(string) []string {
		reals := make([]string, len(paths))
		for i, p := range paths {
			reals[i] = realPath(p)
		}
		return reals
	})
}

// countScan counts one read of a whole line made for a check (the tests
// read the count: lookups.lastScans).
func countScan() {
	lookups.mu.Lock()
	lookups.scans++
	lookups.mu.Unlock()
}

// komandoWordInLine says whether the line has komando as a word of its own
// (komandoRunWord). Every command of a line asks it of the whole line, so
// it is read once per check, and not at all for a line without the name:
// the regular expression read the whole line for each command, which took
// seconds for a long line of short commands.
func komandoWordInLine(line string) bool {
	if !strings.Contains(line, "komando") {
		return false
	}
	return keptFor(keptKey{name: "komando word in line", a: line}, func() bool { countScan(); return komandoRunWord.MatchString(line) })
}

// komandoInLine says whether the line runs komando or has it as a word of
// its own (lineRunsKomando, komandoWordInLine), read once per check.
func komandoInLine(line string) bool {
	if !strings.Contains(line, "komando") {
		return false
	}
	return keptFor(keptKey{name: "komando in line", a: line}, func() bool { countScan(); return lineRunsKomando(line) || komandoWordInLine(line) })
}

// textEdit puts with in place of line[start:end].
type textEdit struct {
	start, end int
	with       string
}

// applyEdits is line with edits made; they are in order and apart.
func applyEdits(line string, edits []textEdit) string {
	if len(edits) == 0 {
		return line
	}
	var b strings.Builder
	at := 0
	for _, e := range edits {
		b.WriteString(line[at:e.start])
		b.WriteString(e.with)
		at = e.end
	}
	b.WriteString(line[at:])
	return b.String()
}

// editedFrom is where the position p of applyEdits(line, edits) stands in
// line. A byte in an edit's text stands where the text it replaced starts,
// or, when p ends a span (end: its last byte is p-1), where it ends.
func editedFrom(edits []textEdit, p int, end bool) int {
	b, shift := p, 0 // shift: how far the edits so far moved what follows them
	if end {
		b = p - 1
	}
	for _, e := range edits {
		from := e.start + shift
		switch {
		case b < from:
			return p - shift
		case b < from+len(e.with):
			if end {
				return e.end
			}
			return e.start
		}
		shift += len(e.with) - (e.end - e.start)
	}
	return p - shift
}

// preparedLine is a shell line as checkShellIn reads it (prepareLine),
// with the edits of each step that made it: a span of text is placed in
// the raw line by these positions (rawSpan), never by a search for its
// text, which the raw line may hold in other places too.
type preparedLine struct {
	text  string
	steps [3][]textEdit
}

// prepareLine is raw without the bodies of its quoted here-documents
// (stripQuotedHeredocs), its line joins undone (joinContinuedLines) and
// its $'...' decoded (decodeDollarQuotes).
func prepareLine(raw string) preparedLine {
	p, text := preparedLine{}, raw
	for i, edits := range [3]func(string) []textEdit{quotedBodies, lineJoins, dollarQuotes} {
		p.steps[i] = edits(text)
		text = applyEdits(text, p.steps[i])
	}
	p.text = text
	return p
}

// rawSpan is where text[s:e] stands in the raw line.
func (p preparedLine) rawSpan(s, e int) (int, int) {
	for i := len(p.steps) - 1; i >= 0; i-- {
		s, e = editedFrom(p.steps[i], s, false), editedFrom(p.steps[i], e, true)
	}
	return s, e
}

// rawEdits are edits of text, made in the raw line at the same places.
func (p preparedLine) rawEdits(edits []textEdit) []textEdit {
	out := make([]textEdit, len(edits))
	for i, e := range edits {
		s, end := p.rawSpan(e.start, e.end)
		out[i] = textEdit{start: s, end: end, with: e.with}
	}
	return out
}

// joinBody is the body of a here-document whose word is not quoted with
// each \ and line break dropped, as every shell drops them before it
// expands the body: '$\<newline>(...)' runs.
func joinBody(body string) string {
	if !strings.Contains(body, "\\\n") {
		return body
	}
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' && i+1 < len(body) {
			if i++; body[i] != '\n' {
				b.WriteByte('\\')
				b.WriteByte(body[i])
			}
			continue
		}
		b.WriteByte(body[i])
	}
	return b.String()
}

// docLine is the line of a here-document body at line[pos:], to its line
// break, and where the text after it starts. When join is set (its word
// is not quoted) the line goes on after a \ and line break and is cut
// into parts there: sh, bash and zsh join such lines before they compare
// them with the word, and dash reads them apart.
func docLine(line string, pos int, join bool) (int, []string) {
	var parts []string
	from := pos
	for k := pos; k < len(line); k++ {
		switch {
		case line[k] == '\n':
			return k + 1, append(parts, line[from:k])
		case join && line[k] == '\\' && k+1 < len(line):
			if k++; line[k] == '\n' {
				parts, from = append(parts, line[from:k-1]), k+1
			}
		}
	}
	return len(line), append(parts, line[from:])
}

// bodyEnds says whether the line of a body made of parts (docLine) is
// the word w. For <<- the shells drop the tabs in front of the line; bash
// goes on dropping them after a \ and line break there, zsh not, and both
// such lines are odd (endHeredocs).
func bodyEnds(parts []string, w string, strip bool) bool {
	line := strings.Join(parts, "")
	if strip {
		line = strings.TrimLeft(line, "\t")
	}
	return line == w
}

// oldBodyEnds says whether v0.33.0 ended a body at the line made of parts
// (docLine): it read each line as written, with its tabs in front dropped
// also for <<.
func oldBodyEnds(parts []string, w string) bool {
	for i, p := range parts {
		if i < len(parts)-1 {
			p += `\`
		}
		if strings.TrimLeft(p, "\t") == w {
			return true
		}
	}
	return false
}

// hiddenFeed reads the command seg, which starts at line[start:] and has
// the words words: when it is a hidden shell the guard can show to be a
// shell (fedShell) that reads its script from its input while the line
// hands it text there (a here-document, a here-string, a pipe), edits are
// the edits of seg that write its program as sh and leave busybox and
// toybox out: the text it is fed is then read as for a shell named
// outright (feedReader). A shell named outright whose -c script runs
// what it reads from its input (scriptReadsInput) is written as sh the
// same way, without its -c and script. Each word is placed by the lexer's positions
// (rawWordSpans). ok is false for any other command; edits is nil when the
// guard cannot place its words.
func hiddenFeed(cl *call, line, seg string, start int, words []string, vars lineVars, home, cwd string) (edits []textEdit, ok bool) {
	spans := rawWordSpans(seg)
	placed := len(spans) == len(words)
	words = beforeComment(seg, words, spans)
	stdin := scriptReadsInput(words) // a -c script that runs what it reads from its input
	prog, args := program(words)
	if prog == "source" || prog == "." {
		stdin = len(args) == 0 || stdinFile(args[0]) || strings.Contains(seg, "<(")
	}
	if !stdin && !vars.fedShell(cl, words, home, cwd) {
		return nil, false
	}
	if !stdin && !interactiveShell(args) {
		return nil, false // a -c text or a script file: read as such
	}
	before := strings.TrimRight(line[:start], " \t\n")
	pipes := func(b string) bool {
		b = strings.TrimRight(b, " \t")
		return strings.HasSuffix(b, "|&") || strings.HasSuffix(b, "|") && !strings.HasSuffix(b, "||")
	}
	piped := pipes(before)
	for i := strings.LastIndexByte(before, '\n') + 1; i < len(before) && !piped; i++ {
		piped = before[i] == '#' && pipes(before[:i]) // a comment after the pipe: any # may start it
	}
	if !piped && !strings.Contains(seg, "<<") {
		return nil, false
	}
	at := readWrappers(words, nil).at
	if (prog == "source" || prog == ".") && (len(args) == 0 || strings.Contains(seg, "<(")) {
		return nil, true // source of what the line feeds it: refused
	}
	if !placed || at < 0 {
		return nil, true
	}
	for i, sp := range spans[:len(words)] {
		switch base := filepath.Base(words[i]); {
		case i == at:
			edits = append(edits, textEdit{start: sp[0], end: sp[1], with: "sh"})
		case i > at && stdin:
			edits = append(edits, textEdit{start: sp[0], end: sp[1]}) // the -c and its script
		case base == "busybox" || base == "toybox":
			edits = append(edits, textEdit{start: sp[0], end: sp[1]})
		}
	}
	return edits, true
}

// feedReader collects the hidden shells of a line that it feeds text
// (hiddenFeed) and reads the raw line raw with each written as sh (check).
// prep places each edit of the line read (prep.text) in raw.
type feedReader struct {
	prep  preparedLine
	raw   string
	edits []textEdit
}

// add keeps the edits of the command seg of line, which starts at
// line[start:], when it is a hidden shell fed text; one whose words the
// guard cannot place is refused.
func (f *feedReader) add(cl *call, line, seg string, start int, words []string, vars lineVars, home, cwd string) guardDecision {
	edits, ok := hiddenFeed(cl, line, seg, start, words, vars, home, cwd)
	if ok && edits == nil {
		return deny("the line hands text to a shell that komando's guard does not read as one (behind busybox or toybox, or named by a variable or a command output), in a form it cannot place; run the shell by its name, or give the text with -c")
	}
	for _, e := range edits {
		f.edits = append(f.edits, textEdit{start: start + e.start, end: start + e.end, with: e.with})
	}
	return allow()
}

// check reads the text handed on by raw with each kept command written as
// sh, as checkHandedText reads a line.
func (f *feedReader) check(cl *call, home, cwd string, depth int, vars lineVars, own ownTexts) guardDecision {
	if f.edits == nil {
		return allow()
	}
	return checkHandedText(cl, applyEdits(f.raw, f.prep.rawEdits(f.edits)), home, cwd, depth, vars, own)
}

// beforeComment is words, the words of seg placed at spans
// (rawWordSpans), up to a comment: a word whose # stands bare at its start
// in seg. The shell reads no word after it. With spans that do not place
// every word, words stay as they are.
func beforeComment(seg string, words []string, spans [][2]int) []string {
	if len(spans) != len(words) {
		return words
	}
	for i, sp := range spans {
		if sp[0] < len(seg) && seg[sp[0]] == '#' {
			return words[:i]
		}
	}
	return words
}

// scriptReadsInput says whether the simple command words is a shell named
// outright whose -c script runs what the shell reads from its input: a
// shell in it that reads its commands from its input or from /dev/stdin,
// source or . of the input or of a command output, eval of a value or a
// command output, or a command that is a value ($l, $(cat)).
func scriptReadsInput(words []string) bool {
	prog, args := program(words)
	if !isShell(filepath.Base(prog)) {
		return false
	}
	if slices.ContainsFunc(args, stdinFile) {
		return true // bash /dev/stdin
	}
	script := shellScript(args)
	if script == "" {
		return false
	}
	for _, seg := range splitShell(script) {
		p, a := program(shellWords(dropRedirects(seg)))
		switch base := filepath.Base(p); {
		case strings.ContainsAny(p, "$`") || strings.Contains(p, unknownOutput):
			return true // a command the input may give ($l, $(cat))
		case isShell(base) && interactiveShell(a), isShell(base) && slices.ContainsFunc(a, stdinFile):
			return true
		case p == "source" || p == ".":
			if len(a) == 0 || (a[0] == "-" || stdinFile(a[0]) || strings.ContainsAny(a[0], "($`") || strings.Contains(a[0], unknownOutput)) {
				return true
			}
		case base == "eval":
			if strings.ContainsAny(script, "$`") {
				return true
			}
		}
	}
	return false
}

// systemBins are the folders a language's program stands in when it is
// that program: folders only the system writes (not /usr/local/bin or
// /opt/homebrew/bin, which the user owns).
var systemBins = map[string]bool{"/bin": true, "/usr/bin": true, "/usr/sbin": true, "/sbin": true}

// nameMoves finds what makes a plain program name run something else:
// PATH set, hash -p, an alias.
var nameMoves = regexp.MustCompile(`(^|[^A-Za-z0-9_])(PATH\+?=|hash\s+-p|alias\s)`)

// codeOptions are the options that give a language's program its code as
// text, by program: lookupLanguages and more; python3.12 and the like are
// python3.
var codeOptions = map[string][]string{"python": {"-c"}, "python3": {"-c"}, "node": {"-e", "--eval", "-p", "--print"},
	"ruby": {"-e"}, "perl": {"-e", "-E"}, "php": {"-r"}, "deno": {"eval"}, "bun": {"-e", "--eval", "-p", "--print"}, "lua": {"-e"}}

// versionedName finds a program name with a version: python3.12, lua5.4.
var versionedName = regexp.MustCompile(`^([a-z]+?)[0-9.]*$`)

// redefinedCode are the code texts (the -c of python3, the -e of node, and
// the like: codeOptions) given to a language's program that the line may
// have made run something else: a function or an alias of that name, a
// PATH the line sets, hash -p, or a path outside the system's folders.
// Such a program may be a shell, so its code text is read as a shell line.
func redefinedCode(raw string) []string {
	line := prepareLine(raw).text
	moved := nameMoves.MatchString(line)
	var out []string
	for _, seg := range splitShell(line) {
		words := shellWords(dropRedirects(seg))
		prog, args := program(words)
		base := filepath.Base(prog)
		options, lang := codeOptions[base]
		if m := versionedName.FindStringSubmatch(base); !lang && m != nil {
			options, lang = codeOptions[m[1]]
			if m[1] == "python" {
				options, lang = codeOptions["python3"], true
			}
		}
		if !lang || !moved && !definesFunction(line, base) && (!strings.Contains(prog, "/") || systemBins[filepath.Dir(prog)]) {
			continue
		}
		for i, a := range args {
			if slices.Contains(options, a) && i+1 < len(args) {
				out = append(out, args[i+1])
			}
		}
	}
	return out
}

// ranTexts are the texts the shell line raw runs besides the ones it hands
// a shell (policy.HandedText): written here-documents it runs
// (ranBodies), values run as lines (valueScripts) and the code of a
// program name the line redefined (redefinedCode). why is a refusal.
func ranTexts(raw string) (texts []string, why string) {
	texts, why = valueScripts(raw)
	return append(append(texts, ranBodies(raw)...), redefinedCode(raw)...), why
}

// lookedUp is the name of the program a word made of one lookup names
// (outputText writes it so), and whether the word is one.
func lookedUp(w string) (string, bool) {
	name, ok := strings.CutPrefix(w, unknownOutput+"/")
	name, end := strings.CutSuffix(name, unknownOutput)
	return name, ok && end && name != "" && !strings.ContainsAny(name, "/$`"+unknownOutput)
}

// stdinFile says whether a names the input of the process as a file.
func stdinFile(a string) bool {
	return a == "/dev/stdin" || a == "/dev/fd/0" || a == "/proc/self/fd/0"
}
