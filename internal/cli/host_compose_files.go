package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/policy"
	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// envFileMark marks a group in serverComposeFiles that is an env file
// (--env-file), read for COMPOSE_FILE rather than as a compose file.
const envFileMark = "\x00env:"

// composeFileMax is the most of a compose file on the server komando reads
// to rate it; a larger one is rated as one it cannot check.
const composeFileMax = 1 << 20

// composeDefaultNames are the files `docker compose` looks for, in its
// order, when no -f is given: the first one there is used.
func composeDefaultNames(dir string) []string {
	var names []string
	for _, n := range []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"} {
		if dir != "" {
			n = path.Join(dir, n)
		}
		names = append(names, n)
	}
	return names
}

// serverComposeFiles lists the compose files on the server a docker
// command starts containers from: `stack deploy -c FILE` and `compose -f
// FILE up/create/run/...`. Each group is one file; a group of several is
// compose's default names, of which the first there counts. nil when the
// command starts nothing from a file.
func serverComposeFiles(args []string) [][]string {
	rest, err := skipGlobals(args, dockerGlobalFlags, "docker")
	if err != nil || len(rest) < 2 {
		return nil
	}
	verb, sub := strings.ToLower(rest[0]), strings.ToLower(rest[1])
	switch {
	case verb == "stack" && oneOf(sub, "deploy", "up"):
		return flagFiles(rest[2:], "-c", "--compose-file")
	case verb == "compose":
		return composeFiles(rest[1:])
	}
	return nil
}

// composeFiles reads `docker compose`'s global flags for -f and
// --project-directory, then its subcommand.
func composeFiles(args []string) [][]string {
	var files [][]string
	var envFiles []string
	dir := ""
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		name, val, hasValue := strings.Cut(args[0], "=")
		takes := composeGlobalFlags[name]
		args = args[1:]
		if takes && !hasValue && len(args) > 0 {
			val, args = args[0], args[1:]
		}
		switch name {
		case "-f", "--file":
			files = append(files, []string{val})
		case "--project-directory":
			dir = val
		case "--env-file":
			envFiles = append(envFiles, val)
		}
	}
	if len(args) == 0 || !oneOf(strings.ToLower(args[0]), "up", "create", "run", "start", "restart", "pull", "build", "watch", "scale") {
		return nil
	}
	if len(files) == 0 {
		files = [][]string{composeDefaultNames(dir)}
		for _, e := range envFiles {
			files = append(files, []string{envFileMark + e}) // it may set COMPOSE_FILE
		}
	}
	return files
}

// flagFiles collects the values of a flag given as `-c FILE` or `-c=FILE`.
func flagFiles(args []string, names ...string) [][]string {
	var files [][]string
	for i := 0; i < len(args); i++ {
		name, val, hasValue := strings.Cut(args[i], "=")
		if !oneOf(name, names...) {
			// a short flag glued to its value: -cFILE
			for _, n := range names {
				if len(n) == 2 && strings.HasPrefix(args[i], n) && len(args[i]) > 2 {
					files = append(files, []string{args[i][2:]})
				}
			}
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				break
			}
			i++
			val = args[i]
		}
		files = append(files, []string{val})
	}
	return files
}

// composeFilesRisk reads each compose file with read and says why the
// command must count as destructive: a file that escapes into the host
// (composeEscapes), or one komando cannot read and so cannot check. ""
// when every file is checked and stays in its containers.
func composeFilesRisk(read func(p string) ([]byte, error), groups [][]string) string {
	why, _ := composeFilesRated(read, groups)
	return why
}

// ratedFile is a compose file as komando read and rated it.
type ratedFile struct {
	path string
	data []byte
}

// composeFilesRated is composeFilesRisk plus, when every file is safe, the
// compose files docker reads with the bytes komando rated, in compose's
// order (the file, then its override), so the run can hand docker those
// bytes (pinnedDockerLine, C121).
func composeFilesRated(read func(p string) ([]byte, error), groups [][]string) (string, []ratedFile) {
	var used []ratedFile
	for _, g := range groups {
		if e, ok := strings.CutPrefix(g[0], envFileMark); ok {
			if why := envFileRisk(read, e, false); why != "" {
				return why, nil
			}
			continue
		}
		found := false
		for i, p := range g {
			if p == "-" || p == "" {
				return "the compose file comes from standard input, which komando cannot check", nil
			}
			b, err := read(p)
			if errors.Is(err, os.ErrNotExist) && i < len(g)-1 {
				continue // the next of compose's default names
			}
			if err != nil {
				return fmt.Sprintf("komando cannot read %s on the server (%s), so it cannot check what the services get", p, firstLine(err.Error())), nil
			}
			if esc := composeEscapes(b); esc != "" {
				return p + ": " + esc, nil
			}
			used = append(used, ratedFile{p, b})
			found = true
			break
		}
		if found && len(g) > 1 {
			why, over := composeDefaultsRisk(read, path.Dir(g[0]))
			if why != "" {
				return why, nil
			}
			if over != nil {
				used = append(used, *over)
			}
		}
		if !found {
			return "komando found no compose file on the server to check", nil
		}
	}
	return "", used
}

// composeDefaultsRisk checks what compose adds to its own file names when
// no -f is given: the override files it merges, and a COMPOSE_FILE in the
// folder's .env that names other files. It returns the first override
// file there, the one compose merges.
func composeDefaultsRisk(read func(p string) ([]byte, error), dir string) (string, *ratedFile) {
	if dir == "." {
		dir = ""
	}
	var first *ratedFile
	for _, n := range []string{"compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml", "docker-compose.override.yml"} {
		p := path.Join(dir, n)
		b, err := read(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Sprintf("komando cannot read %s on the server (%s), so it cannot check what the services get", p, firstLine(err.Error())), nil
		}
		if esc := composeEscapes(b); esc != "" {
			return p + ": " + esc, nil
		}
		if first == nil {
			first = &ratedFile{p, b}
		}
	}
	return envFileRisk(read, path.Join(dir, ".env"), true), first
}

// envFileRisk reads an env file compose reads and says why it counts as
// destructive: it sets COMPOSE_FILE or COMPOSE_PATH_SEPARATOR, so compose
// reads files komando does not check, or it cannot be read. A missing
// file is fine when optional (the folder's .env).
func envFileRisk(read func(p string) ([]byte, error), env string, optional bool) string {
	b, err := read(env)
	if optional && errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		return fmt.Sprintf("komando cannot read %s on the server (%s), which may name other compose files", env, firstLine(err.Error()))
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(l, "export"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
			l = strings.TrimSpace(rest)
		}
		k := l
		if i := strings.IndexAny(l, "=:"); i >= 0 {
			k = l[:i]
		}
		if k = strings.TrimSpace(k); k == "COMPOSE_FILE" || k == "COMPOSE_PATH_SEPARATOR" {
			return env + " sets " + k + ", so compose reads files komando does not check"
		}
	}
	return ""
}

// dockerLine is the docker command line komando runs on a server. A
// command that reads compose files runs without the server's own
// COMPOSE_FILE, so docker reads the files the guard read (C113).
func dockerLine(args []string) string {
	if serverComposeFiles(args) != nil {
		return "env -u COMPOSE_FILE -u COMPOSE_PATH_SEPARATOR docker " + quoteAll(args)
	}
	return "docker " + quoteAll(args)
}

// pinnedDockerLine is dockerLine for a command whose compose files komando
// rated (files): docker reads the rated bytes, not what the server's files
// hold when docker starts (C121). The first file goes on standard input
// (-c - from its own folder, or -f - with --project-directory), so
// relative paths in it resolve as before; each further file is the copy
// at copies[i-1] that stageComposeCopies wrote to a folder only komando's
// login can change. Without files, or without a copy for each further
// file, it is dockerLine.
func pinnedDockerLine(args []string, files []ratedFile, copies []string) (string, []byte) {
	rest, err := skipGlobals(args, dockerGlobalFlags, "docker")
	if len(files) == 0 || len(copies) != len(files)-1 || err != nil || len(rest) < 2 {
		return dockerLine(args), nil
	}
	globals := args[:len(args)-len(rest)]
	const env = "env -u COMPOSE_FILE -u COMPOSE_PATH_SEPARATOR docker "
	dir := path.Dir(files[0].path)
	if strings.ToLower(rest[0]) == "stack" {
		// stack deploy reads relative paths from the folder it runs in when the file is "-"
		words := append(append(slices.Clone(globals), rest[:2]...), "-c", "-")
		for _, c := range copies {
			words = append(words, "-c", c)
		}
		words = append(words, dropFlags(rest[2:], map[string]bool{"-c": true, "--compose-file": true}, "-c")...)
		return "cd " + sshx.Q(dir) + " && " + env + quoteAll(words), files[0].data
	}
	// compose: its global flags without -f and --project-directory, then the pinned ones
	tail := rest[1:]
	var kept []string
	for len(tail) > 0 && strings.HasPrefix(tail[0], "-") {
		name, val, glued := strings.Cut(tail[0], "=")
		n := 1
		if composeGlobalFlags[name] && !glued && len(tail) > 1 {
			val, n = tail[1], 2
		}
		switch name {
		case "--project-directory":
			dir = val
		case "-f", "--file":
		default:
			kept = append(kept, tail[:n]...)
		}
		tail = tail[n:]
	}
	words := append(append(slices.Clone(globals), "compose"), kept...)
	words = append(words, "--project-directory", dir, "-f", "-")
	for _, c := range copies {
		words = append(words, "-f", c)
	}
	return env + quoteAll(append(words, tail...)), files[0].data
}

// dropFlags removes the flags in names, with their values, from args;
// short is the one-letter form that may be glued to its value (-cFILE).
func dropFlags(args []string, names map[string]bool, short string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		name, _, glued := strings.Cut(args[i], "=")
		switch {
		case names[name] && glued:
		case names[name]:
			i++
		case short != "" && strings.HasPrefix(args[i], short) && len(args[i]) > len(short) && !strings.HasPrefix(args[i], "--"):
		default:
			out = append(out, args[i])
		}
	}
	return out
}

// serverComposeReason reads the compose files a docker command uses on
// each host (SFTP, at most composeFileMax each, no sudo) and rates them
// with composeFilesRisk. "" when the command uses none or all are safe.
func serverComposeReason(cl *call, st *store.State, hosts []*store.Host, args []string) string {
	for _, h := range hosts {
		if why, _ := serverComposeRated(cl, st, h, args); why != "" {
			if len(hosts) > 1 {
				why = "[" + h.Name + "] " + why
			}
			return why
		}
	}
	return ""
}

// serverComposeRated is serverComposeReason on one host, plus the files
// it rated safe with their bytes (composeFilesRated).
func serverComposeRated(cl *call, st *store.State, h *store.Host, args []string) (string, []ratedFile) {
	groups := serverComposeFiles(args)
	if len(groups) == 0 {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	why, files := "", []ratedFile(nil)
	err := withClient(cl, ctx, st, h, func(c *sshx.Client) error {
		sc, err := sftpClient(c)
		if err != nil {
			return err
		}
		defer sc.Close()
		why, files = composeFilesRated(func(p string) ([]byte, error) {
			if _, err := sc.Stat(p); err != nil {
				return nil, err
			}
			b, trunc, err := readRemote(cl, ctx, c, sc, p, false, composeFileMax)
			if err == nil && trunc {
				err = fmt.Errorf("larger than %s", term.HumanBytes(composeFileMax))
			}
			return b, err
		}, groups)
		return nil
	})
	if err != nil {
		return fmt.Sprintf("komando cannot read the compose file on %s (%s), so it cannot check what the services get", h.Name, firstLine(err.Error())), nil
	}
	return why, files
}

// execComposeReason reads the compose files that docker commands in exec
// text start containers from, with the reader `cluster swarm raw`
// uses, so a file that hands a service the server stops the text too.
// "" when no command starts containers from a file, or every file stays
// in its containers.
func execComposeReason(cl *call, st *store.State, hosts []*store.Host, command string) string {
	for _, r := range policy.DockerRuns(command) {
		if len(serverComposeFiles(r.Args)) == 0 {
			continue
		}
		if !r.DirKnown {
			return "starts containers from a compose file in a folder komando cannot tell (a cd to a variable, a subshell, COMPOSE_ settings), so komando cannot check what the services get"
		}
		if why := serverComposeReason(cl, st, hosts, composeArgsIn(r.Args, r.Dir)); why != "" {
			return "starts containers from a compose file: " + why
		}
	}
	return ""
}

// execComposeRuns are the docker commands in exec text whose folder
// komando can tell, as their words read from that folder.
func execComposeRuns(command string) [][]string {
	var runs [][]string
	for _, r := range policy.DockerRuns(command) {
		if r.DirKnown {
			runs = append(runs, composeArgsIn(r.Args, r.Dir))
		}
	}
	return runs
}

// composeArgsIn is a docker command's words as run in dir: relative -f,
// --file, -c and --compose-file values and --project-directory are joined
// to dir, and compose gets --project-directory dir when it has none.
func composeArgsIn(args []string, dir string) []string {
	if dir == "" {
		return args
	}
	join := func(p string) string {
		if p == "" || p == "-" || path.IsAbs(p) {
			return p
		}
		return path.Join(dir, p)
	}
	out := make([]string, 0, len(args)+2)
	hasDir := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, glued := strings.Cut(a, "=")
		switch {
		case !oneOf(name, "-f", "--file", "-c", "--compose-file", "--project-directory"):
			out = append(out, a)
		case glued:
			out = append(out, name+"="+join(val))
		case i+1 < len(args):
			out = append(out, a, join(args[i+1]))
			i++
		default:
			out = append(out, a)
		}
		hasDir = hasDir || name == "--project-directory"
	}
	if hasDir {
		return out
	}
	for i, a := range out {
		if strings.EqualFold(a, "compose") {
			return slices.Concat(out[:i+1], []string{"--project-directory", dir}, out[i+1:])
		}
	}
	return out
}

// pinSwarmRun is the line `cluster swarm raw` runs on the manager h, with
// what it sends on standard input: for a command whose compose files were
// rated, the pinned line (pinnedDockerLine), with copies of the second and
// later files staged on h. done removes the copies. A dry run stages
// nothing and shows the line as typed.
func pinSwarmRun(cl *call, ctx context.Context, st *store.State, h *store.Host, args []string, rated []ratedFile) (line string, stdin []byte, done func(), err error) {
	done = func() {}
	if len(rated) == 0 || cl.dryRun() {
		return dockerLine(args), nil, done, nil
	}
	copies, done, err := stageComposeCopies(cl, ctx, st, h, rated[1:])
	if err != nil {
		return "", nil, nil, out.Errf(out.ExitError, "COMPOSE_COPY_FAILED", "check that the home folder is writable and has free space: `komando host ssh exec TARGET --read-only -- df -h ~`",
			"komando cannot write its copy of the compose files on %s: %s", h.Name, firstLine(err.Error()))
	}
	line, stdin = pinnedDockerLine(args, rated, copies)
	cl.pinnedCompose = line
	return line, stdin, done, nil
}

// stageComposeCopies writes files, as rated, into a new folder in the
// login's home on h that only the login may open (0700, each file 0600,
// none there before), and returns their paths and a func that removes
// them. Docker reads these copies, never the files a writer of their
// own folder could change after the rating.
func stageComposeCopies(cl *call, ctx context.Context, st *store.State, h *store.Host, files []ratedFile) ([]string, func(), error) {
	if len(files) == 0 {
		return nil, func() {}, nil
	}
	var paths []string
	var dir string
	err := withClient(cl, ctx, st, h, func(c *sshx.Client) error {
		sc, err := sftpClient(c)
		if err != nil {
			return err
		}
		defer sc.Close()
		home, err := sc.Getwd()
		if err != nil {
			return err
		}
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return err
		}
		d := path.Join(home, fmt.Sprintf(".komando-compose-%x", rnd))
		if err := sc.Mkdir(d); err != nil { // fails when anything is there
			return err
		}
		dir = d
		if err := sc.Chmod(d, 0o700); err != nil {
			return err
		}
		for i, f := range files {
			p := path.Join(d, strconv.Itoa(i+1)+path.Ext(f.path))
			w, err := sc.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
			if err != nil {
				return err
			}
			if err := w.Chmod(0o600); err != nil {
				w.Close()
				return err
			}
			if _, err := w.Write(f.data); err != nil {
				w.Close()
				return err
			}
			if err := w.Close(); err != nil {
				return err
			}
			paths = append(paths, p)
		}
		return nil
	})
	done := func() {
		if dir == "" {
			return
		}
		_ = withClient(cl, context.Background(), st, h, func(c *sshx.Client) error {
			sc, err := sftpClient(c)
			if err != nil {
				return err
			}
			defer sc.Close()
			for _, p := range paths {
				_ = sc.Remove(p)
			}
			return sc.RemoveDirectory(dir)
		})
	}
	if err != nil {
		done()
		return nil, nil, err
	}
	return paths, done, nil
}
