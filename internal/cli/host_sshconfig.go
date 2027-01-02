package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/store"
)

// Import from and export to ~/.ssh/config.

func readFileOrStdin(cl *call, p string) ([]byte, error) {
	if p == "-" {
		return readAllStdin(cl)
	}
	return readLocalFile(cl, p)
}

// sshUsed are the ssh_config directives komando turns into host settings.
// sshHarmless change nothing komando needs (its own client already behaves
// that way or the option only tunes OpenSSH). Anything else is reported
// after an import, so a setting is never dropped silently.
var sshUsed = set("hostname user port identityfile proxyjump proxycommand")
var sshHarmless = set(`serveraliveinterval serveralivecountmax addkeystoagent usekeychain identitiesonly
stricthostkeychecking userknownhostsfile globalknownhostsfile loglevel compression controlmaster controlpath
controlpersist connecttimeout tcpkeepalive visualhostkey hashknownhosts preferredauthentications
pubkeyauthentication passwordauthentication kbdinteractiveauthentication updatehostkeys canonicalizehostname
checkhostip batchmode`)

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// sshConfigErr says why the config cannot be read. A new computer, or one
// that reaches its servers with a password, has no ~/.ssh/config at all:
// that is not a wrong path, so the hint is how to add a server instead.
func sshConfigErr(path string, err error) error {
	if errors.Is(err, os.ErrNotExist) && inventory.ExpandHome(path) == inventory.ExpandHome("~/.ssh/config") {
		e := localFileErr("FILE_NOT_FOUND", err, "add a server instead: `komando host ssh add web1 deploy@10.0.0.5`")
		e.Message = "there is no ~/.ssh/config on this computer"
		return e
	}
	return localFileErr("FILE_NOT_FOUND", err, "")
}

// sshBlock is one Host block of an OpenSSH config.
type sshBlock struct {
	patterns []string
	opts     map[string]string
	keys     []string // every IdentityFile: ssh tries them all
}

// sshConfigNotes says what of a server's settings komando did not take: the
// directives it does not use, and each IdentityFile after the first.
func sshConfigNotes(name string, opts map[string]string, keys []string) []string {
	var notes, dropped []string
	for k := range opts {
		if !sshUsed[k] && !sshHarmless[k] {
			dropped = append(dropped, k)
		}
	}
	if len(dropped) > 0 {
		sort.Strings(dropped)
		notes = append(notes, fmt.Sprintf("%s: not carried over: %s", name, strings.Join(dropped, ", ")))
	}
	var others []string // in the order ssh tries them
	for _, k := range keys {
		if k != keys[0] && !slices.Contains(others, k) {
			others = append(others, k)
		}
	}
	if len(others) > 0 {
		notes = append(notes, fmt.Sprintf("%s: a server here has one key file, %s; not carried over: %s (to use another: `komando host ssh edit %s --identity FILE`)",
			name, keys[0], strings.Join(others, ", "), name))
	}
	return notes
}

// parseSSHConfig reads an OpenSSH config into hosts, following Include;
// wildcard Host patterns become defaults. notes lists what it could not
// carry over (Match blocks, ProxyCommand, ...), per host.
func parseSSHConfig(path string) (hosts []*store.Host, notes []string, err error) {
	var blocks []*sshBlock
	matches := 0
	var read func(p string, depth int) error
	read = func(p string, depth int) error {
		if depth > 5 {
			return nil
		}
		f, err := os.Open(inventory.ExpandHome(p))
		if err != nil {
			if depth == 0 {
				return sshConfigErr(p, err)
			}
			return nil
		}
		defer f.Close()
		var cur *sshBlock
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, val := splitDirective(line)
			switch strings.ToLower(key) {
			case "include":
				for _, inc := range strings.Fields(val) {
					inc = inventory.ExpandHome(inc)
					if !filepath.IsAbs(inc) {
						inc = filepath.Join(filepath.Dir(inventory.ExpandHome(path)), inc)
					}
					matches, _ := filepath.Glob(inc)
					if len(matches) == 0 {
						notes = append(notes, "Include "+inc+": no such file")
					}
					for _, m := range matches {
						_ = read(m, depth+1)
					}
				}
			case "host":
				cur = &sshBlock{patterns: strings.Fields(val), opts: map[string]string{}}
				blocks = append(blocks, cur)
			case "match":
				cur = nil
				matches++
			default:
				if cur != nil {
					k := strings.ToLower(key)
					if _, set := cur.opts[k]; !set { // first value wins, like ssh
						cur.opts[k] = strings.Trim(val, `"`)
					}
					if k == "identityfile" {
						cur.keys = append(cur.keys, strings.Trim(val, `"`))
					}
				}
			}
		}
		return sc.Err()
	}
	if err := read(path, 0); err != nil {
		return nil, nil, err
	}
	if matches > 0 {
		notes = append(notes, fmt.Sprintf("%s skipped: komando cannot evaluate Match; add those settings to the hosts with `komando host ssh edit`", countOf(matches, "Match block")))
	}
	for _, b := range blocks {
		for _, pat := range b.patterns {
			if strings.ContainsAny(pat, "*?!") {
				if !strings.HasPrefix(pat, "!") {
					notes = append(notes, "Host "+pat+": used as defaults, not a server")
				}
				continue
			}
			opts := map[string]string{}
			var keys []string
			// later wildcard blocks only fill unset values (ssh: first match wins)
			for _, ob := range blocks {
				if !blockMatches(ob.patterns, pat) {
					continue
				}
				keys = append(keys, ob.keys...)
				for k, v := range ob.opts {
					if _, ok := opts[k]; !ok {
						opts[k] = v
					}
				}
			}
			name := pat
			if !inventory.NameRe.MatchString(name) {
				notes = append(notes, fmt.Sprintf("Host %s: not a name komando can use (letters, digits, . _ -)", pat))
				continue
			}
			// HostName may use %h (the name typed) and %% (a literal %)
			hostname := strings.NewReplacer("%h", pat, "%%", "%").Replace(opts["hostname"])
			h := &store.Host{Name: name, Address: hostname, User: opts["user"], Via: opts["proxyjump"]}
			if pc := opts["proxycommand"]; pc != "" && !strings.EqualFold(pc, "none") && h.Via == "" {
				h.ProxyCommand = pc // your own ssh config: the same program runs as with ssh
			}
			if h.Address == "" {
				h.Address = pat
			}
			if p, err := strconv.Atoi(opts["port"]); err == nil {
				h.Port = p
			}
			if id := opts["identityfile"]; id != "" {
				h.Identity = inventory.ExpandHome(id)
			}
			if h.Via == "none" {
				h.Via = ""
			}
			notes = append(notes, sshConfigNotes(name, opts, keys)...)
			hosts = append(hosts, h)
		}
	}
	return hosts, notes, nil
}

func blockMatches(patterns []string, host string) bool {
	matched := false
	for _, p := range patterns {
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		if ok, _ := filepath.Match(p, host); ok {
			if neg {
				return false
			}
			matched = true
		}
	}
	return matched
}

func splitDirective(line string) (string, string) {
	if i := strings.IndexAny(line, " \t="); i > 0 {
		return line[:i], strings.TrimSpace(strings.TrimLeft(line[i:], " \t="))
	}
	return line, ""
}
