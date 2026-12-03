package cli

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/out"
)

// secretForm places a secret value in one position of a command: the
// words after -- (one word is a script), exec's --env, and whether the
// server is Windows. ok is false when v cannot stand there as written.
type secretForm struct {
	name  string
	place func(v string) (words, env []string, windows, ok bool)
}

// Quotings of v as a person writes it in a script: single quotes, double
// quotes, a backslash before each character that is not a letter or a
// digit.
var quotings = []func(string) string{
	out.ShellWord,
	func(v string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "`", "\\`").Replace(v) + `"`
	},
	func(v string) string {
		var b strings.Builder
		for _, r := range v {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
				b.WriteByte('\\')
			}
			b.WriteRune(r)
		}
		return b.String()
	},
}

// jsonBody is v as the inside of a JSON string.
func jsonBody(v string) string {
	b, _ := json.Marshal(v)
	return string(b[1 : len(b)-1])
}

// secretForms are the positions the masker knows, each with every name
// form and quoting: settings (NAME=, export, $env:, set), options
// (--password VALUE, --password=, -pVALUE, curl -u), JSON in a word with a
// substitution, $( ), backquotes, ${ :- }, a here-document, a comment, an
// interpreter's program, PowerShell, cmd, scripts in scripts to depth 4,
// argument vectors, and --env.
func secretForms() []secretForm {
	names := []string{"PGPASSWORD", "API_TOKEN", "X_SECRET", "MYSQL_PWD", "db_password"}
	no := func(v, chars string) bool { return !strings.ContainsAny(v, chars) }
	var forms []secretForm
	add := func(name string, f func(v string) (words, env []string, windows, ok bool)) {
		forms = append(forms, secretForm{name, f})
	}
	script := func(s string) ([]string, []string, bool, bool) { return []string{s}, nil, false, true }
	for qi, q := range quotings {
		q := q
		for _, n := range names {
			n := n
			add(fmt.Sprintf("setting %s, quoting %d", n, qi), func(v string) ([]string, []string, bool, bool) {
				return script(n + "=" + q(v) + " step_one -x; step_two")
			})
		}
		add(fmt.Sprintf("--password VALUE, quoting %d", qi), func(v string) ([]string, []string, bool, bool) {
			return script("step_one --password " + q(v) + " -e x; step_two")
		})
		add(fmt.Sprintf("--password=, quoting %d", qi), func(v string) ([]string, []string, bool, bool) {
			return script("step_one --password=" + q(v) + " && step_two")
		})
		add(fmt.Sprintf("NAME= VALUE in a script, quoting %d", qi), func(v string) ([]string, []string, bool, bool) {
			return script("echo token= " + q(v) + "; step_two")
		})
		add(fmt.Sprintf("export, quoting %d", qi), func(v string) ([]string, []string, bool, bool) {
			return script("export API_TOKEN=" + q(v) + "; step_two")
		})
		add(fmt.Sprintf("$( ), quoting %d", qi), func(v string) ([]string, []string, bool, bool) {
			return script("echo $(PGPASSWORD=" + q(v) + " step_one) | step_two")
		})
		add(fmt.Sprintf("curl -u, quoting %d", qi), func(v string) ([]string, []string, bool, bool) {
			return script("curl -u admin:" + q(v) + " https://api.example/x")
		})
		add(fmt.Sprintf("mysql -pVALUE, quoting %d", qi), func(v string) ([]string, []string, bool, bool) {
			return script("mysql -h db -p" + q(v) + " app")
		})
		add(fmt.Sprintf("Authorization, quoting %d", qi), func(v string) ([]string, []string, bool, bool) {
			return script("curl -H " + q("Authorization: Bearer "+v) + " https://api.example/x")
		})
		for depth := 1; depth <= 4; depth++ {
			depth := depth
			add(fmt.Sprintf("sh -c to depth %d, quoting %d", depth, qi), func(v string) ([]string, []string, bool, bool) {
				s := "PGPASSWORD=" + q(v) + " step_one; step_two"
				for i := 0; i < depth; i++ {
					s = "sh -c " + out.ShellWord(s)
				}
				return script(s)
			})
		}
	}
	add("JSON in a word with $( ) (read 4 M2)", func(v string) ([]string, []string, bool, bool) {
		body := `{"user":"admin","password":"` + jsonBody(v) + `","host":"$(hostname)"}`
		return script(`curl -s -d "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`").Replace(body) + `" https://api.example/login`)
	})
	add("backquote", func(v string) ([]string, []string, bool, bool) {
		w, s, win, _ := script("echo `API_TOKEN=" + out.ShellWord(v) + " step_one`; step_two")
		return w, s, win, no(v, "`\\'")
	})
	add("${ :- } (read 4 L4)", func(v string) ([]string, []string, bool, bool) {
		w, s, win, _ := script("step_one --password=${PW:-" + v + "} -e x; step_two")
		return w, s, win, no(v, " \t'\"\\`${}()#")
	})
	add("here-document (read 4 M1)", func(v string) ([]string, []string, bool, bool) {
		return script("cat > /etc/app/db.env <<EOF\nDB_PASSWORD=" + v + "\nEOF\nsystemctl restart app")
	})
	add("comment", func(v string) ([]string, []string, bool, bool) {
		return script("uptime # password=" + v)
	})
	add("python3 -c", func(v string) ([]string, []string, bool, bool) {
		return script("python3 -c " + out.ShellWord(`import os; TOKEN="`+jsonBody(v)+`"; os.system("step_two")`))
	})
	add("mysql -e", func(v string) ([]string, []string, bool, bool) {
		return script("mysql -e " + out.ShellWord("UPDATE u SET password='"+strings.ReplaceAll(v, "'", "''")+"' WHERE id=1"))
	})
	ps := func(s string) ([]string, []string, bool, bool) { return []string{s}, nil, true, true }
	add("PowerShell $env: (read 4 M1)", func(v string) ([]string, []string, bool, bool) {
		return ps("$env:PGPASSWORD=" + out.PSQ(v) + "; psql -h db")
	})
	add("PowerShell $env: with blanks", func(v string) ([]string, []string, bool, bool) {
		return ps("$env:API_TOKEN = " + out.PSQ(v) + "; Restart-Service w3svc")
	})
	add("PowerShell ConvertTo-SecureString", func(v string) ([]string, []string, bool, bool) {
		return ps("$p = ConvertTo-SecureString " + out.PSQ(v) + " -AsPlainText -Force")
	})
	add("cmd /c set", func(v string) ([]string, []string, bool, bool) {
		w, e, win, _ := ps(`cmd /c "set PGPASSWORD=` + v + `&& psql"`)
		return w, e, win, no(v, `"`)
	})
	for _, windows := range []bool{false, true} {
		windows := windows
		argv := func(w ...string) ([]string, []string, bool, bool) { return w, nil, windows, true }
		tag := map[bool]string{false: "sh", true: "PowerShell"}[windows]
		add("argv --password=, "+tag, func(v string) ([]string, []string, bool, bool) { return argv("mysql", "--password="+v, "-e", "x") })
		add("argv --password VALUE, "+tag, func(v string) ([]string, []string, bool, bool) { return argv("mysql", "--password", v, "-e", "x") })
		add("argv env NAME=, "+tag, func(v string) ([]string, []string, bool, bool) { return argv("env", "PGPASSWORD="+v, "psql", "-l") })
		add("argv URL, "+tag, func(v string) ([]string, []string, bool, bool) {
			u := url.URL{Scheme: "postgres", User: url.UserPassword("app", v), Host: "db", Path: "/app"}
			return argv("psql", u.String(), "-c", "x")
		})
		add("argv --from-literal (read 4 M1), "+tag, func(v string) ([]string, []string, bool, bool) {
			return argv("kubectl", "create", "secret", "generic", "db", "--from-literal=password="+v, "--from-literal", "db="+v)
		})
		add("argv sh -c, "+tag, func(v string) ([]string, []string, bool, bool) {
			return argv("sh", "-c", "X_TOKEN="+out.ShellWord(v)+"; step_two")
		})
		add("argv JSON with $( ), "+tag, func(v string) ([]string, []string, bool, bool) {
			return argv("curl", "-d", `{"password":"`+jsonBody(v)+`","host":"$(hostname)"}`, "https://api.example")
		})
		add("argv python3 -c, "+tag, func(v string) ([]string, []string, bool, bool) {
			return argv("python3", "-c", `TOKEN="`+jsonBody(v)+`"; import os`)
		})
		add("argv curl -u, "+tag, func(v string) ([]string, []string, bool, bool) { return argv("curl", "-u", "admin:"+v, "https://x") })
		add("argv mysql -pVALUE, "+tag, func(v string) ([]string, []string, bool, bool) { return argv("mysql", "-p"+v, "app") })
		add("argv sshpass -p, "+tag, func(v string) ([]string, []string, bool, bool) { return argv("sshpass", "-p", v, "ssh", "web1") })
	}
	// audit read 5: a value in its own word after NAME= or a split key (L2),
	// htpasswd -nb (L3), and more programs' plain password words
	add("argv NAME= VALUE", func(v string) ([]string, []string, bool, bool) {
		return []string{"echo", "token=", v}, nil, false, true
	})
	add("argv split JSON key", func(v string) ([]string, []string, bool, bool) {
		return []string{"curl", "-d", `{"password":`, `"` + jsonBody(v) + `"}`, "https://x"}, nil, false, true
	})
	add("htpasswd -nb", func(v string) ([]string, []string, bool, bool) {
		return script("htpasswd -nbB admin " + out.ShellWord(v))
	})
	add("redis-cli CONFIG SET requirepass", func(v string) ([]string, []string, bool, bool) {
		return script("redis-cli -h db CONFIG SET requirepass " + out.ShellWord(v))
	})
	add("aws configure set", func(v string) ([]string, []string, bool, bool) {
		return script("aws configure set aws_secret_access_key " + out.ShellWord(v))
	})
	add("docker login -p", func(v string) ([]string, []string, bool, bool) {
		return script("docker login -u bot -p " + out.ShellWord(v) + " registry.example")
	})
	add("echo | sudo -S", func(v string) ([]string, []string, bool, bool) {
		return script("echo " + out.ShellWord(v) + " | sudo -S systemctl restart app")
	})
	add("sudo -S <<<", func(v string) ([]string, []string, bool, bool) { return script("sudo -S id <<< " + out.ShellWord(v)) })
	add("rabbitmqctl add_user", func(v string) ([]string, []string, bool, bool) {
		return script("rabbitmqctl add_user bot " + out.ShellWord(v))
	})
	add("--env", func(v string) ([]string, []string, bool, bool) {
		return []string{"psql", "-l"}, []string{"PGPASSWORD=" + v}, false, true
	})
	return forms
}

// drawSecret is a generated secret: 8 to 24 printable characters, half
// of them starting with a character a shell or a parser reads as more
// than text (read 4 M1). Values komando keeps as written (a reference)
// and values that start with - are not drawn.
func drawSecret(r *rand.Rand) string {
	const first = "&;<>|'\" \t"
	for {
		b := make([]byte, 8+r.Intn(17))
		for i := range b {
			b[i] = byte(0x20 + r.Intn(0x7f-0x20))
		}
		if r.Intn(2) == 0 {
			b[0] = first[r.Intn(len(first))]
		}
		if v := string(b); !strings.HasPrefix(v, "-") && !keepsAsWritten(v) {
			return v
		}
	}
}

// Property A, no secret: for generated values in every position of
// secretForms, no copy komando stores or sends (everyCopy, every field)
// holds four consecutive characters of the value that the same copy for
// another value does not hold too.
func TestStoredCopiesHoldNoSecretProperty(t *testing.T) {
	r := rand.New(rand.NewSource(20261204))
	forms := secretForms()
	const perForm = 60
	tried := 0
	for _, f := range forms {
		skel, senv, swin, _ := f.place("\x01\x02\x03\x04")
		skeleton := everyCopy(skel, senv, swin, true)
		for n := 0; n < perForm; n++ {
			v := drawSecret(r)
			words, env, windows, ok := f.place(v)
			if !ok {
				continue
			}
			tried++
			for name, copy := range everyCopy(words, env, windows, n%15 == 0) {
				allowed := skeleton[name]
				if name == "note" { // its fixed wording, for every character a shell reads
					allowed += wordsNote([]string{"x=1", "*?[$`|;&<>{a,b}~", "~"}, windows)
				}
				if run := leaks(v, copy, allowed); run != "" {
					t.Fatalf("%s, value %q: %s holds %q: %q", f.name, v, name, run, copy)
				}
			}
		}
	}
	if tried < len(forms)*perForm/2 {
		t.Fatalf("only %d values placed", tried)
	}
}

// Property B, the log says what ran: for generated scripts of known
// command names joined by every operator, with and without blanks, every
// name is in the record's names, in order; also as a sh -c word among
// words, and as PowerShell statements.
func TestStoredRecordNamesWhatRanProperty(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	known := []string{"uptime", "df", "ls", "grep", "awk", "sed", "tail", "head", "cat", "wc", "sort", "uniq", "cut", "date", "hostname", "systemctl", "journalctl", "psql", "mysql", "rm"}
	ops := []string{";", "&&", "||", "|", "&", "\n"}
	for n := 0; n < 3000; n++ {
		var b strings.Builder
		var want []string
		for j := 0; j < 1+r.Intn(6); j++ {
			if j > 0 {
				op := ops[r.Intn(len(ops))]
				if r.Intn(2) == 0 {
					op = " " + op + " "
				}
				b.WriteString(op)
			}
			name := known[r.Intn(len(known))]
			want = append(want, name)
			b.WriteString(name)
			if r.Intn(2) == 0 {
				b.WriteString(" -x " + out.ShellWord(fmt.Sprintf("arg %d", j)))
			}
		}
		s := b.String()
		// audit read 5, L1: behind a config with a password whose words hold
		// the names inside longer words (certificate, format, tls, https)
		config := "cat > /etc/app/config.yml <<EOF\npassword: Xy7Qw9abc\nlog_format: json\nssl_certificate: /etc/ssl/app.pem\ntls: https://github.com/x valid uid tcp environment update used\nEOF\n"
		for _, c := range []struct {
			words  []string
			prefix []string
		}{{[]string{s}, nil}, {[]string{"sh", "-c", s}, []string{"sh"}}, {[]string{config + s}, []string{"cat"}}} {
			got := out.StoreRun(c.words, out.RunSh).Names()
			if exp := append(append([]string(nil), c.prefix...), want...); strings.Join(got, " ") != strings.Join(exp, " ") {
				t.Fatalf("%q: names %q, want %q", c.words, got, exp)
			}
		}
	}
	cmdlets := []string{"Get-Service", "Restart-Service", "Get-Process", "Stop-Process", "Get-ChildItem", "Remove-Item", "Select-Object", "Where-Object"}
	for n := 0; n < 1000; n++ {
		var b strings.Builder
		var want []string
		for j := 0; j < 1+r.Intn(5); j++ {
			if j > 0 {
				b.WriteString([]string{";", " ; ", "|", " | ", "\n"}[r.Intn(5)])
			}
			name := cmdlets[r.Intn(len(cmdlets))]
			want = append(want, name)
			b.WriteString(name + " -Name x")
		}
		if got := out.StoreRun([]string{b.String()}, out.RunPowerShell).Names(); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("%q: names %q, want %q", b.String(), got, want)
		}
	}
}
