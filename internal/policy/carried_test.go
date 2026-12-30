package policy

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func hitIDs(cmd string) []string {
	var ids []string
	for _, h := range Check(cmd, nil) {
		ids = append(ids, h.ID)
	}
	return ids
}

// Every name in essentialPkgs has a sample: a name written as a pattern
// ("ssh*") is matched against the samples alone, so an entry with none can
// be removed under a pattern unseen.
func TestEssentialPackagesHaveSamples(t *testing.T) {
	list, ok := strings.CutPrefix(essentialPkgs.String(), "^(")
	list, end := strings.CutSuffix(list, ")$")
	if !ok || !end || strings.ContainsAny(list, "()") {
		t.Fatalf("essentialPkgs is no longer one flat list of names: %s", essentialPkgs)
	}
	for _, name := range strings.Split(list, "|") {
		if !slices.ContainsFunc(essentialSamples, regexp.MustCompile("^(?:"+name+")$").MatchString) {
			t.Errorf("%s has no name in essentialSamples", name)
		}
	}
	for _, s := range essentialSamples {
		if !essentialPkgs.MatchString(s) {
			t.Errorf("the sample %s is no essential package", s)
		}
	}
}

// carriedCase: cmd must hit rule (when rule is set) or hit none of the
// carried rules (when rule is "").
type carriedCase struct {
	name, cmd, rule string
}

func runCarried(t *testing.T, cases []carriedCase) {
	t.Helper()
	carried := []string{"rm-files", "docker-rm", "docker-prune", "docker-kill", "docker-host", "container-shell", "pkg-remove-essential", "pkg-implicit-remove", "kubectl-scale-zero", "db-drop-user", "account-lock"}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ids := hitIDs(c.cmd)
			if c.rule != "" && !slices.Contains(ids, c.rule) {
				t.Errorf("%q: want rule %s, got %v", c.cmd, c.rule, ids)
			}
			if c.rule == "" {
				for _, id := range ids {
					if slices.Contains(carried, id) {
						t.Errorf("%q: want none of the carried rules, got %s", c.cmd, id)
					}
				}
			}
		})
	}
}

func TestRuleRmFiles(t *testing.T) {
	runCarried(t, []carriedCase{
		{"plain rm", "rm /srv/app/old.log", "rm-files"},
		{"recursive rm in tmp", "rm -rf /tmp/build", "rm-files"},
		{"sudo with user", "sudo -u deploy rm -f /srv/x", "rm-files"},
		{"after cd", "cd /srv && rm -r old", "rm-files"},
		{"unlink", "unlink /srv/app/current", "rm-files"},
		{"xargs", "find /srv -name '*.bak' | xargs -0 rm", "rm-files"},
		{"find delete", "find /srv/cache -type f -delete", "rm-files"},
		{"find exec rm", "find /srv -name x -exec rm {} +", "rm-files"},
		{"shred remove", "shred -u /srv/key", "rm-files"},
		{"in sh -c", `bash -c 'rm -f /srv/x'`, "rm-files"},
		{"in substitution", "echo $(rm /srv/x)", "rm-files"},
		{"full path", "/bin/rm /srv/x", "rm-files"},
		{"env wrapper", "env LANG=C nice -n 10 rm /srv/x", "rm-files"},
		{"timeout wrapper", "timeout 30 rm -rf /srv/x", "rm-files"},
		{"docker exec inner", "docker exec -u root web rm -rf /data", "rm-files"},
		{"kubectl exec inner", "kubectl exec -n prod web-0 -- rm /data/x", "rm-files"},
		{"powershell", `Remove-Item -Path C:\srv\old -Force`, "rm-files"},
		{"powershell pipe", `Get-ChildItem C:\logs | Remove-Item`, "rm-files"},
		{"cmd del", `cmd /c del C:\srv\x`, "rm-files"},
		{"grep for rm", `grep "rm -rf" notes.txt`, ""},
		{"echo rm", "echo rm /srv/x", ""},
		{"rm with no file", "rm --help", ""},
		{"find without delete", "find /srv -name '*.log'", ""},
		{"rmdir", "rmdir /srv/empty", "rm-files"},
		{"rmdir with no folder", "rmdir --help", ""},
		{"cmd rd", `cmd /c rd C:\srv\old`, "rm-files"},
		{"command -v lookup", "command -v rm", ""},
	})
}

func TestRuleDocker(t *testing.T) {
	runCarried(t, []carriedCase{
		{"rm", "docker rm web", "docker-rm"},
		{"rm force", "docker rm -f web api", "docker-rm"},
		{"rmi", "docker rmi nginx:1.25", "docker-rm"},
		{"container rm", "docker container rm web", "docker-rm"},
		{"image rm", "docker image rm nginx", "docker-rm"},
		{"volume rm", "docker volume rm data", "docker-rm"},
		{"service rm", "docker service rm api", "docker-rm"},
		{"stack rm", "docker stack rm prod", "docker-rm"},
		{"global option", "docker -H ssh://x rm web", "docker-rm"},
		{"compose rm", "docker compose rm -f", "docker-rm"},
		{"compose down volumes", "docker compose -f prod.yml down -v", "docker-rm"},
		{"compose down rmi", "docker-compose down --rmi all", "docker-rm"},
		{"sudo docker", "sudo docker rm web", "docker-rm"},
		{"plain system prune", "docker system prune -f", "docker-prune"},
		{"image prune", "docker image prune", "docker-prune"},
		{"container prune", "docker container prune -f", "docker-prune"},
		{"builder prune", "docker builder prune", "docker-prune"},
		{"kill", "docker kill web", "docker-kill"},
		{"compose kill", "docker compose kill", "docker-kill"},
		{"swarm leave", "docker swarm leave --force", "docker-kill"},
		{"node demote", "docker node demote n2", "docker-kill"},
		{"node drain", "docker node update --availability drain n2", "docker-kill"},
		{"service scale 0", "docker service scale api=0", "docker-kill"},
		{"service replicas 0", "docker service update --replicas 0 api", "docker-kill"},
		{"stack deploy prune", "docker stack deploy --prune -c s.yml prod", "docker-kill"},
		{"privileged run", "docker run --privileged -d img", "docker-host"},
		{"host root bind", "docker run -v /:/host img", "docker-host"},
		{"socket bind", "docker run -v /var/run/docker.sock:/var/run/docker.sock img", "docker-host"},
		{"host pid", "docker run --pid=host img", "docker-host"},
		{"mount bind etc", "docker run --mount type=bind,source=/etc,target=/x img", "docker-host"},
		{"plugin install", "docker plugin install vieux/sshfs", "docker-host"},
		{"compose run privileged", "docker compose run --privileged app sh", "docker-host"},
		{"ps", "docker ps -a", ""},
		{"logs", "docker logs --tail 100 web", ""},
		{"compose down only stops", "docker compose down", ""},
		{"compose up", "docker compose up -d", ""},
		{"run with app folder", "docker run -d -v /srv/app/data:/data img", ""},
		{"read-only etc file", "docker run -v /etc/localtime:/etc/localtime:ro img", ""},
		{"writable etc", "docker run -v /etc/nginx:/etc/nginx img", "docker-host"},
		{"read-only ssh keys", "docker run -v /root/.ssh:/k:ro img", "docker-host"},
		{"compose cp", "docker compose cp app:/x /tmp/x", "docker-host"},
		{"plain volume prune", "docker volume prune", "docker-prune"},
		{"service scale up", "docker service scale api=3", ""},
		{"exec read", "docker exec web ls /data", ""},
		{"restart", "docker restart web", ""},
	})
}

// docker raw exec and cluster raw exec counted as destructive: what runs
// inside cannot be checked. Through exec that holds for a shell,
// interpreter or database client that reads its commands from a person or
// from stdin; a command given whole is checked like any other.
func TestRuleContainerShell(t *testing.T) {
	runCarried(t, []carriedCase{
		{"docker shell", "docker exec -it web bash", "container-shell"},
		{"docker sh", "docker exec web sh", "container-shell"},
		{"container exec", "docker container exec -it web /bin/sh", "container-shell"},
		{"compose shell", "docker compose exec app sh", "container-shell"},
		{"kubectl shell", "kubectl exec -it web-0 -- bash", "container-shell"},
		{"oc shell", "oc exec web-0 -- sh", "container-shell"},
		{"interpreter", "docker exec -it web python3", "container-shell"},
		{"database client", "docker exec -it db psql -U app", "container-shell"},
		{"mysql client", "kubectl exec -it db-0 -- mysql -u root app", "container-shell"},
		{"mongo shell", "docker exec -it mongo mongosh", "container-shell"},
		{"stdin redirected", "docker exec -i db psql -U app < dump.sql", "container-shell"},
		{"here string", "docker exec -i db mysql app <<< 'select 1'", "container-shell"},
		{"stdin piped", "cat fix.sql | docker exec -i db psql -U app -c 'select 1'", "container-shell"},
		{"bash reads stdin", "docker exec -i web bash -s", "container-shell"},
		{"plain read", "docker exec web ls /data", ""},
		{"shell with a script", "docker exec web sh -c 'uptime'", ""},
		{"kubectl read", "kubectl exec web-0 -- cat /etc/hosts", ""},
		{"sql given whole", "docker exec db psql -U app -c 'select 1'", ""},
		{"mysql given whole", "docker exec db mysql -e 'show tables'", ""},
		{"script file", "docker exec web python3 /app/check.py", ""},
		{"output piped on", "docker exec web ls /data | grep x", ""},
		{"shell on the host", "bash", ""},
	})
}

// pkg rm stopped an agent only for a package the server needs; other
// packages it asked a person to type, which stops no agent: not carried.
func TestRulePackages(t *testing.T) {
	runCarried(t, []carriedCase{
		{"apt remove", "apt remove -y nginx", ""},
		{"apt-get purge", "sudo apt-get purge nginx", ""},
		{"apt install with minus", "apt-get install nginx-", ""},
		{"dnf remove", "dnf remove -y httpd", ""},
		{"yum erase", "yum erase httpd", ""},
		{"apk del", "apk del nginx", ""},
		{"dpkg purge", "dpkg -P nginx", ""},
		{"rpm erase", "rpm -e httpd", ""},
		{"zypper rm", "zypper rm nginx", ""},
		{"pacman remove", "pacman -Rns nginx", ""},
		{"essential ssh", "apt-get remove -y openssh-server", "pkg-remove-essential"},
		{"essential sudo arch", "dnf remove sudo.x86_64", "pkg-remove-essential"},
		{"essential with version", "apt-get purge sudo=1.9.15", "pkg-remove-essential"},
		{"essential glob", "apt-get remove 'openssh*'", "pkg-remove-essential"},
		{"essential regex", "apt-get remove openssh.server", "pkg-remove-essential"},
		{"essential apk", "apk del busybox", "pkg-remove-essential"},
		{"essential dpkg", "dpkg --purge systemd", "pkg-remove-essential"},
		{"essential install minus", "apt-get install -y nginx sudo-", "pkg-remove-essential"},
		{"apt install", "apt-get install -y nginx", ""},
		{"apt upgrade", "apt-get upgrade -y", ""},
		{"dnf upgrade", "dnf upgrade --security -y", ""},
		{"apt list", "apt list --installed", ""},
		{"rpm query", "rpm -qa", ""},
		{"dpkg list", "dpkg -l", ""},
	})
	for _, c := range []string{"apt-get remove -y nginx", "dnf remove httpd"} {
		if slices.Contains(hitIDs(c), "pkg-remove-essential") {
			t.Errorf("%q: nginx/httpd is not an essential package", c)
		}
	}
}

// TestRulePkgImplicitRemove: an upgrade or clean-up that removes packages
// the command does not name (decided as Audit change K3).
func TestRulePkgImplicitRemove(t *testing.T) {
	runCarried(t, []carriedCase{
		{"apt-get dist-upgrade", "apt-get dist-upgrade -y", "pkg-implicit-remove"},
		{"apt full-upgrade", "sudo apt full-upgrade -y", "pkg-implicit-remove"},
		{"aptitude full-upgrade", "aptitude full-upgrade", "pkg-implicit-remove"},
		{"apt-get autoremove", "apt-get autoremove -y", "pkg-implicit-remove"},
		{"apt-get auto-remove", "apt-get auto-remove", "pkg-implicit-remove"},
		{"apt autopurge", "apt autopurge", "pkg-implicit-remove"},
		{"apt upgrade --autoremove", "apt-get upgrade -y --autoremove", "pkg-implicit-remove"},
		{"apt option before the verb", "apt-get -o Dpkg::Options::=--force-confold -y dist-upgrade", "pkg-implicit-remove"},
		{"upper case verb", "apt-get DIST-UPGRADE", "pkg-implicit-remove"},
		{"dnf distro-sync", "dnf distro-sync -y", "pkg-implicit-remove"},
		{"dnf distrosync", "dnf distrosync", "pkg-implicit-remove"},
		{"dnf dsync", "dnf --refresh dsync", "pkg-implicit-remove"},
		{"dnf autoremove", "dnf autoremove -y", "pkg-implicit-remove"},
		{"yum autoremove", "yum autoremove", "pkg-implicit-remove"},
		{"dnf upgrade --allowerasing", "dnf upgrade --allowerasing -y", "pkg-implicit-remove"},
		{"dnf repo option before the verb", "dnf --repo baseos distro-sync", "pkg-implicit-remove"},
		{"zypper dist-upgrade", "zypper --non-interactive dist-upgrade", "pkg-implicit-remove"},
		{"zypper dup", "zypper dup", "pkg-implicit-remove"},
		{"zypper root option", "zypper --root /mnt dup", "pkg-implicit-remove"},
		{"in sh -c", "bash -c 'apt-get dist-upgrade -y'", "pkg-implicit-remove"},
		{"after &&", "apt-get update && apt-get full-upgrade -y", "pkg-implicit-remove"},
		// a value option komando does not know before the verb
		{"dnf exclude before the verb", "dnf -x foo distro-sync", "pkg-implicit-remove"},
		{"yum error and debug levels", "yum -e 0 -d 0 autoremove", "pkg-implicit-remove"},
		{"zypper -D before the verb", "zypper -D /etc/zypp/repos.d dup", "pkg-implicit-remove"},
		{"zypper userdata before the verb", "zypper --userdata X dist-upgrade", "pkg-implicit-remove"},
		// other ways to remove packages nobody named
		{"dnf old install-only", "dnf remove --oldinstallonly -y", "pkg-implicit-remove"},
		{"zypper clean deps", "zypper rm --clean-deps nginx", "pkg-implicit-remove"},
		{"zypper -u", "zypper remove -u nginx", "pkg-implicit-remove"},
		{"pacman names from stdin", "pacman -Qdtq | pacman -Rns -", "pkg-implicit-remove"},
		{"flatpak unused", "flatpak uninstall --unused -y", "pkg-implicit-remove"},
		{"nix garbage", "nix-collect-garbage -d", "pkg-implicit-remove"},
		// wrappers
		{"env assignment", "env DEBIAN_FRONTEND=noninteractive apt-get -y dist-upgrade", "pkg-implicit-remove"},
		{"sudo -E", "sudo -E apt full-upgrade", "pkg-implicit-remove"},
		{"command builtin", "command apt autoremove", "pkg-implicit-remove"},
		{"backslash", `\apt dist-upgrade`, "pkg-implicit-remove"},
		{"xargs", "echo x | xargs apt-get autoremove", "pkg-implicit-remove"},
		// not implicit
		{"zypper rm names it", "zypper rm nginx", ""},
		{"pacman remove names it", "pacman -Rns nginx", ""},
		{"flatpak uninstall names it", "flatpak uninstall org.gimp.GIMP", ""},
		{"dnf remove names it", "dnf remove httpd", ""},
		{"apt upgrade", "apt-get upgrade -y", ""},
		{"apt install", "apt-get install -y nginx", ""},
		{"dnf upgrade", "dnf upgrade --security -y", ""},
		{"zypper update", "zypper update", ""},
		{"apt-cache", "apt-cache policy dist-upgrade", ""},
		{"grep for the word", "grep dist-upgrade /var/log/apt/history.log", ""},
		// apt only prints what it would do (the facts snippet's simulation)
		{"apt-get -s", "apt-get -s dist-upgrade", ""},
		{"apt-get --simulate", "apt-get --simulate autoremove", ""},
		{"apt --dry-run", "apt --dry-run full-upgrade", ""},
		{"apt-get --just-print", "apt-get --just-print autopurge", ""},
		{"apt-get --recon", "apt-get --recon dist-upgrade", ""},
		{"apt-get --no-act", "apt-get --no-act autoremove", ""},
		{"aptitude -s", "aptitude -s full-upgrade", ""},
		{"the facts snippet", "timeout 60 apt-get -s -o Debug::NoLocking=1 dist-upgrade", ""},
		// and nothing turns it off again
		{"simulation set off", "apt-get -s -o APT::Get::Simulate=false autoremove", "pkg-implicit-remove"},
		{"simulation set off, attached", "apt-get autoremove -s -oapt::get::simulate=0", "pkg-implicit-remove"},
		{"a config file after -s", "apt-get -s -c /tmp/apt.conf dist-upgrade", "pkg-implicit-remove"},
		{"a config file, long", "apt-get --simulate --config-file=/tmp/apt.conf autoremove", "pkg-implicit-remove"},
		{"a config file, attached", "apt-get -s -c/tmp/apt.conf autoremove", "pkg-implicit-remove"},
		{"-s as an option's value", "apt-get -o -s dist-upgrade", "pkg-implicit-remove"},
		{"dnf has no -s", "dnf -s distro-sync", "pkg-implicit-remove"},
		// apt's own ways to set a boolean off again, anywhere on the line
		{"--no-s", "apt-get -s --no-s dist-upgrade", "pkg-implicit-remove"},
		{"-s-", "apt-get -s -s- autoremove", "pkg-implicit-remove"},
		{"-s=no", "apt-get -s -s=no autoremove", "pkg-implicit-remove"},
		{"-s=False", "apt-get -s -s=False dist-upgrade", "pkg-implicit-remove"},
		{"--dry-run=no", "apt-get -s --dry-run=no dist-upgrade", "pkg-implicit-remove"},
		{"--no-dry-run", "apt-get -s --no-dry-run full-upgrade", "pkg-implicit-remove"},
		{"--no-just-print", "apt-get -s --no-just-print autoremove", "pkg-implicit-remove"},
		{"--no-recon", "apt-get -s --no-recon dist-upgrade", "pkg-implicit-remove"},
		{"-s no", "apt-get -s no autoremove", "pkg-implicit-remove"},
		{"-s 0", "apt-get -s 0 dist-upgrade", "pkg-implicit-remove"},
		{"--simulate false", "apt-get --simulate false autoremove", "pkg-implicit-remove"},
		{"--simulate=0", "apt-get -s --simulate=0 autoremove", "pkg-implicit-remove"},
		{"--dry-run OFF", "apt --dry-run OFF full-upgrade", "pkg-implicit-remove"},
		// the environment and config files apt reads
		{"APT_CONFIG in front", "APT_CONFIG=/tmp/a.conf apt-get -s autoremove", "pkg-implicit-remove"},
		{"APT_CONFIG through env", "sudo env APT_CONFIG=/tmp/a.conf apt-get -s autoremove", "pkg-implicit-remove"},
		{"APT_CONFIG exported", "export APT_CONFIG=/tmp/a.conf; apt-get -s dist-upgrade", "pkg-implicit-remove"},
		{"apt.conf.d written", `echo 'APT::Get::Simulate "false";' > /etc/apt/apt.conf.d/99x; apt-get -s autoremove`, "pkg-implicit-remove"},
		{"apt.conf written in a handed line", `echo x | tee /etc/apt/apt.conf; sh -c 'apt-get -s autoremove'`, "pkg-implicit-remove"},
		{"the facts snippet after an empty word", "$T apt-get -s -o Debug::NoLocking=1 dist-upgrade", ""},
		// the simulation counts only for a shape the rule knows whole
		{"a variable on the line", "X=--no-s; apt-get -s $X dist-upgrade", "pkg-implicit-remove"},
		{"a substitution on the line", "apt-get -s $(printf -- --no-s) autoremove", "pkg-implicit-remove"},
		{"xargs input", "echo --no-s | xargs apt-get -s dist-upgrade", "pkg-implicit-remove"},
		{"another boolean prefix", "apt-get -s --false-dry-run dist-upgrade", "pkg-implicit-remove"},
		{"--off-s", "apt-get -s --off-s dist-upgrade", "pkg-implicit-remove"},
		{"upper case --NO-s", "apt-get -s --NO-s dist-upgrade", "pkg-implicit-remove"},
		{"upper case =no", "apt-get -s --DRY-RUN=no dist-upgrade", "pkg-implicit-remove"},
		{"-s 00", "apt-get -s 00 dist-upgrade", "pkg-implicit-remove"},
		{"-s 0x0", "apt-get -s 0x0 dist-upgrade", "pkg-implicit-remove"},
		{"-s +0", "apt-get -s +0 dist-upgrade", "pkg-implicit-remove"},
		{"a config file in a group", "printf 'APT::Get::Simulate \"0\";' > /tmp/n; apt-get -s -yc /tmp/n dist-upgrade", "pkg-implicit-remove"},
		{"after --", "apt-get autoremove -- -s", "pkg-implicit-remove"},
		{"an option that takes -s as its value", "aptitude -w -s full-upgrade", "pkg-implicit-remove"},
		{"the facts snippet's own words", "apt-get -s -o Debug::NoLocking=1 dist-upgrade", ""},
		{"quiet and yes", "apt-get -qq -y -s autoremove", ""},
		{"-o other than the facts' one", "apt-get -s -o Dir::Bin::dpkg=/tmp/x dist-upgrade", "pkg-implicit-remove"},
		{"-o the facts' setting written true", "apt-get -s -o Debug::NoLocking=true dist-upgrade", "pkg-implicit-remove"},
	})
}

func TestRuleKubectlScaleZero(t *testing.T) {
	runCarried(t, []carriedCase{
		{"equals", "kubectl scale deploy/web --replicas=0", "kubectl-scale-zero"},
		{"space", "kubectl -n prod scale --replicas 0 deployment web", "kubectl-scale-zero"},
		{"not a number", "kubectl scale sts/db --replicas=none", "kubectl-scale-zero"},
		{"k3s", "k3s kubectl scale deploy web --replicas=0", "kubectl-scale-zero"},
		{"scale up", "kubectl scale deploy/web --replicas=3", ""},
		{"get", "kubectl get pods -A", ""},
	})
}

func TestRuleDBDropUser(t *testing.T) {
	runCarried(t, []carriedCase{
		{"psql", `psql -c "DROP USER app"`, "db-drop-user"},
		{"role", `psql -c 'drop role if exists app'`, "db-drop-user"},
		{"mysql", `mysql -e "DROP USER 'app'@'%'"`, "db-drop-user"},
		{"dropuser tool", "sudo -u postgres dropuser app", "db-drop-user"},
		{"mongo", `mongosh --eval 'db.dropUser("app")'`, "db-drop-user"},
		{"create user", `psql -c "CREATE USER app"`, ""},
		{"select users", `psql -c "SELECT usename FROM pg_user"`, ""},
	})
}

// TestRuleAccountLock: user lock and user add --shell stopped on root and
// on komando's own login; through exec any account's lock stops, since
// the rule cannot tell who komando logs in as.
func TestRuleAccountLock(t *testing.T) {
	runCarried(t, []carriedCase{
		{"usermod lock root", "usermod -L -e 1 root", "account-lock"},
		{"usermod lock long", "sudo usermod --lock deploy", "account-lock"},
		{"usermod grouped", "usermod -Le1 root", "account-lock"},
		{"usermod expire long", "usermod --expiredate=1 root", "account-lock"},
		{"usermod nologin", "usermod -s /sbin/nologin root", "account-lock"},
		{"usermod false glued", "usermod -s/bin/false deploy", "account-lock"},
		{"usermod shell long", "usermod --shell /usr/sbin/nologin root", "account-lock"},
		{"passwd lock", "passwd -l root", "account-lock"},
		{"passwd lock long", "sudo passwd --lock root", "account-lock"},
		{"chage expire", "chage -E 0 root", "account-lock"},
		{"chage expire glued", "chage -E0 root", "account-lock"},
		{"chage expire long", "chage --expiredate 2020-01-01 root", "account-lock"},
		{"chsh nologin", "chsh -s /sbin/nologin deploy", "account-lock"},
		{"usermod unlock", "usermod -U -e '' root", ""},
		{"usermod no expiry", "usermod -e -1 root", ""},
		{"usermod bash", "usermod -s /bin/bash deploy", ""},
		{"usermod group", "usermod -aG sudo deploy", ""},
		{"usermod lock word in comment", "usermod -c 'L locked' deploy", ""},
		{"passwd unlock", "passwd -u root", ""},
		{"passwd status", "passwd -S root", ""},
		{"chage list", "chage -l root", ""},
		{"chage no expiry", "chage -E -1 root", ""},
		{"useradd nologin", "useradd -r -s /sbin/nologin app", ""},
		{"grep", "grep usermod /var/log/auth.log", ""},
	})
}

// Every carried rule names the command it is about, so the approval
// window and policy list can show it.
func TestCarriedRulesListed(t *testing.T) {
	want := []string{"rm-files", "docker-rm", "docker-prune", "docker-kill", "docker-host", "container-shell", "pkg-remove-essential", "pkg-implicit-remove", "kubectl-scale-zero", "db-drop-user", "account-lock"}
	var have []string
	for _, r := range Rules() {
		have = append(have, r.ID)
	}
	for _, id := range want {
		if !slices.Contains(have, id) {
			t.Errorf("Rules() has no %s", id)
		}
	}
}

// The rules that copy what komando's own commands checked apply to exec
// text as to any other text.
func TestCarriedRulesApply(t *testing.T) {
	if !hasRule(Check(`rm -f "$tmp"`, nil), "rm-files") {
		t.Error("Check lost the carried rule rm-files")
	}
}

// A wrapper's option that takes a value takes the next word, and an
// option that takes none leaves it: the command the wrapper runs is the
// one the rules read.
func TestWrapperOptionValuesHideNoCommand(t *testing.T) {
	runCarried(t, []carriedCase{
		{"doas style", "doas -a x rm /srv/x", "rm-files"},
		{"ionice pgid", "ionice -P 1 rm /srv/x", "rm-files"},
		{"ionice uid", "ionice -u 0 rm /srv/x", "rm-files"},
		{"ionice long uid", "ionice --uid 0 rm /srv/x", "rm-files"},
		{"xargs replace", "xargs -i rm /srv/x", "rm-files"},
		{"xargs long replace", "xargs --replace rm /srv/x", "rm-files"},
		{"xargs max lines", "xargs -l rm /srv/x", "rm-files"},
		{"xargs eof", "xargs -e rm /srv/x", "rm-files"},
		{"xargs bsd replace", "xargs -J % rm %", "rm-files"},
		{"env path", "env -P /bin rm /srv/x", "rm-files"},
		{"env argv0", "env -a n rm /srv/x", "rm-files"},
		{"env long argv0", "env --argv0 n rm /srv/x", "rm-files"},
		{"env path split", "env -P /bin -S 'rm /srv/x'", "rm-files"},
		{"env argv0 split", "env -a n -S 'rm /srv/x'", "rm-files"},
	})
}
