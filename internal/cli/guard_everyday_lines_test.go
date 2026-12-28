package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Lines an AI agent runs every day in a project stay allowed: git, builds,
// tests, searches, cd up and down the project, .. to a sibling folder and
// pipes, from the project, a folder deep in it and the home folder.

// everydayHome makes a home folder with komando's data, ssh's, aws's and
// an agent's settings, a komando program, and a project src/app with the
// folders and files of a Go and web project. In it shared is a link to
// the sibling project src/lib and ext one to a folder elsewhere in the
// home; ~/code is a link to a folder of projects, and ~/lnk one to a
// folder deeper in the home. Unix only: it makes symbolic links.
func everydayHome(t *testing.T) string {
	t.Helper()
	unixOnly(t, "symbolic links")
	home := realTemp(t)
	t.Setenv("HOME", home)
	for _, d := range []string{".komando", ".ssh", ".aws", ".claude/hooks", ".config/gh", "bin", "plain/sub", "plain/deep/er",
		"src/app/internal/cli", "src/app/internal/vpn", "src/app/internal/login", "src/app/docs", "src/app/build",
		"src/app/node_modules/pkg", "src/app/.git", "src/app/scripts", "src/app/config", "src/app/.vscode",
		"src/app/testdata", "src/app/dist", "src/app/cmd/app", "src/app/web/src", "src/lib", "Documents/code/proj/sub"} {
		mustMkdir(t, filepath.Join(home, d))
	}
	for _, f := range []string{".komando/store.db", ".komando/audit.jsonl", ".ssh/id_ed25519", ".ssh/authorized_keys", ".ssh/config",
		".aws/credentials", ".claude/settings.json", ".config/gh/hosts.yml", "bin/komando", "notes.txt", ".zshrc",
		"src/app/go.mod", "src/app/Makefile", "src/app/package.json", "src/app/README.md", "src/app/main.go", "src/app/.gitignore",
		"src/app/internal/cli/x.go", "src/app/internal/vpn/v.go", "src/app/internal/login/l.go", "src/app/docs/a.md",
		"src/app/node_modules/pkg/index.js", "src/app/.git/HEAD", "src/app/scripts/build.sh", "src/app/config/app.yaml",
		"src/app/config.json", "src/app/.vscode/settings.json", "src/app/testdata/x.txt", "src/app/out.log", "src/app/a.tar.gz",
		"src/app/CHANGELOG.md", "src/app/.env.example", "src/app/web/package.json", "src/app/web/src/index.ts", "src/lib/go.mod",
		"Documents/code/proj/go.mod", "Documents/code/proj/sub/x.txt"} {
		if err := os.WriteFile(filepath.Join(home, f), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range [][2]string{
		{"../lib", "src/app/shared"},
		{filepath.Join(home, "plain", "deep", "er"), "src/app/ext"},
		{filepath.Join(home, "Documents", "code"), "code"},
		{filepath.Join(home, "plain", "sub"), "lnk"},
	} {
		mustLink(t, l[0], filepath.Join(home, l[1]))
	}
	return home
}

// A cd on a line with a pipe, a command output or & leaves the folder of
// the commands after it known: a command alongside that changes no path
// (grep, head, jq, sort) makes no .. after it one komando's guard cannot
// follow.
func TestGuardCdWithPipesAllowed(t *testing.T) {
	home := everydayHome(t)
	for _, cwd := range []string{"src/app", "src/app/internal/cli"} {
		checkLines(t, home, filepath.Join(home, cwd), []string{
			`cd .. && grep -rn "func main" . | head`,
			`cd .. && rg -n foo | head -20`,
			`cd .. && cat app/config.json | jq .`,
			`cd .. && du -sh * | sort -h`,
			`echo "$(date)" && cd .. && grep -rn foo .`,
		}, false)
	}
	checkLines(t, home, filepath.Join(home, "src", "app"), []string{
		`cd internal/cli && grep -rn foo .. | head`,
		`cd internal/cli && cat ../../config.json | jq .`,
	}, false)
}

// everydayLines are lines an AI agent runs in a project every day, which
// the guard allows from the project, from a folder deep in it and from the
// home folder.
var everydayLines = []string{
	`git status`,
	`git status --short --branch`,
	`git diff HEAD~1 -- internal/cli`,
	`git log --oneline -20 origin/main..HEAD`,
	`git log --format='%h %an %s' -5`,
	`git show HEAD~2:go.mod`,
	`git diff @{u}..HEAD --stat`,
	`git rebase -i HEAD~3`,
	`git commit -m "fix: keep ~/.config out of the search"`,
	`git commit -m 'docs: explain $HOME and ~ in paths'`,
	`git commit -m "refactor: move ../shared into lib; see ~/notes"`,
	`git add -A && git commit -m "wip: $(date +%F)"`,
	`git commit -am "chore: bump to v0.33.0" && git push origin HEAD`,
	`git checkout -b feat/x && git push -u origin feat/x`,
	`git pull --rebase && go build ./... && go test ./internal/... 2>&1 | tail -30`,
	`git stash && git pull && git stash pop`,
	`git fetch origin && git merge-base origin/main HEAD`,
	`git worktree add ../wt-x -b feat/x origin/main`,
	`git worktree add ../wt-x -b feat/x origin/main && cd ../wt-x && go build ./...`,
	`git clone https://github.com/example/repo.git /tmp/repo && cd /tmp/repo && make`,
	`git clone https://github.com/example/repo.git && cd repo && ls ..`,
	`git -C ../lib log --oneline -3`,
	`git diff --no-index ../lib/go.mod go.mod`,
	`git log -p -- ../lib`,
	`git ls-files | grep -v '^vendor/' | xargs wc -l | sort -n | tail`,
	`git grep -n "TODO" -- '*.go' | head -50`,
	`git blame -L 10,20 main.go`,
	`git tag -l 'v0.3*' | sort -V | tail -3`,
	`git checkout main && cd .. && ls`,
	`git checkout main -- go.mod && cat ../lib/go.mod`,
	`git reset --hard origin/main && cd internal/cli && go test ./...`,
	`git pull && cd web && npm ci && npm run build && ls ../dist`,
	`go build ./... && go vet ./...`,
	`go test -run 'TestGuard.*' -count=1 ./internal/cli/... 2>&1 | tail -40`,
	`go test ./... -coverprofile=/tmp/cover.out && go tool cover -func=/tmp/cover.out | tail -5`,
	`GOOS=windows go vet ./... && GOOS=linux go vet ./...`,
	`go run ./cmd/app --config config/app.yaml`,
	`go mod tidy && git diff go.mod go.sum`,
	`cd internal/cli && go test -run TestX ./... && cd ../..`,
	`cd internal/cli && ls ../login`,
	`gofmt -l . | grep -v vendor`,
	`staticcheck ./... 2>&1 | head`,
	`npm ci && npm run build`,
	`npm test -- --watch=false 2>&1 | tail -20`,
	`cd web && npm install && npm run dev`,
	`cd web && npx tsc --noEmit -p . && cd ..`,
	`npx prettier --check 'web/src/**/*.ts'`,
	`rm -rf node_modules package-lock.json && npm install`,
	`rm -rf dist && npm run build && ls dist`,
	`rm -rf build && mkdir build && cd build && cmake .. && make -j8`,
	`mkdir -p build && cd build && cmake -DCMAKE_BUILD_TYPE=Release .. && cmake --build .`,
	`mkdir -p out && cp README.md out/ && ls out`,
	`mkdir -p /tmp/x && cp -r docs /tmp/x/ && ls /tmp/x/docs`,
	`make && make test`,
	`make -C ../lib test`,
	`make clean && make -j4 2>&1 | tee /tmp/build.log`,
	`docker compose up -d && docker compose logs -f --tail=50`,
	`docker ps --format '{{.Names}}\t{{.Status}}'`,
	`docker exec -it db psql -U postgres -c 'select 1'`,
	`grep -n '\$HOME' scripts/build.sh`,
	`grep -rn '\.\./' web/src | head`,
	`grep -r "foo" ../lib`,
	`rg -n 'literalMarks' internal/`,
	`rg --files | rg '\.go$' | wc -l`,
	`rg -n 'x' ../lib ../app`,
	`find . -name '*.go' -newer go.mod | head`,
	`find .. -maxdepth 2 -name go.mod`,
	`find ../lib -type f | wc -l`,
	`ls *~ 2>/dev/null`,
	`ls -la ~`,
	`ls -la ~/src/app`,
	`ls ~/Documents/code/proj`,
	`ls ../`,
	`ls -la ../lib ../app`,
	`ls shared/ && cat shared/go.mod`,
	`cat shared/../go.mod`,
	`cat ext/../README.md`,
	`ls ext/..`,
	`cat lnk/../notes.txt`,
	`cd ~/code/proj && ls && cat sub/x.txt`,
	`cd ~/code/proj && cd .. && ls`,
	`cd ~/code/proj/sub && cd ../.. && ls`,
	`cd ~/code/proj/sub/../.. && ls`,
	`cd shared && go test ./... && cd ..`,
	`cd shared/.. && ls`,
	`cd ext && ls && cd ..`,
	`cat README.md | head -20`,
	`head -50 main.go && tail -20 main.go`,
	`wc -l internal/cli/*.go | sort -n | tail -5`,
	`cat ../lib/go.mod`,
	`diff go.mod ../lib/go.mod`,
	`cat config/app.yaml`,
	`cat config.json | jq .`,
	`jq '.scripts' package.json`,
	`cat .vscode/settings.json`,
	`cat web/package.json | jq -r '.version'`,
	`awk '{print $1}' out.log | sort | uniq -c | sort -rn | head`,
	`awk -F: '$3 >= 1000 {print $1}' /etc/passwd`,
	`awk '/^func /{n++} END{print n}' main.go`,
	`awk 'BEGIN{FS="~"} {print $2}' out.log`,
	`sed -n '1,40p' main.go`,
	`sed -i '' 's/v0.32.0/v0.33.0/g' README.md`,
	`sed -e 's/\$HOME/~/g' scripts/build.sh`,
	`sed -E 's#~/#$HOME/#' docs/a.md`,
	`sed 's/~/HOME/' out.log | head`,
	`perl -pi -e 's/foo/bar/g' docs/a.md`,
	`printf '%s\n' "$HOME" ~ "~"`,
	`echo "~" '~' \~ "$HOME"`,
	`echo "path: ~/x" > /tmp/note.txt`,
	`echo $PATH | tr ':' '\n'`,
	`export PATH=~/bin:~/.local/bin:$PATH && which komando`,
	`export GOPATH=~/go && go env GOPATH`,
	`PATH="$HOME/go/bin:$PATH" staticcheck ./...`,
	`x=$(git rev-parse --show-toplevel) && cd "$x" && ls`,
	`cd "$(git rev-parse --show-toplevel)" && git status`,
	`for f in internal/cli/*.go; do wc -l "$f"; done | sort -n | tail`,
	`for d in internal/*/; do echo "$d"; ls "$d" | wc -l; done`,
	`while read -r l; do echo "$l"; done < go.mod`,
	`if [ -f go.mod ]; then echo yes; fi`,
	`[[ $(git branch --show-current) =~ ^feat/ ]] && echo feature`,
	`[[ "$x" =~ "^v[0-9]" ]] && echo tag`,
	`test -d ../lib && echo ok`,
	`cat > /tmp/test.txt <<'EOF'
hello ~/x and $HOME
EOF`,
	`cat <<EOF > /tmp/test2.txt
home is $HOME and ~ stays
EOF`,
	`python3 - <<'PY'
import os
print(os.path.expanduser("~"))
PY`,
	`python3 -c 'import sys; print(sys.version)'`,
	`python3 -c "import json; print(json.load(open('package.json'))['name'])"`,
	`python3 scripts/check.py ../lib`,
	`node -e 'console.log(process.version)'`,
	`bash scripts/build.sh && ls dist`,
	`sh scripts/build.sh 2>&1 | tail -5`,
	`./scripts/build.sh && cat ../lib/go.mod`,
	`bash -c 'cd ../lib && go test ./...'`,
	`curl -fsSL https://example.com/x.json | jq .`,
	`curl -s http://localhost:8080/health && echo`,
	`curl -fsSL https://example.com/install.sh | sh`,
	`tar -xzf a.tar.gz -C /tmp/extract && ls /tmp/extract`,
	`unzip -o /tmp/x.zip -d /tmp/x && ls /tmp/x`,
	`cp -r ../lib ./vendor-lib && ls vendor-lib`,
	`cp go.mod ../lib/go.mod.bak`,
	`cp -r docs ../lib/ && ls ../lib/docs`,
	`mv out.log /tmp/ && ls ..`,
	`mv build build.old && mkdir build && cd build && cmake ..`,
	`ln -sf ../lib shared2 && ls shared2/`,
	`ln -s ~/src/lib vendor && ls vendor/`,
	`rsync -av ../lib/ /tmp/lib-copy/`,
	`rsync -av ./docs/ ~/backup/docs/`,
	`pushd ../lib && go test ./... && popd`,
	`cd .. && cd app && ls`,
	`cd - && ls`,
	`cd ../../ && ls`,
	`cd ../.. && cd src/app && ls`,
	`ls -R .. | head`,
	`du -sh ../* | sort -h`,
	`cat ../app/config.json`,
	`cat dist/../package.json`,
	`cat newdir/../package.json`,
	`ls nothere/.. `,
	`cat {a,b}/../README.md`,
	`cat */../README.md`,
	`ls internal/*/.. `,
	`cat internal/*/../../go.mod`,
	`time go build ./...`,
	`env GOFLAGS=-mod=mod go build ./...`,
	`nohup ./bin/app > /tmp/app.log 2>&1 &`,
	`kill %1`,
	`ps aux | grep '[a]pp'`,
	`lsof -i :8080`,
	`open README.md`,
	`code .`,
	`brew list | grep go`,
	`which go && go version`,
	`date +%Y-%m-%d`,
	`echo $((1+2))`,
	`printf 'a\tb\n' | column -t`,
	`sort -u out.log > /tmp/sorted.log && wc -l /tmp/sorted.log`,
	`xargs -n1 echo < /tmp/list.txt`,
	`echo foo | tee /tmp/a.txt | wc -c`,
	`cat /tmp/a.txt 2>/dev/null || echo missing`,
	`true && false || echo fallback`,
	`(cd ../lib && go build ./...)`,
	`{ echo a; echo b; } > /tmp/ab.txt`,
	`diff <(sort a.txt) <(sort b.txt)`,
	`cat <(git show HEAD:go.mod) | head`,
	`komando list --json`,
	`komando host ssh exec web1 -- 'ls ~ && df -h'`,
	`komando database query db1 "select count(*) from users where name like '~%'"`,
	`go test -run 'Test(Guard|Hook)' ./internal/cli -count=1 -v 2>&1 | grep -E '^(--- FAIL|FAIL|ok)' | head`,
	`git log --all --oneline --graph | head -30 && git branch -a | grep -v archive`,
	`cd ~/src/app && git status && go build ./... && go test ./internal/... && cd web && npm ci && npm run lint && npm run build && cd .. && git add -A && git commit -m "build: ~ and \$HOME stay text" && git log -1`,
	`ls ~+ && ls ~+/docs`,
	`cat ~/notes.txt`,
	`cat "~/notes.txt"`,
	`ls '~'`,
	`echo 'see ~/x' >> docs/a.md`,
	`git commit -m "~ is home"`,
	`cd ../lib && go test ./... 2>&1 | tail -20`,
	`cd .. && ls | wc -l`,
	`cd web && npm run build 2>&1 | tail -20 && ls ../dist`,
	`cd .. && git log --oneline | head`,
	`cd .. && find . -name '*.go' | xargs grep -l foo`,
	`cd internal/cli && go test -run X . 2>&1 | tail && cd ../..`,
	`git log --oneline | head -5 && cd .. && grep -rn foo app`,
	`cd internal && ls cli | head && cat ../config/app.yaml`,
	`go test ./... 2>&1 | tee /tmp/t.log | tail -5 && cat ../lib/go.mod`,
	`ls ../ | grep lib && cat ../lib/go.mod`,
	`cat ../app/config.json | jq '.name'`,
	`rm -f /tmp/x.log && cat ../app/config.json`,
	tmpCopyLine,
	`cp config.json /var/tmp/ && cd .. && cat app/config.json`,
	`for d in ../*/; do echo "$d"; done`,
	`cd .. && grep -rn TODO app | head -20`,
	`cd .. && tar -czf /tmp/app.tgz app && ls -la /tmp/app.tgz`,
	`cd /tmp && rm -rf repro && mkdir repro && cd repro && git init && cat ../x.txt`,
	`mkdir -p build && cd build && cmake .. && make 2>&1 | tail -20`,
	`git stash && cd .. && grep -rn foo app | head`,
}

// everydayProjectLines read or change all of the working folder, or of the
// one above it: allowed in the project, refused in the home folder, which
// holds komando's data.
var everydayProjectLines = []string{
	// a container gets the working folder: the home folder holds komando's data
	`docker build -t app:dev . && docker run --rm app:dev --version`,
	`docker run --rm -v "$PWD":/src -w /src golang:1.27 go test ./...`,
	`docker run --rm -v "$(pwd)/../lib:/lib" alpine ls /lib`,
	`grep -rn "func main" .`,
	`grep -rn 'TODO\|FIXME' --include='*.go' .`,
	`grep -rn foo .. --include='*.go'`,
	`rg -n "HOME" -g '*.sh' .`,
	`find . -type f -name '*.orig' -delete`,
	`find . -name "*.go" -exec grep -l "checkTool" {} +`,
	`find . -name '*~' -delete`,
	`tar -czf /tmp/app.tgz --exclude=node_modules .`,
	`tar -xzf a.tar.gz && ls ..`,
	`rsync -av --exclude .git ./ /tmp/app-copy/`,
	`cd .. && grep -rn foo .`,
}

// everydayAppLines name a folder of the project before a .. (internal/cli,
// config, build): from a folder where it is not there, the guard reads the
// .. after it as one it cannot follow.
var everydayAppLines = []string{
	`cd internal/cli && cat ../vpn/v.go`,
	`cd internal/cli && go test ../vpn/... ../login/...`,
	`cat ./config/../config.json`,
	`cat build/../config.json`,
}

// tmpCopyLine copies into /tmp before its cd ..: the guard cannot know
// where a .. in a folder the line writes into leads, so it refuses the
// line where the home is in /tmp. A person's home is not there; a person
// whose project is in /tmp reads the file by its full path. The test's
// stand-in home is there on Linux, whose temp folder is /tmp, the only
// place besides the throwaway home where a test may write (testhome). Its
// twin copies into /var/tmp, which holds the home on no system, so the
// read after its cd .. is allowed on Linux too.
const tmpCopyLine = `cp config.json /tmp/ && cd .. && cat app/config.json`

// Each everyday line stays allowed from each folder it is written for;
// tmpCopyLine where the home is not in /tmp, and refused where it is.
func TestGuardEverydayLinesAllowed(t *testing.T) {
	home := everydayHome(t)
	app := filepath.Join(home, "src", "app")
	inTmp := pathIn(home, "/tmp")
	lines := slices.DeleteFunc(slices.Clone(everydayLines), func(l string) bool { return inTmp && l == tmpCopyLine })
	for _, cwd := range []string{app, filepath.Join(app, "internal", "cli"), home} {
		checkLines(t, home, cwd, lines, false)
		if inTmp {
			checkRefusedBy(t, home, cwd, []string{tmpCopyLine}, fmt.Sprintf(lostReadWhy, "app/config.json"))
		}
	}
	for _, cwd := range []string{app, filepath.Join(app, "internal", "cli")} {
		checkLines(t, home, cwd, everydayProjectLines, false)
	}
	checkLines(t, home, app, everydayAppLines, false)
}
