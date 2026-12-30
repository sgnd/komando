# Common tasks. Run `make help` to list them.
BIN := bin/komando
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/sgnd/komando/internal/version.Version=$(VERSION)

STATICCHECK := v0.8.2
GOVULNCHECK := v1.9.0

PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
export PLATFORMS

.PHONY: help build install test test-sync cover cover-rest cover-cli security fuzz mutation e2e e2e-areas e2e-openvpn e2e-vpnclients e2e-ipsec e2e-windows lint lint-all licenses bins dist clean

help: ## Show this help
	@grep -E '^[a-z0-9-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

build: ## Build ./bin/komando
	go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/komando

install: ## Install komando into $GOPATH/bin
	go install -ldflags "$(LDFLAGS)" ./cmd/komando

# -timeout: internal/cli alone takes minutes, near Go's default 10m limit
test: ## Fast unit tests (and the sync library in sync/)
	go test -timeout 30m ./...
	$(MAKE) test-sync

test-sync: ## Vet and race-test the sync library in sync/ (its own go.mod, so the root go test skips it)
	cd sync && go vet ./... && go test -race ./...

cover: ## Unit tests, and each package's coverage against its floor (test/coverage-floor.txt)
	test/coverage.sh

cover-rest: ## CI: the unit tests of every package but internal/cli, against their floors (internal/cli has its own jobs)
	test/coverage.sh rest

cover-cli: ## CI: internal/cli's floor, from the merged cover profiles of its parts (PROFILES="a.out b.out")
	test/coverage.sh gate-cli $(PROFILES)

e2e: ## End-to-end tests in Docker, one area at a time (AREA=ops for one; make e2e-areas lists them)
	AREA="$(AREA)" test/e2e/run.sh

e2e-areas: ## The e2e areas and the containers each one starts
	test/e2e/run.sh --list

e2e-openvpn: ## komando's own OpenVPN client against throwaway OpenVPN 2.6 servers (UDP, TCP, tls-auth, tls-crypt, login)
	test/e2e/openvpn/run.sh

e2e-ipsec: ## komando's own L2TP/IPsec, Cisco IPsec (XAUTH) and IKEv2 clients against strongSwan and xl2tpd, in Docker
	test/e2e/ipsec/run.sh

e2e-vpnclients: ## built-in AnyConnect (ocserv) and Tailscale (Headscale) against real servers, in Docker
	test/e2e/vpnclients/run.sh

e2e-windows: ## komando's PowerShell for Windows servers, run for real in a PowerShell 7 container of its own
	test/windows/run.sh

security: ## Known vulnerabilities in the code and its modules (govulncheck)
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK) ./...

fuzz: ## Fuzz the parsers that see untrusted text, 30s each
	go test ./internal/out -run '^$$' -fuzz '^FuzzMaskJSON$$' -fuzztime 30s
	go test ./internal/out -run '^$$' -fuzz '^FuzzMaskSecrets$$' -fuzztime 30s
	go test ./internal/policy -run '^$$' -fuzz '^FuzzCheck$$' -fuzztime 30s
	go test ./internal/cli -run '^$$' -fuzz '^FuzzGuard$$' -fuzztime 30s
	go test ./internal/cli -run '^$$' -fuzz '^FuzzHiddenPattern$$' -fuzztime 30s
	go test ./internal/cli -run '^$$' -fuzz '^FuzzCleanText$$' -fuzztime 30s
	go test ./internal/openvpn -run '^$$' -fuzz '^FuzzParse$$' -fuzztime 30s
	go test ./internal/openvpn -run '^$$' -fuzz '^FuzzPackets$$' -fuzztime 30s
	go test ./internal/cloud -run '^$$' -fuzz '^FuzzSSMMessage$$' -fuzztime 30s
	go test ./internal/cloud -run '^$$' -fuzz '^FuzzBitwardenCipherString$$' -fuzztime 30s
	go test ./internal/dbx -run '^$$' -fuzz '^FuzzSQLScanner$$' -fuzztime 30s
	go test ./internal/cli -run '^$$' -fuzz '^FuzzReadOnly$$' -fuzztime 30s
	go test ./internal/policy -run '^$$' -fuzz '^FuzzPSReadOnly$$' -fuzztime 30s
	go test ./internal/out -run '^$$' -fuzz '^FuzzView$$' -fuzztime 30s
	go test ./internal/ipsec -run '^$$' -fuzz '^FuzzParsers$$' -fuzztime 30s
	go test ./internal/l2tp -run '^$$' -fuzz '^FuzzHandle$$' -fuzztime 30s
	go test ./internal/sslvpn -run '^$$' -fuzz '^FuzzPulseParsers$$' -fuzztime 30s

mutation: ## Mutation test the guard, approval, policy, risk, ssh-gate, vault, sealed-store and import code before a release (needs mewt; FILES=path... for a part)
	scripts/mutation.sh $(FILES)

lint: ## gofmt + go vet + staticcheck
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK) ./...
	cd sync && go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK) ./...

# staticcheck is installed once for this computer: `go run` with GOOS set
# would build the tool itself for that system
lint-all: ## gofmt, then go vet + staticcheck for linux, windows and darwin (lint checks this computer's system only)
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	@bin=$$(mktemp -d) && trap 'rm -rf "$$bin"' EXIT && \
	GOBIN="$$bin" go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK) && \
	for os in linux windows darwin; do \
	  echo "  $$os"; \
	  GOOS=$$os go vet ./... && GOOS=$$os "$$bin/staticcheck" ./... && \
	  (cd sync && GOOS=$$os "$$bin/staticcheck" ./...) || exit 1; \
	done

licenses: ## Write dist/THIRD_PARTY_LICENSES (licenses of everything built into komando)
	scripts/third-party-licenses.sh dist/THIRD_PARTY_LICENSES

# a release binary, as `make bins` and `make dist` build it
GOBUILD = CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"
# NOLAB FILE: a release binary never knows the e2e lab's variables
# (internal/store/home_lab.go, internal/releasesig/keys_lab.go and their
# build tag), however the build was set up
NOLAB = scripts/no-lab-build.sh
OUT ?= bins

bins: ## Build release binaries into OUT/komando_OS_ARCH/ (OUT=bins; PLATFORMS picks which)
	@for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; name=komando_$${os}_$${arch}; \
	  exe=komando; [ $$os = windows ] && exe=komando.exe; \
	  echo "  $$name"; mkdir -p $(OUT)/$$name && \
	  GOOS=$$os GOARCH=$$arch $(GOBUILD) -o $(OUT)/$$name/$$exe ./cmd/komando && \
	  $(NOLAB) $(OUT)/$$name/$$exe || exit 1; \
	done

dist: ## Build release archives + checksums into ./dist (SIGNED=DIR: take the macOS binaries from DIR, made by `make bins` and signed, instead of building them)
	@if [ -n "$(SIGNED)" ]; then for p in $(PLATFORMS); do \
	  case $$p in darwin/*) [ -f "$(SIGNED)/komando_darwin_$${p#*/}/komando" ] || { \
	    echo "SIGNED=$(SIGNED) has no komando_darwin_$${p#*/}/komando: with SIGNED, every macOS binary comes from there. Nothing was built." >&2; exit 1; } ;; esac; \
	done; fi
	rm -rf dist && mkdir -p dist
	scripts/third-party-licenses.sh dist/THIRD_PARTY_LICENSES
	@for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; name=komando_$${os}_$${arch}; \
	  exe=komando; [ $$os = windows ] && exe=komando.exe; \
	  mkdir -p dist/$$name && \
	  if [ -n "$(SIGNED)" ] && [ -f "$(SIGNED)/$$name/$$exe" ]; then \
	    echo "  $$name (signed, from $(SIGNED))" && cp "$(SIGNED)/$$name/$$exe" dist/$$name/$$exe && chmod 755 dist/$$name/$$exe; \
	  else \
	    echo "  $$name" && GOOS=$$os GOARCH=$$arch $(GOBUILD) -o dist/$$name/$$exe ./cmd/komando; \
	  fi && \
	  $(NOLAB) dist/$$name/$$exe && \
	  cp LICENSE README.md dist/THIRD_PARTY_LICENSES dist/$$name/ && \
	  if [ $$os = windows ]; then (cd dist/$$name && zip -qX ../$$name.zip *); \
	  else tar -czf dist/$$name.tar.gz -C dist/$$name .; fi && rm -rf dist/$$name || exit 1; \
	done
	rm dist/THIRD_PARTY_LICENSES
	# the first line names the release, so its signature covers the version (internal/releasesig)
	cd dist && { echo "komando-release $(VERSION) $$(date -u +%Y-%m-%d)"; sha256sum *.tar.gz *.zip 2>/dev/null || shasum -a 256 *.tar.gz *.zip; } > checksums.txt

clean: ## Remove build output
	rm -rf bin bins dist
