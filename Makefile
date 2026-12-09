.PHONY: run test lint vuln check-files build docker web web-dev wasm devsshd e2e cli test-openssh test-wag-issuers

# Shown in the About dialog: by the page, and by the SSH client as webssh.version
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Loads .env when present (the service itself reads only the process environment)
run:
	@set -a; [ ! -f .env ] || . ./.env; set +a; go run ./cmd/server

test:
	go test ./...
	cd examples/access-service && go test ./...
	cd web && npm test

# The local CA's certificates against OpenSSH itself (internal/certs/openssh_test.go): ssh-keygen -L and a login to an
# sshd that trusts Ed25519, ECDSA, RSA and cloud-key CAs. Needs Docker; elsewhere the test skips without sshd. The
# host's module cache is mounted, so the container needs no module proxy (`go mod download` fills it first).
GO_IMAGE ?= golang:$(shell go env GOVERSION | sed 's/^go//')
test-openssh:
	go mod download
	docker run --rm -v "$(CURDIR)":/src -v "$$(go env GOMODCACHE)":/go/pkg/mod -e GOPROXY=off -w /src $(GO_IMAGE) sh -c '\
		apt-get update -qq && apt-get install -y -qq --no-install-recommends openssh-server openssh-client >/dev/null && \
		mkdir -p /run/sshd && go test -count=1 -run TestRealOpenSSH -v ./internal/certs/'

# The agents' certificate path (WAG) against the real Vault, OpenBao and step-ca (internal/http/wagissuers_real_test.go),
# each set up exactly as docs/GUIDE.md says: the relay runs in the test, the issuers in containers on the host's network
# (official images pinned by version and digest in the test, from IMAGE_MIRROR), removed afterwards. Needs Docker.
IMAGE_MIRROR ?= docker.io
test-wag-issuers:
	SHELLSETU_REAL_ISSUERS=1 IMAGE_MIRROR=$(IMAGE_MIRROR) go test -count=1 -run 'TestRealWAGIssuers|TestRealIDJAGIssuers|TestRealGatewayIssuers|TestTheGUIDEsIssuerRecipes|TestTheGUIDEsRecipesForPeopleViaClients' -v ./internal/http/

# wasmstagecheck: the Docker image's wasm stage copies only some paths (Dockerfile, and docker/Dockerfile where it exists), so the SSH client must not
# need a package of this module outside them.
lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...
	go mod tidy -diff
	GOOS=js GOARCH=wasm go vet ./cmd/sshwasm/...
	go run ./scripts/wasmstagecheck
	cd examples/access-service && go vet ./...
	cd web && npm run lint && npm run typecheck

# govulncheck must be built with the Go that builds this module (`go run pkg@version` would otherwise pick the Go
# its own go.mod names, which cannot read newer standard library sources).
vuln:
	GOTOOLCHAIN=$$(go env GOVERSION) go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
	GOTOOLCHAIN=$$(go env GOVERSION) sh -c 'cd examples/access-service && go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...'
	cd web && npm audit

check-files:
	go run ./scripts/checkfiles

build: web
	CGO_ENABLED=0 go build -trimpath -o bin/server ./cmd/server

# ShellSetu, the command-line client and MCP server (docs/GUIDE.md, "ShellSetu: command-line client and MCP server"), for the people's own machines:
# bin/shellsetu-<os>-<arch>[.exe]. Not part of the container image.
CLI_PLATFORMS = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
cli:
	@for platform in $(CLI_PLATFORMS); do \
		os=$${platform%/*}; arch=$${platform#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		out=bin/shellsetu-$$os-$$arch$$ext; echo "$$out"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $$out ./cmd/shellsetu || exit 1; \
	done

docker:
	docker build -t shellsetu --build-arg VERSION=$(VERSION) .

# The SSH client the browser runs: Go compiled to WebAssembly, plus the loader that ships with the same Go version
# (the two must match). Both are build output in web/public, from where Vite serves them at the site root.
wasm:
	mkdir -p web/public
	GOOS=js GOARCH=wasm go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o web/public/ssh.wasm ./cmd/sshwasm
	install -m 0644 "$$(go env GOROOT)/lib/wasm/wasm_exec.js" web/public/wasm_exec.js

# A local SSH server to connect to while developing (never deployed); see docs/GUIDE.md
devsshd:
	go run ./scripts/devsshd -port 2222 -dir /tmp/devsshd

# Web app
web: wasm
	cd web && npm ci && VERSION=$(VERSION) npm run build

web-dev:
	cd web && npm run dev

# The whole app in a real browser against the development SSH server (needs Playwright and Chromium available to
# Node; see docs/GUIDE.md). E2E_ONLY=<group,...> runs some groups; E2E_SHOTS=<dir> keeps a screenshot of each stage.
e2e: web
	go build -o bin/devsshd ./scripts/devsshd
	go build -o bin/e2e-server ./scripts/e2e/server
	go build -o bin/shellsetu ./cmd/shellsetu
	go build -o bin/e2e-mcpclient ./scripts/e2e/mcpclient
	node scripts/e2e/run.cjs
