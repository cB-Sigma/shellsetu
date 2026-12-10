# Contributing to ShellSetu

Thanks for taking the time. Bug reports, documentation fixes and code are all welcome.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Please report security problems privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Reporting a problem

The most useful bug report contains:

- what you did, what you expected and what happened, with the sentence the page showed if there was one,
- the version (the page's About dialog shows the page's and the SSH client's; `shellsetu version` for the command-line client),
- your browser and operating system,
- how the relay is set up: trial (`SSH_TARGETS` only) or with sign-in, which certificate issuer, access service or mesh. Name the settings that are set, never their values if they are secrets,
- the relay's log lines around the problem. They never contain keys, tokens or passwords, but check for host names you would rather not share.

## Development setup

You need Go 1.27 (`go.mod` pins the toolchain; an older `go` downloads it) and Node 24.22.1 or newer. No SSH server, identity provider or Vault is required: the repository has a development SSH server and stand-ins for everything else.

```sh
git clone https://github.com/cb-sigma/shellsetu.git
cd shellsetu
make build                                         # the SSH client (WebAssembly), the web app, then bin/server
go run ./scripts/devsshd -port 2222 -dir /tmp/devsshd &
SSH_TARGETS=dev=127.0.0.1:2222 ./bin/server        # open http://127.0.0.1:8080
```

Import `/tmp/devsshd/id_ed25519` and `id_ed25519-cert.pub` in the page and connect to `dev`. For the interface alone, `make web-dev` and open `http://localhost:5173/?mock=1`. [docs/GUIDE.md](docs/GUIDE.md) ("Run locally") has the rest.

### Checks

```sh
make lint          # gofmt, go vet (also for js/wasm), the image's wasm stage, eslint, tsc
make test          # go test ./..., the example access service, vitest
make vuln          # govulncheck and npm audit
make check-files   # no binary, image, font or media files in the repository
make e2e           # the whole app in Chromium (needs Playwright and Chromium available to Node)
make test-openssh  # certificate signing against a real OpenSSH sshd (needs Docker)
```

CI runs `make lint`, `make test`, `make check-files` and a Docker build. Run `make e2e` for anything that changes the interface, the SSH client or the relay, and `make test-openssh` for changes to certificate signing (`internal/certs`).

## Project layout

| Path | What lives there |
| --- | --- |
| `cmd/server` | The relay and web server: startup order, configuration warnings. |
| `cmd/sshwasm`, `internal/sshclient` | The SSH client the browser runs, compiled to WebAssembly. |
| `cmd/shellsetu`, `internal/cli` | The command-line client and its MCP server. |
| `internal/http` | API handlers, the relay and its rules (`relay.go`, `sshgate.go`). |
| `internal/config` | Every server setting is read here and nowhere else. |
| `internal/certs`, `internal/oidc`, `internal/accessapi`, `internal/mesh` | Certificate issuers, sign-in, the access service client, NetBird and Tailscale. |
| `internal/devauth` | Stand-ins for the issuer, Vault, an access service and cloud keychains, used by tests and the e2e suite. |
| `web/` | The React app. `web/src/ssh/api.ts` is the contract with the WebAssembly client. |
| `scripts/devsshd`, `scripts/e2e` | The development SSH server and the end-to-end suite. |
| `examples/access-service` | A small reference access service. |
| `docs/` | The full guide and the reference documents. |

## Guidelines

[AGENTS.md](AGENTS.md) holds the rules every change follows. In short:

- **Don't loosen the relay's rules in passing.** Named targets only, SSH only, never-dial, its own origin only, a session cap and the Content-Security-Policy are the product's security.
- **Keys stay in the tab.** Nothing may send, log or store a private key, passphrase, password or token, except the keychain the person asks for.
- **Startup never depends on the environment.** A missing or invalid setting is a warning, never an exit; sign-in set up incompletely fails closed.
- **Configuration has one home.** Server settings in `internal/config`, web settings in `web/src/config.ts`; add a new variable there, to `.env.example` and to the guide's table.
- **Tests contact nothing real.** Use the stand-ins in `internal/devauth`.
- **Text only.** No binaries, images, fonts or media in the repository; use inline SVG, `@fontsource/*` packages or `web/assets.manifest.json`.

## Pull requests

1. Open an issue first for anything larger than a small fix, so the approach can be agreed before you invest time.
2. Create a branch, make focused commits, and run the checks above.
3. Open the pull request against `main` and fill in the template. CI must be green.

Commit messages: a short imperative subject (`Ask again for a password after a reconnect`), and a body explaining why when it is not obvious.

## Releasing (maintainers)

First add a section `## X.Y.Z` to [CHANGELOG.md](CHANGELOG.md) on `main`: the release is refused without one, and that section becomes the GitHub release's notes (`scripts/release-notes.sh X.Y.Z` prints it). Then tag `vX.Y.Z` on `main` and push the tag, or run the Release workflow on `main` with the version. The release workflow runs the checks, publishes the container image to `ghcr.io/cb-sigma/shellsetu`, and creates a GitHub release with the command-line client for Linux, macOS and Windows.

## License

By contributing you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
