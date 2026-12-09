# AGENTS.md

Guidance for AI coding agents (Codex, Claude Code, Cursor) and people working in this repository.

## Read first

`README.md` and `docs/GUIDE.md`, then `cmd/server/main.go` (startup order), `internal/http/router.go` (routes), `internal/http/relay.go`,
`web/src/ssh/api.ts` (the contract with the SSH client) and `web/src/App.tsx`.

## Positioning

How ShellSetu is presented in the README, docs, demos, images and posts. **Free, self-hosted SSH in a browser tab that
plugs into what a company already runs**: their identity provider for sign-in, their Vault (or OpenBao, step-ca) for
short-lived certificates, their network (Tailscale, NetBird) and their platform (Backstage, a catalog or an in-house
portal, through the access service API) for who reaches which server, and their logs and SIEM for every session. No
new vendor, no per-seat licence, nothing to install on laptops, nothing but a trusted CA on servers. Name products as
examples of "the one you already have", never as the only choice. Ports, typed commands, file transfer, the keychain
and storage details are supporting features: they do not lead.

## Rules

- Startup must never depend on the environment: a new deployment has no env vars. Missing or invalid settings are
  logged with `logger.Warn` and the service keeps running (without `SSH_TARGETS` the relay has no servers). Don't
  `os.Exit` or `log.Fatal` over configuration; `cmd/server` `TestStartsWithoutEnvironment` guards this. Sign-in
  settings set incompletely fail closed (the relay refuses everything), they never fall back to the trial; startup
  waits for neither the issuer, Vault, step-ca nor the access service (the certificate issuer is checked in the background).
- The relay's rules are the product's security: named targets only (plus, only where `SSH_ALLOWED_NETWORKS` names
  networks, IP addresses inside them, on any port, that are not the person's listed servers: docs/GUIDE.md, "Personal connections"), only SSH
  carried whatever the port (the SSH gate, `internal/http/sshgate.go`: nothing beyond the client's identification
  line reaches a port that does not answer as SSH, and nothing from it reaches the browser), listed servers dialled on
  the port an administrator gave (22 by default) unless the person chooses another port on that listed host (on for
  everyone, no setting: `internal/http/portchoice.go`; the access check is unchanged, and the SSH gate, the personal
  rate limit, the listed-server check (never another known server's host and port: 409 naming one the person's host list shows, refused as unreachable and unnamed when the mesh or the access service hides it) and never-dial (no loopback,
  link-local, multicast or own address, names resolved and pinned) apply; docs/GUIDE.md, "A listed server on a port of your
  choosing"), this service's own page only
  (`PUBLIC_HOST`: one host name, its https origin), a session cap, pings, and the Content-Security-Policy (docs/GUIDE.md,
  "The relay and its rules"). With sign-in: the token is verified by the relay itself, never travels in a URL (the
  WebSocket takes a single-use ticket), and a session the access service does not record or tells the relay to cut is closed.
  Certificates are signed by the relay (`POST /api/v1/certificates`, `internal/certs`): it receives the public key
  and the person's token, never a private key; with Vault it revokes its login's token whatever happened, and it
  logs neither token nor certificate. The browser still talks to Vault itself for the keychain and, only while the
  relay cannot reach Vault, to sign (docs/GUIDE.md, "Certificates"); step-ca is reached by the relay only.
  OpenBao (`CERT_ISSUER=openbao`) is the Vault driver under its own name. With `CERT_ISSUER=local` the relay holds
  the CA key itself: read once at startup from a file only its owner may read, kept in memory only, never logged;
  principals come from the configured policy only (a page may narrow them, never widen them). With `LOCAL_CA_KEY=awskms:|gcpkms:|azurekv:`
  the key stays in the cloud key service (`internal/certs/kms`): the relay holds only its public half, asks for each
  signature with the SDK's standard credentials (never a key in a setting) and verifies it before use.
  Don't loosen any of them in passing.
- Keys stay in the tab: nothing may send, log or store a private key, certificate or passphrase (not in localStorage
  either). The public key goes to the relay to be signed, and the certificate comes back from it; the relay keeps
  only its serial, key fingerprint, owner and expiry, in memory. Passwords and answers to a server's login questions too, and they are not kept past the one connection
  attempt they were typed for: a reconnect asks again. The one exception is the keychain (`docs/KEYCHAIN.md`): when
  the person asks for it, a key or password goes from the tab to their own folder in Vault, and is fetched from
  there for one connection attempt at a time; never to this service, and no Vault token is kept (one login per
  operation, revoked after). With the browser keychain (`KEYCHAIN_DRIVER` local, or auto without Vault) it goes into
  IndexedDB only as AES-GCM ciphertext under a key wrapped by the person's passphrase (Argon2id); the passphrase and
  the unwrapped key are never stored, and the key lives in one tab's memory only while unlocked. The same goes for sign-in tokens: memory only, and the relay's client secret is never logged
  (`config.Secret`). `web/src/ssh/api.ts` is the contract with the WebAssembly client; change both sides together.
- The command-line client and its MCP server (ShellSetu: `cmd/shellsetu`, `internal/cli`; docs/GUIDE.md, "ShellSetu: command-line client and MCP
  server") hold to the same on the person's machine: the key is made in memory and never written, a password or an
  answer is used for one login, and the sign-in's tokens are kept only in the OS keychain or a file only the user
  can read, never printed or logged. It uses the relay exactly as the page does (no Origin header, a ticket per
  session) and never needs a rule of its own in the relay.
- Server configuration is read only in `internal/config`; web app configuration only in `web/src/config.ts`
  (runtime `VITE_*`, and the sign-in settings the server answers at `/api/v1/config`; see docs/GUIDE.md). Add new
  variables there, to `.env.example` and to the table in docs/GUIDE.md.
- Tests never contact the real issuer, Vault, step-ca or the access service: use the stand-ins in `internal/devauth`.
  The one exception is the opt-in `make test-wag-issuers` (as `make test-openssh` is for OpenSSH): it starts the
  official Vault, OpenBao and step-ca images, pinned by version and digest, in local containers in their development
  configuration, with no real secrets, to prove the GUIDE's recipes for the agents' certificate path; `make test`
  skips it.
- API handlers live in `internal/http` under `/api/`, answer through `pkg/respond`, and are tested through `NewRouter`
  with `httptest`. Never register non-API routes that could shadow the React app's client routes.
- Log with `log/slog` key/value pairs; never log secrets or full connection strings.
- Runtime writes go to `/tmp` only (the container's root filesystem is read-only).
- No binary, image, font or media files in the repository (`make check-files`); use inline SVG, `@fontsource/*`
  packages, or `web/assets.manifest.json` downloads. The only exception is the README's demo media: `.webp` and
  `.gif` directly in `docs/media/`, at most 2.5 MiB each (no video there).
- Keep dependencies patched: `go get -u ./... && go mod tidy`, `npm update` in `web/`, then `make vuln`.

## Done means

`make lint`, `make test`, `make vuln` and `make check-files` pass, and `make e2e` where Playwright and Chromium are
available (anything that changes the interface, the client or the relay). Where Docker exists, `make test-openssh`
passes too for any change to certificate signing (`internal/certs`): it checks the certificates against a real OpenSSH
sshd, which `make test` skips without one. Where Docker exists, `make test-wag-issuers` passes too for any change to
WAG or to the signing of agents' certificates (`internal/agentauth`, the agents' path in `internal/http` and
`cmd/server`, or the GUIDE's Vault, OpenBao and step-ca recipes for agents).
