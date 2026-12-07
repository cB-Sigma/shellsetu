# Contributing

Bug reports, documentation fixes and code are all welcome. The full guide is
[CONTRIBUTING.md](https://github.com/cb-sigma/shellsetu/blob/main/CONTRIBUTING.md) in the repository, and everyone
taking part follows the [Code of Conduct](https://github.com/cb-sigma/shellsetu/blob/main/CODE_OF_CONDUCT.md).

## Reporting a problem

The most useful report says what you did, what you expected and what happened (with the sentence the page showed),
the version (the page's About dialog, or `shellsetu version`), your browser and operating system, which parts are set
up (trial or sign-in, which certificate issuer, access service or mesh; name the settings, never secret values), and
the relay's log lines around the problem.

Open issues at [github.com/cb-sigma/shellsetu/issues](https://github.com/cb-sigma/shellsetu/issues). Report security
problems privately instead: see [Security](security.md).

## Development

You need Go 1.27 and Node 24.22.1 or newer. No SSH server, identity provider or Vault is required: the repository has
a development SSH server and stand-ins for everything else.

```sh
git clone https://github.com/cb-sigma/shellsetu.git
cd shellsetu
make build
go run ./scripts/devsshd -port 2222 -dir /tmp/devsshd &
SSH_TARGETS=dev=127.0.0.1:2222 ./bin/server        # open http://127.0.0.1:8080
```

```sh
make lint          # gofmt, go vet (also for js/wasm), eslint, tsc
make test          # go test ./..., the example access service, vitest
make vuln          # govulncheck and npm audit
make check-files   # no binary, image, font or media files in the repository
make e2e           # the whole app in Chromium (needs Playwright and Chromium)
make test-openssh  # certificate signing against a real OpenSSH sshd (needs Docker)
```

## This documentation site

The site is built with MkDocs and the Material theme from `mkdocs.yml` and the `docs/` folder, and published to
GitHub Pages on every push to `main` that touches them. To preview it:

```sh
pip install -r docs/requirements.txt
mkdocs serve          # http://127.0.0.1:8000
mkdocs build --strict # what CI runs
```

Every page's pencil icon opens it for editing on GitHub.
