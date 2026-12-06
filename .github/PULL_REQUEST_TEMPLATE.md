## What and why

<!-- What does this change, and what problem does it solve? Link the issue if there is one. -->

## How it was tested

<!-- Unit tests, `make e2e`, `make test-openssh`, a real deployment (which identity provider / certificate issuer)? -->

## Checklist

- [ ] `make lint`, `make test`, `make vuln` and `make check-files` pass
- [ ] `make e2e` passes for changes to the interface, the SSH client or the relay
- [ ] `make test-openssh` passes for changes to certificate signing (`internal/certs`)
- [ ] New behaviour has tests
- [ ] The relay's rules are not loosened, and no key, password, token or certificate is sent, logged or stored
- [ ] New settings are in `internal/config` or `web/src/config.ts`, `.env.example` and the guide's table
