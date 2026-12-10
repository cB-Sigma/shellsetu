# Changelog

Each release is published as the container image `ghcr.io/cb-sigma/shellsetu:<version>` (linux/amd64 and
linux/arm64) and as the command-line client `shellsetu` for Linux, macOS and Windows on amd64 and arm64, with a
`checksums.txt`, on the [GitHub releases](https://github.com/cb-sigma/shellsetu/releases) page. How to install:
[README](README.md#quick-start). How to upgrade: [docs/operations/upgrading.md](docs/operations/upgrading.md).

## 0.2.0

**Everything new in this release is off by default.** A relay upgraded from 0.1.0 with the same settings behaves as
before, apart from the security fixes and the changes listed under *Changed*.

### Added

- **AI agents with their own identity (WAG).** The relay exchanges Workload Authorization Grants, from platforms
  such as Claude Managed Agents or Claude Tag, for short-lived access tokens of its own (`POST /api/v1/oauth/token`,
  RFC 7523 jwt-bearer, ES256). `WAG_CONFIG` names the trusted registrations and maps each agent to an identity of its
  own (`wag:<name>`), with its own servers, limits and principal.
  - Agents get certificates from your CA on a path of their own: Vault, OpenBao or step-ca through a one-minute
    login token of the relay's, or the relay's local CA.
  - The relay publishes its keys and RFC 8414 metadata.
  - New settings: `WAG_CONFIG`, `WAG_RELAY_RESOURCES`, `RELAY_SIGNING_KEY`, `WAG_TOKEN_LIFETIME`,
    `WAG_TOKEN_REQUESTS_PER_MINUTE`, `WAG_REPLAY_REDIS_URL`, `RELAY_REPLICAS` and `WAG_ISSUER_*` / `WAG_VAULT_*`.
- **Remote MCP service: `shellsetu mcp serve --http`.** It is a separate service for agents' platforms. It
  publishes RFC 9728 protected-resource metadata and takes the relay's access tokens. It reaches servers through
  the relay with the agent's own certificate.
  - It caps sessions per agent and in total, and it limits concurrent calls and body size.
  - JSON-RPC batches are refused.
  - It trusts server host keys from `--known-hosts`, or keeps them per agent with `--accept-new-host-keys`.
  - It is not in the container image: run the release binary.
- **People acting through an AI client (ID-JAG).** An authenticated OAuth client exchanges a person's Identity
  Assertion JWT Authorization Grant for a relay token that acts for that person (`act` = the client).
  - `IDJAG_CONFIG` configures it: identity providers, clients and links to relay users.
  - Clients authenticate with `private_key_jwt` or `client_secret_basic`. Basic secrets are Argon2id hashes made by
    the new `shellsetu hash-secret`. CIMD is accepted with `private_key_jwt` only.
  - The person keeps their own servers and access-service checks. Personal connections, AI suggestions and mesh
    device checks are refused on this path.
  - Certificates come from a separate Vault/OpenBao role or step-ca provisioner (`IDJAG_ISSUER_AUDIENCE`,
    `IDJAG_VAULT_*`), or from the local CA.
- **wag-gateway integration mode (`WAG_ACCESS=gateway`).** The relay accepts access tokens from an external
  [wag-gateway](https://cb-sigma.github.io/wag-gateway/) v0.3.0 instead of issuing its own. This covers agents and
  people via clients (ID-JAG and Entra on-behalf-of).
  - The mode is exclusive with `WAG_CONFIG`, `IDJAG_CONFIG` and `RELAY_SIGNING_KEY`.
  - Gateway users map to relay users only through an explicit list in `WAG_GATEWAY_CONFIG`.
  - Certificates come either through the relay's issuer, using a separate `WAG_GATEWAY_LOGIN_KEY` that must never
    match a gateway key, or from the gateway's `/ssh/sign` (`WAG_GATEWAY_SSH_SIGN=on`). The relay checks the
    result: key, type, principals, lifetime, extensions (`WAG_GATEWAY_SSH_EXTENSIONS`) and optionally the CA
    (`WAG_GATEWAY_SSH_CA_KEY`).
  - `shellsetu mcp serve --gateway` takes the gateway's tokens.
- **External policy decision point (AuthZEN 1.0 or OPA).** `POLICY_DECISION_POINT=authzen:<url>` or `opa:<url>`.
  - **When it is asked:** after the relay's own rules, at token issuance, session start and certificate issuance.
  - **Fails closed:** it can only take access away. Only an exact `true` allows, and every error, timeout or
    unusable setting refuses.
  - **Subject ids:** people are sent as a keyed HMAC (`POLICY_SUBJECT_KEY`), never as tokens or e-mails. A plain id
    and e-mail addresses are each a separate opt-in.
  - **Cost:** "yes" answers are cached for at most 60 s. Calls are capped in total and per subject.
- **Docs.**
  - A documentation site: <https://cb-sigma.github.io/shellsetu/>.
  - End-to-end setup of all of the above in the guide, with recipes tested against the real issuers.
  - The install section now starts from the published image and release binaries, with checksum verification and
    `go install`.
- **Setup scripts** for per-person Vault/OpenBao certificates and sshd trust.

### Changed

- **Certificates in the browser (Vault/OpenBao).** When the relay cannot sign, the page now signs through Vault itself
  only when the relay answers 503 `issuer_unavailable`, not on any 503.
- **Port choice.** The check that a chosen port isn't a known server under another name is stricter. A failure of
  either address family (SERVFAIL, timeout) now refuses the port for now (503 `access_unavailable`), where it could
  pass before (see *Security*).

### Security

- **DNS fail-open in the chosen-port check, fixed.** Go's combined A/AAAA lookup reports the error of whichever
  answer arrives last. A SERVFAIL for one family and no data for the other could therefore read as "not found", and a
  person could open a chosen port on a host that is a listed server.
  - The name is now looked up as dialling would. Only a "not found" answer is checked again, per family.
  - One known limit is documented in the guide: REFUSED, NOTIMP and FORMERR on a search-list name.
- **Open redirect in the development sign-in (`devauth`), fixed.** The page signs in only with a registered
  redirect, and loopback paths must match exactly. Code-scanning fixes:
  - ports are bounded when parsed;
  - random tokens and fractions are drawn without bias.
- **Dependencies.**
  - The Backstage plugins override vulnerable transitive packages (minimatch, rimraf, the Octokit paginate plugin).
    The remaining npm advisories need major upgrades that would break Backstage compatibility; they are listed in
    `contrib/backstage-plugin-shellsetu/README.md`.
  - Go and web dependencies are updated.

### Verification

- **Real Vault, OpenBao and step-ca.** These paths ran against the real issuers (Vault 2.2.2, OpenBao 2.7.3 and
  step-ca 0.30.2, official images pinned by digest, with a development configuration; `make test-wag-issuers`):
  - the agents' certificate path;
  - the path for people via clients;
  - gateway mode on Vault and OpenBao;
  - the guide's issuer recipes.
- **Real OpenSSH.** `make test-openssh` covers certificate signing against real OpenSSH.
- **Stand-ins (in-process fakes).**
  - wag-gateway: its token shapes and endpoints were checked against the v0.3.0 source.
  - The AuthZEN and OPA decision points.
  - The OpenID Connect provider (`devauth`).
  - The WAG and ID-JAG issuers that sign grants.
- **Not tested end to end here.** Claude Managed Agents and Claude Tag were not tested against the live platforms.
  The guide documents how to connect them.

## 0.1.0

The first release: the relay with the web terminal (the SSH client runs in the browser as WebAssembly), sign-in with
OpenID Connect, certificates from Vault, OpenBao, step-ca or the relay's own CA, access services, NetBird and
Tailscale, personal connections, the keychain, AI suggestions, deep links, webhooks, and the `shellsetu` command-line
client and MCP server.
