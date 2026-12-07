# HTTP API

The relay's own API, used by the page and by `shellsetu`. Everything is under `/api/v1/`; any other `/api/...` path is
a JSON 404. With `PUBLIC_HOST` set, every route except `GET /health` answers 421 to another host name.

Errors are JSON: `{"success": false, "code": "<code>", "message": "<sentence>"}`. A refusal by the access service adds
`"reason"` (its refusal code).

The API the relay **calls** (your access service) is a different one: see [Write an access service](../byo/access-service.md)
and the [OpenAPI document](openapi.md).

## `GET /health`

`{"status":"ok"}` while the process serves requests. The one route answered under any host name, for probes.

## `GET /api/v1/config`

The page's public settings, read at load. Nothing in it is secret.

```json
{
  "success": true,
  "signIn": {
    "state": "on",
    "issuer": "https://login.example.com/",
    "clientId": "shellsetu-web",
    "scopes": "openid profile offline_access",
    "tokenUse": "id_token",
    "userClaim": "preferred_username",
    "authorizationEndpoint": "…",
    "tokenEndpoint": "…",
    "endSessionEndpoint": "…"
  },
  "certificates": {"issuer": "vault", "signing": "relay", "vaultAddr": "…", "jwtMount": "jwt", "jwtRole": "…", "signPath": "…"},
  "keychain": {"driver": "vault", "autoLockMinutes": 15}
}
```

| Field | Present when | Meaning |
| --- | --- | --- |
| `signIn.state` | always | `off` (the trial), `on`, `misconfigured` or `unavailable` |
| `signIn.maxAuthAge` | `OIDC_MAX_AUTH_AGE` is set | seconds |
| `cli` | the command-line sign-in is on | `clientId`, `scopes`, `resource` (the relay's origin), `device` when allowed, `agentClientId` with an agent app |
| `certificates` | the service signs certificates | `issuer` (`vault`, `openbao`, `step-ca`, `local`), `signing` (`relay`, or `browser` while the relay has not reached Vault or OpenBao), and with Vault `vaultAddr`, `jwtMount`, `jwtRole`, `signPath`, `principals`, `keychainMount`, `keychainPrefix` |
| `keychain` | always | `driver` (`vault`, `local`, `aws`, `gcp` or `off`, never `auto`), `autoLockMinutes`, and the `aws` or `gcp` settings |
| `personalConnections` | `SSH_ALLOWED_NETWORKS` allows them | `true` (the networks are not told) |
| `logSearchUrl` | `LOG_SEARCH_URL` is set | the template |
| `assist` | AI suggestions are on | `state`, `provider`, `kinds`, `maxInputBytes` |

## `GET /api/v1/targets`

The servers the relay may reach for this caller. With sign-in it needs `Authorization: Bearer <token>` (401 without)
and, with an access service, lists that person's servers.

```json
{"success": true, "targets": [{"id": "web-1", "name": "web-1", "host": "10.20.0.14", "port": 22}]}
```

`port` is always given (22 unless the server was listed on another).

## `POST /api/v1/certificates`

With sign-in and an issuer only. Signs a public key for the signed-in person.

```http
POST /api/v1/certificates
Authorization: Bearer <token>
Content-Type: application/json

{"publicKey": "ssh-ed25519 AAAA...", "clientKind": "cli"}
```

```json
{"success": true, "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA...", "serial": "4242", "validBefore": "2026-12-04T10:28:03Z"}
```

- Only Ed25519 and ECDSA P-256 keys; the body is at most 1 KiB.
- `clientKind` is optional: `browser` (the default), `cli` or `agent`.
- With `CERT_ISSUER=local`, `"principals": [...]` may ask for fewer principals than the policy grants, never more.
- Refusals: 400 `request_invalid`, `request_too_large`, `public_key_invalid`, `public_key_unsupported`,
  `client_kind_invalid`; 401; 403 `certificate_refused`, `agent_certificates_off`; 404 `certificates_off`;
  429 `certificate_rate_limited` (10 per person per minute); 502 `issuer_bad_answer`; 503 `issuer_unavailable` or
  `misconfigured`.

## `GET /api/v1/certificates/ca`

With `CERT_ISSUER=local` only: the relay's CA public key as one `authorized_keys` line (`text/plain`), for sshd's
`TrustedUserCAKeys`. No sign-in needed. 404 `certificates_off` with any other issuer or none, and while a cloud key's
public half has not been read.

## `POST /api/v1/relay/tickets`

With sign-in only. A single-use ticket for the WebSocket.

```http
POST /api/v1/relay/tickets
Authorization: Bearer <token>

{"target": "web-1", "certificateSerial": "4242", "certificateFingerprint": "SHA256:…", "clientKind": "cli", "port": 2222}
```

```json
{"success": true, "ticket": "…", "expiresIn": 30, "port": 2222}
```

| Request field | Meaning |
| --- | --- |
| `target` | a listed server's ID, or a personal connection: `addr:<IP>`, `addr:<IPv4>:<port>`, `addr:[<IPv6>]:<port>` |
| `certificateSerial`, `certificateFingerprint` | optional: the certificate the session logs in with (canonical decimal; `SHA256:` and 43 base64 characters) |
| `clientKind` | optional: `browser`, `cli` or `agent` |
| `port` | optional: open a listed server on this port instead of its own (a JSON integer, 1 to 65535) |

The ticket works once, for 30 seconds, for that server on that port, from the same client address. One person on one
device has at most 8 waiting.

| Status and code | Meaning |
| --- | --- |
| 400 `certificate_serial_invalid`, `certificate_fingerprint_invalid`, `client_kind_invalid`, `port_invalid`, `address_invalid` | a field of the wrong shape |
| 401 | no valid sign-in |
| 403 `access_refused` (with `reason`) | the access service or the mesh said no |
| 403 `address_not_allowed`, `port_not_allowed` | a personal address outside the networks; a chosen port on a host the relay never dials |
| 403 `agent_access_off`, `agent_target_not_allowed`, `agent_network_not_allowed`, `agent_access_policy_required` | the [agent policy](../terminal-and-agents/ai-agents.md#the-decision-in-order) |
| 404 `unknown_target` | no such server for this person |
| 409 `listed_target` (with `target`) | that host and port are one of the person's listed servers |
| 429 `personal_limit` (with `Retry-After`), `agent_limit` | rate limits |
| 502 `target_unresolved` | a host name could not be resolved |
| 503 `misconfigured`, `access_unavailable` | broken settings; the access service or mesh could not be asked |

## `GET /api/v1/relay?target=<id>`

The WebSocket that carries SSH bytes. With sign-in, add `&ticket=<ticket>`; without sign-in, `&port=<port>` opens a
listed server on another port. A missing, used, expired or mismatched ticket is 401 before the upgrade. At
`RELAY_MAX_SESSIONS` it is 503 `relay_busy`.

As a plain GET without the upgrade, it answers whether the relay would carry a session to that server now:
`{"success": true, "available": true}`, or the same 403/404/503 refusals. The page uses this probe to explain a
WebSocket that failed to open.

Messages are binary and at most 1 MiB. The close codes are listed in [Session lifecycle](../how-it-works/session-lifecycle.md#close-codes).

## `POST /api/v1/assist`

Only where AI suggestions are on (otherwise the JSON 404). For an open relay session of the caller's own:

```json
{"kind": "command", "session": "<handle>", "input": "list the biggest files here", "context": {"cwd": "/var/log"}}
```

Answers `{"success": true, "explanation": "…"}` or `{"success": true, "suggestions": [{"command", "explanation"}], "redacted": <n>}`.
Refusals: 403 `no_session`, 413 `too_large`, 429 `rate_limited` or `busy`, 422 `no_answer`, 409 `cancelled`, 503
`provider_unavailable`.

## `GET /__import_meta_env__.js`

The web app's runtime configuration: the non-empty `VITE_*` variables, `Cache-Control: no-store`.

## Everything else

The React app: files from the built web app, otherwise `index.html`. `/?open=<candidates>&kind=terminal|files` is a
[deep link](deep-links.md), read by the page.
