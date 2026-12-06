# A reference access service

A small, complete access service for ShellSetu: the four operations of
[`docs/access-service.openapi.yaml`](../../docs/access-service.openapi.yaml) (`targets`, `authorize`, `sessions`,
`sessions/heartbeat`), answered from a YAML file of servers and rules, with the relay let in by a static token.
About 400 lines of Go in two files (`main.go`, `config.go`), most of them comments.

**Copy it and adapt it.** It is a starting point, not a product: it keeps sessions in memory (a restart forgets
them), reads its rules once at startup, and knows people's groups only from the file. It imports nothing from Web
SSH, so this directory can be copied anywhere and built on its own (`go build`; its only dependency is
`gopkg.in/yaml.v3`).

## Run it

```sh
cp access.example.yaml access.yaml        # then edit it
export ACCESS_API_TOKEN=$(openssl rand -hex 32)
CONFIG=access.yaml LISTEN=127.0.0.1:8090 go run .
```

and point the relay at it:

```sh
ACCESS_API_URL=http://127.0.0.1:8090      # https in production; plain http is accepted for localhost only
ACCESS_API_TOKEN=<the same token>
# plus the relay's sign-in settings (OIDC_ISSUER, OIDC_CLIENT_ID): the access service needs sign-in
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `ACCESS_API_TOKEN` | required, at least 32 characters | the token the relay sends as `Authorization: Bearer <token>`; anything else gets `401` |
| `CONFIG` | `access.yaml` | the YAML file below |
| `LISTEN` | `127.0.0.1:8090` | the address to listen on. The service speaks plain HTTP: listen on all interfaces (`:8090`) only in a container behind TLS (an ingress, a reverse proxy) |

## The YAML file

```yaml
servers:                     # what can be offered; the order is the order people see
  - id: srv-0042             # what the relay sends back (defaults to the name); keep it stable
    name: web-1              # what people see
    host: 10.20.0.14         # what the relay dials (an IP address is best); "port: 2222" for another port than 22
groups:                      # the relay sends only the sign-in address, never groups: look them up yourself
  ops: [ada@example.com]
rules:                       # a person may open a server when any rule says so
  - groups: [ops]            # and/or users: [someone@example.com]
    servers: ["*"]           # server names, or "*"
    from: [192.0.2.0/24]     # optional: the networks the browser must connect from (a stand-in for a device check)
```

[`access.example.yaml`](access.example.yaml) is a fuller example.

## What it does

| Operation | Answer |
| --- | --- |
| `POST /api/v1/web-ssh/targets` | the servers the rules give this person from this address, `200 {"targets": [...]}`; an empty list for someone with none |
| `POST /api/v1/web-ssh/authorize` | `{"allowed": true, "host", "name"}`, or `{"allowed": false, "reason": "NOT_REACHABLE"}` |
| `POST /api/v1/web-ssh/sessions` | decides again, then records the session: `201 {"sessionId", "state": "OPEN", "host", "name", "startedAt"}`. The same session again changes nothing; the same ID for another person or server is `409 SESSION_CONFLICT`; a session the rules do not allow is `403 NOT_REACHABLE` |
| `POST /api/v1/web-ssh/sessions/heartbeat` | records ended sessions (the first report of an end stands) and answers `{"disconnect": [...]}`: sessions it does not hold as that relay instance's open ones, and those whose access no longer holds. Sessions no relay reported for 2 minutes are ended |

Every session opened and ended is a JSON line on standard output (`session opened`, `session ended`): in this
example, that is the record.

## Adapting it

- **Servers**: replace `loadConfig` (in `config.go`) with a query to your inventory; keep its checks, which refuse a file with an unknown key (a mistyped `from:` would otherwise drop a network restriction), duplicate servers, or rules naming unknown groups or servers: a CMDB, NetBox (`/api/dcim/devices/` or
  `/api/virtualization/virtual-machines/` with their primary IP), a cloud provider's API, a database table. Keep the
  IDs stable: the relay sends them back, and the page remembers servers by them.
- **Who may open what**: replace `allowed` and `grants`. Groups usually come from the identity provider (Microsoft
  Graph `memberOf`, Okta, Keycloak) or LDAP, looked up by the sign-in address the relay sends, and cached.
- **Devices**: the relay sends the address the browser connected from (`clientAddress`). An MDM, a VPN's session
  table or a ZTNA product can say whether that address is one of the person's devices (an access service backed by
  a mesh such as NetBird can ask it). Nothing here needs any of them: the `from` networks are the simplest stand-in.
- **The record**: replace the `sessions` map with a table, keep every session and its end, and answer
  `disconnect` for sessions an administrator cut: the relay closes them within one heartbeat.
- **Authentication**: to use OAuth 2.0 client credentials instead of a static token, verify the relay's bearer token
  (issuer, audience, the role or scope you require) in `onlyTheRelay`, and set the relay's `ACCESS_API_CLIENT_*`
  settings instead of `ACCESS_API_TOKEN`.
- **Refusal codes**: the page has a sentence for `DEVICE_UNKNOWN`, `IDENTITY_MISMATCH`, `NOT_REACHABLE`,
  `NOT_A_SERVER` and `SESSION_CONFLICT`; use those, so people are told why.

[`docs/ACCESS_SERVICE.md`](../../docs/ACCESS_SERVICE.md) explains the contract; the OpenAPI document is the
reference. `main_test.go` checks each operation's answers; the relay's own test
`TestTheReferenceAccessServiceWorksWithTheRelay` (`internal/http/example_service_test.go`) builds this program and
runs the relay against it: host list, ticket, a carried session and its end.
