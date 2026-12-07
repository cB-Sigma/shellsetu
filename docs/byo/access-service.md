# Write your own access service

Something in your company already knows which servers exist and who may open each: a CMDB, NetBox, a cloud account,
an in-house portal, a database table. An **access service** is a small HTTP API in front of it that the relay calls
to list each person's servers, to authorize every session, to record it, and to learn which sessions to cut. Any
system that implements four operations can stand behind the relay; it does not know which one it talks to.

This page is the contract (version **1.6.0**) with examples. The reference is the
[OpenAPI document](../reference/openapi.md); [ACCESS_SERVICE.md](../ACCESS_SERVICE.md) explains each version's
fields in depth.

## What the relay does with it

| When | Operation | The relay then |
| --- | --- | --- |
| The page loads its server list | `POST /targets` | shows the servers answered |
| A person opens a server | `POST /authorize` | issues a single-use ticket for the address answered, or shows the refusal |
| The server's port has answered | `POST /sessions` | carries the session only if it is recorded as `OPEN` for the address dialled |
| Every 20 seconds | `POST /sessions/heartbeat` | reports open and ended sessions, and cuts those listed in the answer |

```mermaid
sequenceDiagram
  participant R as Relay
  participant A as Your access service
  R->>A: POST /targets {email, clientAddress}
  A-->>R: {targets: [...]}
  R->>A: POST /authorize {email, clientAddress, targetId}
  A-->>R: {allowed: true, host, port, name}
  R->>A: POST /sessions {sessionId, targetId, relayInstance, ...}
  A-->>R: 201 {state: "OPEN", host}
  loop every 20 s
    R->>A: POST /sessions/heartbeat {relayInstance, open, closed}
    A-->>R: {disconnect: [...]}
  end
```

The relay **fails closed**: an answer it cannot read, a timeout (10 seconds) or an unexpected status allows nothing,
and running sessions are closed when no heartbeat has been answered for 2 minutes.

## Pointing the relay at it

Sign-in must be on. The relay appends `/api/v1/web-ssh/...` to `ACCESS_API_URL`.

=== "Static token"

    ```sh
    ACCESS_API_URL=https://access.example.com
    ACCESS_API_TOKEN=<openssl rand -hex 32>
    ```

    The simplest. Accept only requests whose `Authorization` header is exactly `Bearer <that value>`, compared in
    constant time; answer `401` to anything else. On `401` the relay does **not** try again: it treats your service as
    unreachable, allows nothing, and logs that the access service refused its token.

=== "OAuth 2.0 client credentials"

    ```sh
    ACCESS_API_URL=https://access.example.com
    ACCESS_API_CLIENT_ID=<the relay's client ID>
    ACCESS_API_CLIENT_SECRET=<its secret>
    ACCESS_API_SCOPE=<your service's client ID>/.default
    # ACCESS_API_TOKEN_URL=...      default: the sign-in issuer's token endpoint
    ```

    The relay gets its own token and renews it a minute before it expires. Verify the token (issuer, audience, the
    role or scope you require). On `401` the relay fetches a new token and tries once more.

The two are mutually exclusive: both set is a broken configuration. Either way the token goes only to
`ACCESS_API_URL`, redirects are not followed (answer on that address itself), and plain `http://` is accepted only for
`localhost` and `127.0.0.1`.

## Rules for every operation

- Every request is a JSON `POST` with `Authorization: Bearer <token>`.
- Any `2xx` with a JSON body is an answer. A `403` or `409` whose body is `{"error": "<refusal code>"}` is a refusal.
  Every other status or body means "could not answer", and the relay allows nothing.
- **Believe the relay about one thing only: who signed in** (`email`, the relay's user claim, which it verified).
  Decide everything else yourself.
- **Ignore fields you do not know.** The API grows by optional fields; a service that rejects an unknown field stops
  recording sessions the day the relay sends one. Optional fields are left out when there is nothing to say, never
  sent empty or `null`.

### The person

Every request about a person carries:

| Field | Meaning |
| --- | --- |
| `email` | who signed in: the value of `OIDC_USER_CLAIM`, at most 320 characters |
| `clientAddress` | the IP address the browser connected from (behind a trusted proxy, the last `X-Forwarded-For` entry). Use it to tie the request to a device, for example a peer of theirs in a mesh. A service that ignores it trusts the sign-in alone |

### Refusal codes

The page has a sentence for each:

| Code | Use it when |
| --- | --- |
| `DEVICE_UNKNOWN` | the address is not a device you know |
| `IDENTITY_MISMATCH` | the device is not this person's, or the person is unknown |
| `NOT_REACHABLE` | the person may not open this server (now) |
| `NOT_A_SERVER` | the ID is not a server you know |
| `SESSION_CONFLICT` | the same session ID was reported for something else |

From `authorize`, an unknown code is shown as a general refusal. As an error status, an unknown code means "could not
answer". In `authorize`, `UNAVAILABLE` means you cannot decide now.

## `POST /targets`

The servers this person, on this device, may open now, in the order to show them.

```http
POST /api/v1/web-ssh/targets
Authorization: Bearer <token>
Content-Type: application/json

{"email": "ada@example.com", "clientAddress": "192.0.2.77"}
```

```json
{
  "targets": [
    {"id": "srv-0042", "name": "web-1", "host": "10.20.0.14"},
    {"id": "srv-0043", "name": "db-1", "host": "10.20.0.15", "port": 2222}
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | your ID, opaque to the relay (at most 128 characters), sent back in `authorize` and `sessions`. Keep it stable: the page remembers servers by it. Never starting with `addr:` (such a server is left out) |
| `name` | shown to the person |
| `host` | the address the relay would dial. Prefer IP addresses |
| `port` | optional, 1 to 65535; absent or 0 is 22. A server with a port outside that range is left out |

A person with no servers gets `{"targets": []}`. A `403` with a refusal code refuses the whole list.

## `POST /authorize`

Whether this person, on this device, may open one server, and where to dial. Asked each time a person opens a server,
before the ticket.

```http
POST /api/v1/web-ssh/authorize

{"email": "ada@example.com", "clientAddress": "192.0.2.77", "targetId": "srv-0042"}
```

```json
{"allowed": true, "host": "10.20.0.14", "name": "web-1"}
```

```json
{"allowed": false, "reason": "NOT_REACHABLE"}
```

A "no" is a `200` with `allowed: false`, not an error status. When allowed, `host` is required; `port` is optional
(absent, `null` or 0 is 22; outside 1 to 65535 the relay opens nothing). The relay dials exactly `host` on that port,
whatever `targets` said.

## `POST /sessions`

Record a session the relay is about to carry. Sent after a positive `authorize`, once the server's port has answered,
before any byte is carried. **Decide again**; do not assume `authorize` was asked.

```http
POST /api/v1/web-ssh/sessions

{
  "email": "ada@example.com",
  "clientAddress": "192.0.2.77",
  "sessionId": "0f8c2a6e-3b1d-4c5e-9a7b-112233445566",
  "targetId": "srv-0042",
  "relayInstance": "shellsetu-7d9f8-abcde",
  "certificateSerial": "4242",
  "certificateFingerprint": "SHA256:mVPwvezndPv/ARoIadVY98vAC0g+P/5633yTC4d/wXE",
  "certificateVerified": true
}
```

```json
{"sessionId": "0f8c2a6e-3b1d-4c5e-9a7b-112233445566", "state": "OPEN", "host": "10.20.0.14", "name": "web-1", "startedAt": "2026-12-04T09:58:03Z"}
```

| Request field | Since | Meaning |
| --- | --- | --- |
| `sessionId` | 1.0.0 | a lower-case UUID the relay made |
| `targetId` | 1.0.0 | your ID |
| `relayInstance` | 1.0.0 | the relay process (`RELAY_INSTANCE`, default the host name) |
| `certificateSerial`, `certificateFingerprint` | 1.2.0 | the OpenSSH certificate the session logs in with, **as the browser said**. Absent for a password or a plain key. Use them to find the login in the server's log; never to decide |
| `certificateVerified` | 1.3.0 | `true` only when this relay issued that certificate to this person. Absent means unknown, not forged |
| `clientKind` | 1.4.0 | `cli` or `agent`; absent for the browser. A claim, for labelling |
| `port` | 1.5.0 | the port dialled, only when it is not 22. Since 1.6.0 it may be a port the person chose |

- Refused (`403`/`409` with a code): the relay closes the session with 4004 and carries nothing.
- No answer: closed with 4005.
- A `state` other than `OPEN`, or a `host` that is not the address dialled: closed with 4004.
- Your answer's `port`, when present and not 0, must equal the port dialled, except for a port the person chose.
- The same `sessionId` again with the same person, device and target must change nothing. The same ID for something
  else is `409 SESSION_CONFLICT`.

!!! warning "Refuse another server's port"
    A person may open a server of theirs on a port of their choosing (1.6.0). The relay refuses a host and port that is
    another server **it knows**, but it does not know the servers you did not list for this person. So **refuse here,
    with `403 NOT_REACHABLE`, a session whose host and dialled port are another of your servers**, comparing hosts by
    address where you can. You may also refuse any port that is not the server's own.

## `POST /sessions/heartbeat`

Every 20 seconds per relay instance, and once more at shutdown. More than 500 open or 500 ended sessions are sent in
several requests.

```http
POST /api/v1/web-ssh/sessions/heartbeat

{
  "relayInstance": "shellsetu-7d9f8-abcde",
  "open": ["0f8c2a6e-3b1d-4c5e-9a7b-112233445566"],
  "closed": [
    {"sessionId": "9a1b…", "reason": "CLIENT_CLOSED", "bytesToServer": 18233, "bytesToBrowser": 912044}
  ]
}
```

```json
{"disconnect": ["0f8c2a6e-3b1d-4c5e-9a7b-112233445566"]}
```

- `reason` is one of `CLIENT_CLOSED`, `SERVER_CLOSED`, `DISCONNECTED`, `TIMEOUT`, `RELAY_SHUTDOWN`, `ERROR`.
- An ended session is reported in every heartbeat until one is answered: accept the same close twice and keep the
  first.
- Every ID in `disconnect` is closed with 4004 within one heartbeat. List there: sessions someone asked to cut,
  sessions whose access no longer holds, and any session reported open that you do not hold as this instance's open
  session.
- **Close what goes silent**: treat a session no relay has reported for 2 minutes as ended, as the relay does.

## What you do not see: personal connections

If the relay sets `SSH_ALLOWED_NETWORKS`, a signed-in person may also connect to an IP address that is not one of the
servers you listed for them. **Your service is not asked and holds no record** of such a session. The relay calls
`targets` to learn the person's servers (an address and port that are one of them go through `authorize` and
`sessions` as always), so list servers by IP address in `host`, and do not answer a truncated list. A server you know
but did not list for that person is, to the relay, just an address.

## Walkthrough: `examples/access-service`

The repository has a small, complete access service to copy and adapt:
[`examples/access-service`](https://github.com/cb-sigma/shellsetu/tree/main/examples/access-service). It is Go with
one dependency (`gopkg.in/yaml.v3`), imports nothing from ShellSetu, answers from a YAML file, keeps sessions in
memory, and lets the relay in by a static token.

**Run it**

```sh
cd examples/access-service
cp access.example.yaml access.yaml        # then edit it
export ACCESS_API_TOKEN=$(openssl rand -hex 32)
CONFIG=access.yaml LISTEN=127.0.0.1:8090 go run .
```

and point the relay at it (with sign-in on):

```sh
ACCESS_API_URL=http://127.0.0.1:8090      # https in production; plain http only for localhost
ACCESS_API_TOKEN=<the same token>
```

| Its setting | Default | Meaning |
| --- | --- | --- |
| `ACCESS_API_TOKEN` | required, at least 32 characters | the token the relay sends; anything else gets `401` |
| `CONFIG` | `access.yaml` | the YAML file |
| `LISTEN` | `127.0.0.1:8090` | plain HTTP: listen on all interfaces only behind TLS |

**The YAML file**

```yaml
servers:                     # what can be offered; the order is the order people see
  - id: srv-0042             # what the relay sends back (defaults to the name); keep it stable
    name: web-1
    host: 10.20.0.14         # "port: 2222" for another port than 22
groups:                      # the relay sends only the sign-in address, never groups
  ops: [ada@example.com]
rules:                       # a person may open a server when any rule says so
  - groups: [ops]            # and/or users: [someone@example.com]
    servers: ["*"]           # server names, or "*"
    from: [192.0.2.0/24]     # optional: networks the browser must connect from (a stand-in for a device check)
```

**What each operation does there**

| Operation | Answer |
| --- | --- |
| `targets` | the servers the rules give this person from this address; an empty list for someone with none |
| `authorize` | `{"allowed": true, "host", "name"}` (and `port` when not 22), or `{"allowed": false, "reason": "NOT_REACHABLE"}` |
| `sessions` | decides again, then records the session as `OPEN` (`201`); the same session again changes nothing; the same ID for another person or server is `409 SESSION_CONFLICT`; a session the rules do not allow, or one on a port where another server of the file is, is `403 NOT_REACHABLE` |
| `sessions/heartbeat` | records ends (the first stands) and answers `disconnect` with sessions it does not hold as that instance's open ones and those whose access no longer holds; sessions not reported for 2 minutes are ended |

Every session opened and ended is a JSON line on its standard output: in the example, that is the record.

**Adapting it**

- **Servers**: replace `loadConfig` (`config.go`) with a query to your inventory: NetBox
  (`/api/dcim/devices/`, `/api/virtualization/virtual-machines/` with their primary IP), a cloud API, a table. Keep
  its checks (unknown keys, duplicate servers, rules naming unknown groups or servers) and keep the IDs stable.
- **Who may open what**: replace `allowed` and `grants`. Look groups up by the sign-in address in your identity
  provider (Microsoft Graph, Okta, Keycloak) or LDAP, and cache them.
- **Devices**: check `clientAddress` against an MDM, a VPN's session table or a mesh.
- **The record**: replace the `sessions` map with a table, and answer `disconnect` for sessions an administrator cut.
- **OAuth 2.0 instead of a static token**: verify the relay's bearer token in `onlyTheRelay`, and set the relay's
  `ACCESS_API_CLIENT_*` settings.

## Check it works

1. The relay's log at startup: `relay targets come from the access service`.
2. Sign in: the host list is what `targets` answered. The service's log shows the `targets` call.
3. Open a server: `authorize`, then `sessions`; the relay logs `relay opened session=<the ID>`.
4. Put the session ID in `disconnect`: within 20 seconds the tab says the session was ended (4004), and the relay logs
   `relay sessions cut by the access service`.
5. Stop the service: new sessions are refused; after 2 minutes without a heartbeat answer, running ones are closed
   with 4005.

The repository's own test `TestTheReferenceAccessServiceWorksWithTheRelay` builds the example and runs the relay
against it.

## Troubleshooting

| Relay log line | Cause |
| --- | --- |
| `access service unreachable` | a timeout, a status or a body the relay could not read |
| `access refused reason=…` | your refusal, as the page shows it |
| `relay session refused by the access service` | `sessions` refused (4004) |
| `relay session not recorded` | `sessions` could not be asked (4005) |
| `relay heartbeat failed` | a heartbeat was not answered |
| `the access service lists a server under an ID that starts with addr:; left out` | rename the ID |
| `the access service lists a server on a port that is not 1 to 65535; left out` | fix the port |

## Not built yet

An operation to upload a session recording, and configurable timing (heartbeat interval, silence limit). They will
come as optional fields and operations, so a service written against an earlier version keeps working.
