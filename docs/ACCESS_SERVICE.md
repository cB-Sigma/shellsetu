# The access service: bringing your own

ShellSetu can run with nothing behind it (servers from `SSH_TARGETS`, no record of sessions) or with an **access
service** that decides which servers each person may open and holds the record of every session. Any system that implements the four operations in
[`access-service.openapi.yaml`](access-service.openapi.yaml) can take its place; the relay does not know which one it
talks to.

## What the relay does with it

| When | Operation | The relay then |
|---|---|---|
| The page loads its server list | `POST /targets` | shows the servers answered |
| A person opens a server | `POST /authorize` | issues a single-use ticket for the address answered, or shows the refusal |
| The server's port has answered | `POST /sessions` (with the certificate the session logs in with, when there is one, and the kind of client when it is not a browser) | carries the session only if it is recorded as `OPEN` for the address dialled |
| Every 20 seconds | `POST /sessions/heartbeat` | reports open and ended sessions, and cuts those listed in the answer |

The relay fails closed: an answer it cannot read, a timeout (10 seconds) or an unexpected status allows nothing, and
sessions already running are closed when no heartbeat has been answered for 2 minutes.

## What the access service does not see: personal connections

If the relay's administrator sets `SSH_ALLOWED_NETWORKS` (it is unset by default), a signed-in person can also
connect to an IP address that is not one of the servers you listed for them, when it lies inside the networks that
setting names. Your service is not part of that decision and holds no record of it: for such a session the relay
calls neither `authorize` nor `sessions`, it is in no `heartbeat`, and nothing in a heartbeat's answer can cut it.
The only call you see is `POST /targets`, which the relay makes to learn the person's listed servers: an address
and port that are the `host` and `port` of one of them are refused on this path and go through `authorize` and `sessions` as always,
and when `targets` cannot be answered (or answers with a refusal) the personal connection is refused too. The relay
compares addresses, so list servers by IP address in `host` if you want this to hold for them, and do not answer a
truncated list for a person whose servers matter here. A server you know but did not list for a person is, to the
relay, just an address: if it is inside the allowed networks that person can reach it, on any port they type where an
SSH server answers (the relay carries only SSH). Whoever runs the
relay should therefore choose networks that contain no server your service is relied on to protect. Nothing in the
API changes, and a service written against it needs no change.

## Pointing the relay at your service

| Setting | Value |
|---|---|
| `ACCESS_API_URL` | your service's base URL, e.g. `https://access.example.com`; the relay appends `/api/v1/web-ssh/...`. https (http for `localhost` and `127.0.0.1` only) |
| `ACCESS_API_TOKEN` | a static token the relay sends as `Authorization: Bearer <token>` on every request |
| `ACCESS_API_CLIENT_ID`, `ACCESS_API_CLIENT_SECRET`, `ACCESS_API_SCOPE` | the relay's own OAuth 2.0 client credentials |
| `ACCESS_API_TOKEN_URL` | the token endpoint, if it is not the sign-in issuer's |

Sign-in (`OIDC_*`) must be on. See GUIDE.md, "Sign-in, certificates and the access service".

### How the relay proves it is the relay

Your service chooses one of two ways and the relay is configured to match:

- **A static token** (`ACCESS_API_TOKEN`): the simplest. Make a long random value (for example `openssl rand -hex
  32`), give it to the relay as a secret, and accept only requests whose `Authorization` header is exactly
  `Bearer <that value>`; compare in constant time and answer `401` to anything else. The relay never asks a token
  endpoint. If you answer `401` the relay does not try again: it treats your service as unreachable, allows
  nothing, and logs that the access service refused its token. To replace the token, change it on both sides and
  restart the relay; the relay reads it at startup only.
- **OAuth 2.0 client credentials** (`ACCESS_API_CLIENT_ID`, `ACCESS_API_CLIENT_SECRET`, `ACCESS_API_SCOPE`,
  `ACCESS_API_TOKEN_URL`): the relay gets a token from your issuer and renews it before it expires; you verify the
  token and decide what it must carry. On `401` the relay fetches a new token and tries once more.

The two are mutually exclusive: `ACCESS_API_TOKEN` set together with any of the client-credentials settings is a
broken configuration, and the relay then refuses every session until it is fixed. Either way the relay sends its
token only to `ACCESS_API_URL` and does not follow redirects, so answer on that address itself.

## What an implementation must get right

- **Decide for yourself.** Believe the relay only about who signed in (`email`). Decide again at `sessions`; do not
  assume `authorize` was asked.
- **Tie the person to something.** `clientAddress` is the address the browser connected from. A service can
  require it to be a device registered to that person (for example a peer of theirs in a mesh such as NetBird). A service that ignores it trusts the sign-in alone.
- **Be idempotent.** The same session may be reported open twice, and the same close in several heartbeats.
- **Close what goes silent.** Treat a session no relay has reported for 2 minutes as ended.
- **Use the refusal codes** the page has sentences for: `DEVICE_UNKNOWN`, `IDENTITY_MISMATCH`, `NOT_REACHABLE`,
  `NOT_A_SERVER`. From `authorize`, an unknown code is shown as a general refusal; as an error status, an unknown
  code is read as "could not answer".

- **Ignore fields you do not know.** The API grows by optional fields (the two below came in 1.2.0, the third in
  1.3.0, `clientKind` in 1.4.0, `port` in 1.5.0; 1.6.0 added no field, it widened what `port` may be). A service that
  answers an error to an unknown field stops recording sessions the day the relay sends one.

`internal/devauth/accessservice.go` is a working stand-in of about 500 lines, used by this repository's tests.

## Which certificate a session logged in with

Since version 1.2.0 `POST /sessions` can carry two more fields, both optional:

| Field | Value |
|---|---|
| `certificateSerial` | the serial number of the OpenSSH user certificate the session logs in with: a string in canonical decimal: `"0"` (a serial like any other; a CA that numbers nothing issues it), or 1 to 20 digits without a leading zero, at most `18446744073709551615`. Never `"007"`: there is one form, so it compares as text with the server's log |
| `certificateFingerprint` | the fingerprint of that certificate's public key as OpenSSH prints it: `SHA256:` and 43 base64 characters, without padding |

They are there when the page logs in with a certificate (the one it was given at sign-in, or a key of the person's
own that has one), and absent, not empty or `null`, when it logs in with a password or a key without a certificate:
such a request is byte for byte what a service was sent before 1.2.0. Personal connections are not reported at all
(above); for them, and for a relay without an access service, the relay's own `relay opened` log line has the two
values as `cert_serial` and `cert_fingerprint`.

**What they are for.** A server records what is done in a login session with its own audit system, and its log names
the certificate at login. OpenSSH's line reads, for example:

```
Accepted publickey for root from 192.0.2.7 port 51234 ssh2: ED25519-CERT SHA256:<fingerprint> ID <key ID> (serial 4242) CA ED25519 SHA256:<CA's fingerprint>
```

The fingerprint and the serial there are these two fields. A service that stores them with the session can go from
its record (who, from which device, to which server, when) to that login on the server, and from the login to
whatever the server recorded under it; or the other way, from a login in a server's log to the person and device.
Use both together and with the server and the time: a serial is unique only per CA, and only if the CA numbers its
certificates (Vault's SSH engine does), while the fingerprint names the key, which the page makes anew for every
certificate it has signed at sign-in but which a person's own key keeps across certificates.

**What they are not.** They are a claim from the browser, relayed by the relay. The SSH connection is encrypted
between the browser and the server, so the relay cannot see which certificate, or whether any, was presented inside
it; it checks only that the two values have the shape above (it refuses a ticket request where they have not, so a
service is never sent another shape) and that they are the ones given when the session's single-use ticket was
issued to the signed-in person. A page that has been tampered with can claim a certificate it does not log in with,
or none. So:

- Do not decide anything on them: not whether a session may open, and not who the person is.
- Treat the server's log as the evidence and these fields as the way to find the line. A claim that matches no
  login on that server at that time means the browser said something untrue, or the login failed; it does not mean
  the login happened.
- Do not require them. Sessions without a certificate do not have them, and a relay older than this does not send
  them.

### Certificates the relay issued (`certificateVerified`, 1.3.0)

Where the relay signs the certificates itself (GUIDE.md, "Certificates": Vault or step-ca, through the relay), it
remembers, in memory, which serial and key fingerprint it issued to which signed-in person and until when. When a
session's ticket request names a certificate whose serial **and** fingerprint match one that this relay process
issued to the **same person**, and that certificate is still valid, `POST /sessions` also carries
`"certificateVerified": true`.

- It is sent only as `true`, and absent otherwise: absent means unknown, not forged. A request without it is
  byte for byte what a 1.2.0 service was sent.
- It says the certificate exists and was issued to this person through this relay. That the session logs in with it
  is still the browser's word; the server's log remains the evidence.
- With several relay instances, a certificate issued by another instance is unverified on this one (each relay
  remembers only its own, and a restart forgets). So is one the browser had signed by Vault directly (the fallback
  while the relay cannot reach Vault) and a person's own key with a certificate.
- For personal connections and a relay without an access service, the `relay opened` log line has
  `cert_verified=true` in the same case.

## Which kind of client opened a session (`clientKind`, 1.4.0)

Since version 1.4.0 `POST /sessions` can carry one more optional field:

| Field | Value |
|---|---|
| `clientKind` | `"cli"`: the session was opened by the command-line client (`shellsetu ssh`) on the person's own machine; `"agent"`: by that client's MCP server, on behalf of an AI agent the person runs (`shellsetu mcp`) |

It is **absent** for the page in a browser (never sent as `"browser"`, empty or `null`): a request about a browser's
session is byte for byte what a 1.3.0 service was sent. The command-line client signs in as the same person, with the
same client ID, and is checked by the relay exactly like the page (token, `authorize`, single-use ticket bound to
the person, server and client address); only the kind is new.

Like the certificate fields it is a **claim**: the client says it when it asks for the ticket, the relay checks its
shape, binds it to the ticket (so the WebSocket that redeems the ticket cannot change it) and passes it on. A person
can send any kind with their own token. So:

- Use it to label and filter the record (an agent's sessions apart from a person's), or to apply a stricter policy
  to sessions that say they are an agent's. Do not rely on its absence: a client that does not say it is an agent
  is not proven to be a person.
- Do not require it, and ignore values you do not know (later versions may add kinds).

Where the relay has an agent app (`OIDC_AGENT_CLIENT_ID`, GUIDE.md "Agents"), a session opened with that app's token is
reported as `"agent"` whatever its client said: the relay's rule for the claim is that it may narrow, never widen, so
`"agent"` is then also the credential's word. Without an agent app it is the client's word only.

The certificate an agent's session logs in with is the person's, as the issuer makes it (the same key ID as any
other), so a server's log names the person; `clientKind` is the only place an agent shows. For personal connections
and a relay without an access service, the `relay opened` log line has `client_kind`.

## A server on another port (`port`, 1.5.0)

Since version 1.5.0 a server may be on another port than 22. All three fields are optional, and leaving them out
means port 22 exactly as before:

| Where | Field | Value |
|---|---|---|
| `POST /targets`, each target | `port` | the port the relay dials the server's `host` on: 1 to 65535; absent or 0 is 22. A target with a port outside that range is left out of the host list (the relay logs it) |
| `POST /authorize`, the answer | `port` | the same for the server allowed: the relay dials exactly `host` on this port. A port outside 1 to 65535 is not an answer: the relay opens nothing (503 to the page). The relay dials the port `authorize` names (22 when it names none), whatever `targets` said, and tells the page and the command-line client that port with the session's ticket: they show it and keep the server's host key by it, so a list that says another port cannot mislead them |
| `POST /sessions`, the request | `port` | the port the relay dialled, **only when it is not 22**: a request about a session on port 22 is byte for byte what a 1.4.0 service was sent. This may be a port you did not name: the person's choice (below) |
| `POST /sessions`, the answer | `port` | optional: when present (and not 0), it must equal the port dialled, or the session is treated as refused, as a `host` that differs is; except for a session on a port the person chose (below), where your answer's port is not held against it |

The heartbeat names sessions by their ID only and has no new field: the port of a session is the one its
`POST /sessions` reported.

The port you name is trusted as the address is: it is an administrator's choice. Whatever the port, the relay carries
only SSH: after dialling it passes the client's SSH identification line and nothing else until the server has sent
its own and the start of a KEXINIT, and closes the session when what answers is positively not SSH (WebSocket code
4007, reported to you as ended with `ERROR`) or shows nothing in 20 seconds (4009, `TIMEOUT`). A server that closes
first is reported as `SERVER_CLOSED`, as before. A personal connection's port is the person's choice and is never reported to you (no personal
connection is), but an address and port that are one of a person's listed servers, by `host` and `port`, go through
`authorize` and `sessions` as always.

## A port the person chose (1.6.0)

Since version 1.6.0 a person may open a server of their list on a port of their own choosing, as an SSH client lets
them (the page's Port field, `shellsetu ssh web-1:2222`; the relay's ticket request carries `port`). It is on for
everyone, with no setting: the relay's rules below hold whatever port is chosen. No field was added, but what one
means is wider:

| Version | What changed |
|---|---|
| 1.6.0 | `port` in `POST /sessions` may be a port **you did not name** for that server: the one the person chose (the relay's `PortChosen`). For such a session the relay no longer treats the `port` of your answer, when it differs, as a conflict. A service that wants to forbid other ports refuses in `POST /sessions` |
| 1.5.0 | `port` in `targets`, `authorize` and `sessions` (above) |

What the relay does, and what is left to you:

- **`authorize` is asked exactly as always**, with the server's ID: whether this person, on this device, may open
  this server. The relay dials the `host` you answer, on the person's port instead of yours. It never dials a host
  you did not answer, and never, on a chosen port, a loopback, link-local, multicast, broadcast or unspecified
  address or one of its own (a host name is resolved first and the session dials only the addresses kept).
- **A server is its host and its port**, so the chosen port must not make the server the person may open into
  another one on the same host. The relay refuses (409 `listed_target`, naming it) a host and port that are another
  server it knows of: one of the person's servers as you list them (`targets`), any `SSH_TARGETS` entry, any server
  found in the mesh. Hosts are compared by address: the known servers on the chosen port have their names resolved
  as the target's is (a name that does not resolve is compared by its spelling, letter case and a trailing dot aside). **It does not know the servers you did not list for this person**: a person refused `vault`
  (`10.0.0.5:2202`) but allowed `web` (`10.0.0.5:22`) who asks for `web` on 2202 is let through by the relay, and
  your `POST /sessions` is the only place it can be refused (next). Its TCP connection is made then, before any
  byte is carried.
- **`POST /sessions` says which port was dialled** in `port` (left out when it is 22, as always), so the record shows
  it. **A service must refuse there a session whose `host` and dialled port are another of its servers** (403
  `NOT_REACHABLE`): otherwise the session is that other server, recorded as this one. Compare hosts by their
  addresses where you know them (an IP address and a name, or two names, can be one machine), or at least by a
  normalised spelling: letter case aside, without a trailing dot, an IPv4-mapped address as IPv4. It may also refuse any port
  that is not its own, if it does not want people to choose ports at all. Answering 403 or 409 refuses the session
  before any byte is carried, as for any other reason. The example service (`examples/access-service`) and the
  stand-in (`internal/devauth/accessservice.go`) refuse another server's port. Your answer's `port`, when it differs, is not treated as a conflict for such a
  session (you answer your own port; the relay knows it dialled another on purpose), while `host` must still match.
- **Ports are not swept through the relay**: each ticket for a chosen port counts toward the person's limit of 30
  personal connections a minute, and the relay carries only SSH on it (above). The relay's own log and the session
  events carry the port too.

A server that must only be reached on the port you name should therefore refuse other ports in `POST /sessions`,
or not accept SSH on them; listing a port does not stop a person from asking for another.

## Not built yet

These are intended and not part of version 1.6.0; the document will gain them as optional fields and operations, so
that a service written against an earlier version keeps working. (1.1.0 added the static token as a second way for
the relay to sign in; 1.2.0 added the two optional certificate fields on `POST /sessions`; 1.3.0 added the optional
`certificateVerified`; 1.4.0 the optional `clientKind`; 1.5.0 the optional `port`; 1.6.0 a `port` in `sessions` the
service did not name, a port the person chose. A service written against 1.0.0 needs no change for any of them, provided it ignores fields
it does not know.)

- An operation to upload a session recording.
- Configurable timing (heartbeat interval, silence limit) and a choice of behaviour when the service cannot be asked.
