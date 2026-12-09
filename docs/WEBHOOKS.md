# Session events (webhook)

The relay can tell one other system, as it happens, that a session opened, that it closed, and that the relay
signed a certificate: a SIEM, an audit store, a chat notification, a ticketing system. It POSTs a small JSON
document for each to `EVENTS_WEBHOOK_URL`, signed with `EVENTS_WEBHOOK_SECRET`.

**It needs nothing else.** The webhook works with the relay alone: no access service, no Vault or step-ca, no
particular network. Without an access service (servers from `SSH_TARGETS`, with or without sign-in) the relay keeps
no session record of its own, so **the webhook and the log ([LOGS.md](LOGS.md)) are the audit trail**: send the
events to a store you keep, and keep the log.

The webhook is an addition, never a gate: **delivery never holds up or fails a session**. A receiver that is slow,
down or wrong costs events, not sessions. Where you also run an access service (optional,
[ACCESS_SERVICE.md](ACCESS_SERVICE.md)), it is the record the relay waits for and acts on; the webhook is for systems
that only need to know.

The code is `internal/events` (the events and their delivery) and `internal/http/events.go` (where the relay emits
them).

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `EVENTS_WEBHOOK_URL` | unset: no events | the receiver, e.g. `https://hooks.example.com/web-ssh`. https only; plain http only for `localhost` and `127.0.0.1`. No user or password in it and no fragment; a query is allowed (some receivers take their own token there; it is never logged). A value that does not fit is warned about at startup and no events are sent; the relay works as without it |
| `EVENTS_WEBHOOK_SECRET` | unset: unsigned | **A secret**: the key every request is signed with (below), at least 32 characters (`openssl rand -hex 32`); a shorter one is warned about and no events are sent. Set it from the application's secrets; it is never logged or sent. Surrounding white space is not part of it. Without it requests are unsigned and a warning is logged at startup; set without `EVENTS_WEBHOOK_URL` it is warned about and unused |
| `LOG_CLIENT_ADDRESS` | `full` | also decides what `clientAddress` carries in session events (GUIDE.md, "Privacy") |

## Delivery

- **Asynchronous.** When a session opens or closes, the relay puts the event in an in-memory queue of at most
  **1,000** events and goes on; one sender posts them, in order.
- **One request per event**, `POST`, `Content-Type: application/json`, with a **5-second** timeout. Any `2xx` is
  success.
- **Retries:** a timeout, a network error, a `5xx` or a `429` is tried again, up to **4 tries** in all, waiting 1, 2
  and 4 seconds between them. The same event (same `id`, same body) is sent each time, with a fresh timestamp and
  signature.
- **No redirects** are followed: a `3xx` is an answer like a `4xx`, and the event is not sent elsewhere.
- **Dropped, with a warning** (`webhook event dropped`, [LOGS.md](LOGS.md)): when the queue is full
  (`reason=queue_full`), when the receiver refused it (`refused`: a `3xx` or a `4xx` other than `429`), when the
  tries are used up (`retries_exhausted`), or when the relay is stopping (`stopped`).
- **At most once in the normal case, possibly twice:** an answer lost after the receiver accepted the event makes
  the relay send it again. Use `id` to recognise a repeat.
- **Nothing is stored.** Events are held in memory only; a restart loses what was queued.
- **Shutdown.** On SIGTERM the relay ends every session it carries, of every kind (close code 1001, `endReason`
  `RELAY_SHUTDOWN`), waits until each one's `session.closed` is queued, and then sends the queue, all within
  `SHUTDOWN_TIMEOUT_S`. A session whose handler has not finished in that time is counted in the warning `relay
  sessions not closed before stopping` ([LOGS.md](LOGS.md)), and its `session.closed` is not sent; an event still
  queued when the time is up is dropped with `webhook event dropped`, `reason=stopped`.
- **Order:** events are sent in the order they happened in one relay process. With several relay instances each
  sends its own; order between instances is not defined. Sort by `time` where it matters.

## Request

Headers:

| Header | Value |
| --- | --- |
| `Content-Type` | `application/json` |
| `User-Agent` | `web-ssh-relay` |
| `X-WebSSH-Event` | the event's `type`, for logging on your side. It is not covered by the signature: route on the body's `type` |
| `X-WebSSH-Event-Id` | the event's `id` |
| `X-WebSSH-Timestamp` | when this request was sent, in seconds since 1970-01-01 UTC (decimal) |
| `X-WebSSH-Signature` | with a secret: `sha256=<hex>` (below); without one the header is absent |

### Signature

```
X-WebSSH-Signature: sha256=<lowercase hex of HMAC-SHA256(key = EVENTS_WEBHOOK_SECRET, message = X-WebSSH-Timestamp + "." + body)>
```

The message is the timestamp header's value exactly as sent, a dot, and the raw request body (the bytes, before any
JSON parsing). To verify:

1. Read the raw body.
2. Compute the HMAC over `timestamp + "." + body` with the shared secret and compare it with the header's hex in
   constant time.
3. Refuse a timestamp more than 5 minutes from your clock (a replay), and remember the `id`s of the last few minutes
   to drop repeats.

Test vector: secret `s3cret`, timestamp `1700000000`, body `{"v":1}` give
`sha256=bf81b0df9ab63212348caadf6ab8b1fc3d2c0c0cb838b2f767a6c1f11d1fa717` (`internal/events/webhook_test.go`,
`TestAKnownSignatureValue`).

Go:

```go
package receiver

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Verify reads the request's body and reports it when the signature and the timestamp hold.
func Verify(req *http.Request, secret []byte) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	if err != nil {
		return nil, false
	}
	timestamp := req.Header.Get("X-WebSSH-Timestamp")
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || time.Since(time.Unix(seconds, 0)).Abs() > 5*time.Minute {
		return nil, false
	}
	got, ok := strings.CutPrefix(req.Header.Get("X-WebSSH-Signature"), "sha256=")
	sent, err := hex.DecodeString(got)
	if !ok || err != nil {
		return nil, false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return body, hmac.Equal(sent, mac.Sum(nil))
}
```

Python:

```python
import hashlib
import hmac
import re
import time

def verify(headers, body: bytes, secret: bytes) -> bool:
    """headers: the request's headers; body: the raw request body, unparsed. Never raises."""
    timestamp = headers.get("X-WebSSH-Timestamp") or ""
    signature = headers.get("X-WebSSH-Signature") or ""
    if not re.fullmatch(r"[0-9]{1,12}", timestamp) or abs(time.time() - int(timestamp)) > 300:
        return False
    expected = "sha256=" + hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), signature.encode("utf-8", "replace"))
```

Answer `2xx` quickly (queue the work on your side); a slow answer holds the relay's sender, and after 5 seconds the
relay counts it as a timeout and sends the event again.

## Events

Every event is one JSON object:

| Field | Type | Meaning |
| --- | --- | --- |
| `v` | integer | the version of this shape: `1`. A change that could break a receiver gets a new version; new fields do not, so ignore fields you do not know |
| `type` | string | `session.opened`, `session.closed` or `certificate.issued`; ignore types you do not know |
| `id` | string | 32 hex characters, unique per event; the same in every retry of it |
| `time` | string | when it happened, RFC 3339 in UTC |
| `session` | object | for `session.*` |
| `certificate` | object | for `certificate.issued` |

### `session.opened` and `session.closed`

`session.opened` is sent when the server answered on its port, both sides showed that they speak SSH, and the session
was recorded (where `relay opened` is logged); `session.closed` when it ended (where `relay closed` is logged). A
session that never opened (refused, unreachable, a port that does not answer as an SSH server, close code 4007, or
does not start the handshake in time, 4009) has neither. A server that closed the connection before a valid SSH
identification line (an sshd at `MaxStartups`) has neither; one that closed after it has both, as a session it ended
(`SERVER_CLOSED`, close code 4002).

| Field of `session` | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `id` | string (UUID) | no | the session: the ID the access service holds, the relay's own for a personal connection, otherwise one made for the events. The same in both events |
| `user` | string | **yes** | the signed-in person (the user claim). Absent without sign-in |
| `clientAddress` | string | **yes** | where the browser connected from, as `LOG_CLIENT_ADDRESS` allows: the address, its network (`192.0.2.0/24`), or absent (`off`, or no sign-in) |
| `target.id` | string | no | what the page asked for: the access service's ID, the `SSH_TARGETS` name, or `addr:<address>` (`addr:<address>:<port>`, `addr:[<IPv6>]:<port>` on another port than 22) for a personal connection |
| `target.name` | string | no | the server's name as shown |
| `target.host` | string | no (a personal connection's address may identify a person's own machine) | the address the relay dialled |
| `target.port` | integer | no | the port the relay dialled, present only when it is not 22 (absent: 22, as in every event before ports) |
| `personal` | boolean | no | a personal connection (an address the person typed) |
| `certificate.serial` | string | no | the serial of the OpenSSH certificate the page said the session logs in with; `certificate` is absent for a password or a key without one |
| `certificate.fingerprint` | string | no | that certificate's key fingerprint, `SHA256:…` |
| `certificate.verified` | boolean | no | true when this relay issued that certificate to this person; false means unknown, not forged |
| `clientKind` | string | no | with sign-in: what the client said it is, `browser`, `cli` or `agent`. A claim, not proof (GUIDE.md, "Agents") |
| `credentialKind` | string | no | with sign-in: `agent` when the session is held to the agent policy because of its credential (the agent app's token, `OIDC_AGENT_CLIENT_ID`), else `person`. A session with `clientKind` `agent` and `credentialKind` `person` is an agent by its client's word, signed in as the person |
| `agentPrincipal` | string | no | the server principal an agent's certificate was signed for, where a certificate issuer has an agent path. Not sent by this version |
| `viaClient` | string | no | for a person acting through a client (ID-JAG): the client's ID; `user` is the person |
| `subject` | string | **yes** | for an agent's session: the person's stable ID at the issuer (`oid` at Entra ID, `sub` elsewhere), which does not change when the sign-in address (`user`) does |
| `dialAddress` | string | no | for a session whose server's addresses were pinned at ticket time (an agent's, with `AGENT_ALLOWED_NETWORKS`, and any session on a port the person chose): the address dialled, which may differ from `target.host` (a DNS name) |
| `start` | string | no | when the session opened, RFC 3339 UTC |
| `end` | string | no | `session.closed` only: when it ended |
| `endReason` | string | no | `session.closed` only: `CLIENT_CLOSED`, `SERVER_CLOSED`, `DISCONNECTED` (the access service ended it), `RELAY_SHUTDOWN` or `ERROR`, as reported to the access service, or `AGENT_MAX_SESSION`: an agent's session reached `AGENT_MAX_SESSION` (close code 4006; the access service is told `TIMEOUT`) |
| `closeCode` | integer | no | `session.closed` only: the WebSocket close code the page saw (4002 the server closed, 4003 the browser went silent, 4004/4005 the access service, 4006 an agent's session limit, 1001 the relay stopped; GUIDE.md, "The relay and its rules") |
| `bytesToServer`, `bytesToBrowser` | integer | no | `session.closed` only: bytes carried each way (encrypted SSH; there is no content to see) |

Example:

```json
{
  "v": 1,
  "type": "session.closed",
  "id": "5b0f5c1e9d0a4a8e8f3c2d1b0a998877",
  "time": "2026-12-04T10:15:42.120Z",
  "session": {
    "id": "0f8c2a6e-3b1d-4c5e-9a7b-112233445566",
    "user": "ada@example.com",
    "clientAddress": "192.0.2.77",
    "target": { "id": "srv-0042", "name": "web-1", "host": "10.20.0.14" },
    "personal": false,
    "certificate": { "serial": "4242", "fingerprint": "SHA256:mVPwvezndPv/ARoIadVY98vAC0g+P/5633yTC4d/wXE", "verified": true },
    "start": "2026-12-04T09:58:03.511Z",
    "end": "2026-12-04T10:15:42.120Z",
    "endReason": "CLIENT_CLOSED",
    "closeCode": 4002,
    "bytesToServer": 18233,
    "bytesToBrowser": 912044
  }
}
```

### `certificate.issued`

Sent when the relay had a certificate signed (`POST /api/v1/certificates`; where `certificate issued` is logged).

| Field of `certificate` | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `user` | string | **yes** | who it was issued to |
| `viaClient` | string | no | for a person acting through a client (ID-JAG): the client's ID |
| `serial` | string | no | its serial, canonical decimal |
| `fingerprint` | string | no | its key's fingerprint, `SHA256:…` |
| `validBefore` | string | no | when it expires, RFC 3339 UTC |
| `issuer` | string | no | `vault` or `step-ca` |

## Privacy

Session and certificate events name people (`user`) and, unless `LOG_CLIENT_ADDRESS` says otherwise, where they
connected from: they are personal data, like the relay's log (GUIDE.md, "Privacy"). Keep them only as long as you need
them, and only where the people who may read them can. `LOG_CLIENT_ADDRESS` applies to `clientAddress` here exactly
as to the log; it never changes what the access service is told.
