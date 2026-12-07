# Webhooks

You already have something that should hear about sessions as they happen: a SIEM, an audit store, a chat channel, a
ticketing system, or Backstage. The relay POSTs a small signed JSON document to it when a session opens, when it
closes, and when the relay has a certificate signed.

## What it gives you

- `session.opened`, `session.closed` and `certificate.issued` events, signed with HMAC-SHA256.
- An audit trail without an access service: with servers from `SSH_TARGETS`, the webhook and the log are the record.
- Never a gate: **delivery never holds up or fails a session**. A slow or broken receiver costs events, not sessions.

## Prerequisites

Nothing else: the webhook works with the relay alone, with or without sign-in, an access service, a CA or a mesh. You
need an https endpoint that answers `2xx` quickly.

## Setup

Make a secret, and give it to both sides:

```sh
openssl rand -hex 32
```

```sh
EVENTS_WEBHOOK_URL=https://hooks.example.com/shellsetu
EVENTS_WEBHOOK_SECRET=<the secret>     # at least 32 characters; set it from your secret store
```

| Setting | Default | What it does |
| --- | --- | --- |
| `EVENTS_WEBHOOK_URL` | unset: no events | the receiver. https only (http only for `localhost` and `127.0.0.1`); no user, password or fragment; a query is allowed and never logged |
| `EVENTS_WEBHOOK_SECRET` | unset: unsigned | the signing key, at least 32 characters (shorter: a warning, and no events are sent). Without it, requests are unsigned and a warning is logged |
| `LOG_CLIENT_ADDRESS` | `full` | also decides what `clientAddress` carries |

On the receiving side, verify every request. Sample code for Go, Python and Node.js is on
[Receive webhooks](../byo/webhook-receiver.md); [Backstage's sessions backend](backstage.md#the-sessions-backend)
does it for you.

## The request

| Header | Value |
| --- | --- |
| `Content-Type` | `application/json` |
| `User-Agent` | `web-ssh-relay` |
| `X-WebSSH-Event` | the event's `type` (not covered by the signature: route on the body's `type`) |
| `X-WebSSH-Event-Id` | the event's `id` |
| `X-WebSSH-Timestamp` | when this request was sent, in seconds since 1970-01-01 UTC |
| `X-WebSSH-Signature` | `sha256=<lowercase hex of HMAC-SHA256(secret, timestamp + "." + body)>`; absent without a secret |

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

The field-by-field reference of `session.*` and `certificate.issued` is in [WEBHOOKS.md](../WEBHOOKS.md#events).
Ignore fields and types you do not know: new fields do not change `v`.

`certificate.issued` carries `certificate.user`, `serial`, `fingerprint`, `validBefore` and `issuer`. The relay
sends the name of the issuer that signed: `vault`, `openbao`, `step-ca` or `local`.

## Delivery

- **Asynchronous**: an in-memory queue of at most 1,000 events, one sender, in order.
- **One request per event**, a 5-second timeout. Any `2xx` is success.
- **Retries**: a timeout, a network error, a `5xx` or a `429` is tried again, up to 4 tries in all, waiting 1, 2 and 4
  seconds. The same `id` and body each time, with a fresh timestamp and signature.
- **No redirects.** A `3xx` is an answer like a `4xx`.
- **Dropped, with a warning** (`webhook event dropped`) when the queue is full, the receiver refused it, the tries are
  used up, or the relay is stopping.
- **Possibly twice**: use `id` to recognise a repeat.
- **Nothing stored**: a restart loses what was queued.
- **With several relay instances**, each sends its own; sort by `time` where order matters.

## Check it works

1. Point `EVENTS_WEBHOOK_URL` at your receiver and restart. The log says `session events are sent to a webhook`.
2. Open and close a session: two requests arrive, `session.opened` and `session.closed`, each with a valid signature.
3. Use the test vector to check your verification code: secret `s3cret`, timestamp `1700000000`, body `{"v":1}` give
   `sha256=bf81b0df9ab63212348caadf6ab8b1fc3d2c0c0cb838b2f767a6c1f11d1fa717`.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| No events at all, a startup warning | the URL does not fit the rules, or the secret is shorter than 32 characters |
| `webhook event dropped reason=refused` | the receiver answered a `3xx` or a `4xx` (a bad signature check, a redirect) |
| `reason=retries_exhausted` | the receiver was down or slow for all 4 tries |
| `reason=queue_full` | more than 1,000 events waiting: the receiver is too slow; answer `2xx` at once and queue the work |
| Repeats | an answer lost after the receiver accepted the event; drop repeats by `id` |

## Limits

- **Refused attempts are not in the webhook**: a session that never opened has no events. They are in the relay's log
  (`relay refused`, `mesh refused`).
- `closeCode` 4002 is used when the SSH connection ended from either side; `endReason` says which (`CLIENT_CLOSED`,
  `SERVER_CLOSED`).
- Events are personal data, like the log.
