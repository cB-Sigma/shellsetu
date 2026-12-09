# External policy (AuthZEN / OPA)

Keep your access rules in a policy engine you already run, and have the relay ask it. ShellSetu speaks
[AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html)'s Access Evaluation API and
[Open Policy Agent](https://www.openpolicyagent.org/)'s Data API. The point is asked after the relay's own rules have
allowed a request, so it can only take access away: anything but an explicit yes is a refusal.

| The relay asks before | Who | Action | Resource |
| --- | --- | --- | --- |
| issuing an access token (WAG, ID-JAG) | an agent, a person via a client | `issue_token` | `mcp_resource`: the token's resource |
| starting a session | an agent, a person, a person via a client | `connect` | `target`: the server, or a personal connection's address |
| signing a certificate | an agent, a person, a person via a client | `issue_certificate` | `certificate_issuer`: `vault`, `openbao`, `step-ca`, `local` or `wag-gateway` |

The server list, AI suggestions and the keychain are not asked about. In gateway mode the relay issues no tokens: the
gateway's own policy covers those, and the relay asks about sessions and certificates.

## Set it up

```sh
POLICY_DECISION_POINT=authzen:https://pdp.example.com
POLICY_SUBJECT_KEY=file:/run/secrets/policy-subject-key   # openssl rand -hex 32; owner-only
POLICY_TOKEN_FILE=/run/secrets/policy-token               # optional bearer token for the point
```

or, for OPA, `POLICY_DECISION_POINT=opa:https://opa.example.com/v1/data/shellsetu/allow` (a boolean rule). It needs
sign-in.

!!! danger "It fails closed"
    Once `POLICY_DECISION_POINT` is set, a policy setting that cannot be used is logged as an ERROR and everything the
    point gates is refused (503) until it is fixed: the relay never runs without the point it was told to ask.

## What the point sees

```json
{
  "subject": {"type": "user", "id": "hmac:e3e30b4d50224a4ba14084607085d072402144212a122eb4501daddd6bbe0ee3"},
  "action": {"name": "connect"},
  "resource": {"type": "target", "id": "web-1"},
  "context": {"port": 22, "time": "2026-12-09T10:00:00Z"}
}
```

AuthZEN gets it as the request body and answers `{"decision": true}`; OPA gets it as `input` and answers
`{"result": true}`. Agents are sent as `wag:<name>`. People are sent as `hmac:` and the hex HMAC-SHA256 of their
relay user ID under `POLICY_SUBJECT_KEY`, which rule authors compute the same way:

```sh
printf 'hmac:%s\n' "$(printf '%s' 'ada@example.com' | openssl dgst -sha256 -hmac "$(cat /run/secrets/policy-subject-key)" | sed 's/^.*= //')"
```

The key is the file's bytes (less one trailing line end), and IDs are case-sensitive, like the relay's user IDs. A
personal connection is asked about by the address the relay dials (`addr:192.0.2.10`, whatever spelling was typed),
and every session with the port it is dialled on (`context.port`).

`POLICY_SUBJECT=plain` sends the user ID itself, but never an e-mail address unless `POLICY_SUBJECT_EMAILS=on`. The
point is never sent a token, a grant or a key.

## Answers

- **Yes** (`true`, exactly): the request goes ahead. Remembered for up to `POLICY_CACHE_TTL` (60 s by default).
- **No**, an undefined OPA result, or anything not a boolean: 403 `policy_denied`, or `invalid_grant` at the token
  endpoint.
- **No answer** (timeout, another status, a redirect, over 64 KiB, malformed): 503 `policy_unavailable`, or
  `temporarily_unavailable` at the token endpoint.

A refused grant is never spent: the point is asked before its `jti` is recorded.

Rules must cover personal connections too: they are asked about as `addr:<address>`, so a rule that names only
server IDs lets a person reach the same server by its address. Deny `context.personal` for the subjects it should not
cover, or match the address and `context.port`.

With Vault or OpenBao the page can sign with Vault directly, so `issue_certificate` is advisory there unless Vault's
signing path is reachable only from the relay; `connect` is the gate every session through the relay passes. Each decision is one
`policy decision` log line ([LOGS.md](../LOGS.md)) with the `X-Request-ID` the point was sent.

The full guide, with a Rego example, how the same point can stand behind your access service, and troubleshooting:
[External policy (AuthZEN / OPA)](../GUIDE.md#external-policy-authzen--opa).
