# The relay's log lines

The relay writes one JSON object per line to standard output (`internal/logging`, `log/slog`'s JSON handler).
Every line has `time` (RFC 3339 with nanoseconds), `level` (`DEBUG`, `INFO`, `WARN`, `ERROR`) and `msg`; the fields
below come after them. `LOG_LEVEL` (default `info`) drops the levels under it.

```json
{"time":"2026-12-04T09:58:03.511Z","level":"INFO","msg":"relay opened","target":"web-1","sessions":3,"user":"ada@example.com","client":"192.0.2.77","cert_serial":"4242","cert_fingerprint":"SHA256:mVPwvezndPv/ARoIadVY98vAC0g+P/5633yTC4d/wXE","cert_verified":true}
```

**This list is a contract.** Alert on these messages and fields: they keep their names and meanings. Each message
below (its `msg`, its level and its fields) is checked against the code by `internal/logcontract`: a test fails when
a message or a field documented here changes, or when the code logs a fixed message at `INFO` or above that is not
documented here. New fields may be added to a line; a field is never renamed or given another type without the
document changing with it.

**What appears depends on what is configured.** The relay runs standalone, with `SSH_TARGETS` and no other system:
then the session, request, startup and configuration lines are all there is, and with the webhook
([WEBHOOKS.md](WEBHOOKS.md)) they are the audit trail. The lines under "The access service" appear only with
`ACCESS_API_URL`, those under "The mesh (NetBird, Tailscale)" only with `NETBIRD_API_URL` or
`TAILSCALE_LOCALAPI_SOCKET`, those under "Certificates" only where the relay signs certificates (Vault, OpenBao, step-ca
or its own CA key, all optional), those under "Sign-in" only with `OIDC_ISSUER`, and those under "AI suggestions" only
with `AI_PROVIDER`.

How to read the tables:

- **Type** is the JSON type: `string`, `integer`, `boolean`, `list` (an array of strings) or `any`.
- **Personal data**: `yes` names or locates a person (GDPR, India's DPDP Act); `indirectly` identifies a person
  through another record (a certificate serial through the issuer's record of whom it was issued to); `no` does not.
  How long the log is kept and who may read it is the operator's job (GUIDE.md, "Privacy").
- A field is present only when there is something to say: a field marked *(sign-in)* only with sign-in, one marked
  *(personal)* only for a personal connection, and so on.
- `client` follows `LOG_CLIENT_ADDRESS`: the address (`full`, the default), its network (`truncated`:
  `192.0.2.0/24`, `2001:db8:5::/48`), or left out (`off`). It never changes what the access service is told.

## Sessions

### `relay opened`

INFO. A session's server answered on its port and both sides showed that they speak SSH (the SSH gate, GUIDE.md "The
relay carries only SSH"), and the access service, where there is one, recorded it: bytes are about to be carried. A
server that closed the connection after a valid identification line, before its first packet, is logged so too,
followed at once by `relay closed` (its bytes are not passed on). Pairs with `relay closed`. With an access service the line names the session it holds and no
person; without one (and for a personal connection) the line is the only record, so it names the person.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no; a personal connection's address may be a person's own machine | the server's name; for a personal connection its address, with `:port` (`[address]:port` for IPv6) when the port is not 22 |
| `port` | integer | no | the port dialled, present only when it is not 22 (absent: port 22) |
| `sessions` | integer | no | sessions open on this relay process now, this one included |
| `session` | string | indirectly | the session's ID (a UUID): the access service's, or the relay's own for a personal connection. Absent for a session without either |
| `personal` | boolean | no | `true` for a personal connection (an address the person typed); absent otherwise |
| `user` | string | yes | *(sign-in, no access service or personal)* the signed-in person (the user claim) |
| `via_client` | string | no | *(as `user`, a person acting through a client: ID-JAG)* the client's ID; `user` is the person the configuration links |
| `client` | string | yes | *(as `user`, and `LOG_CLIENT_ADDRESS` not `off`)* where the browser connected from |
| `cert_serial` | string | indirectly | *(as `user`, and the page logs in with a certificate)* the serial of the OpenSSH user certificate the page said it logs in with, canonical decimal: what sshd logs as `(serial N)` |
| `cert_fingerprint` | string | indirectly | as `cert_serial`: the certificate's key fingerprint, `SHA256:…`, as sshd logs it |
| `cert_verified` | boolean | no | `true` when this relay issued that certificate to the same person; absent otherwise (unknown, not forged) |
| `client_kind` | string | no | `browser`, `cli` or `agent`: what the client said it is (a claim, never a check; `browser` when it said nothing) |
| `credential_kind` | string | no | *(sign-in)* `agent` when the token is the agent app's (`OIDC_AGENT_CLIENT_ID`), whatever the client said; `person` otherwise (GUIDE.md, "Agents") |
| `subject` | string | yes | *(agent sessions, when the token names a stable ID)* the person's stable ID at the issuer: `oid` at Entra ID, `sub` elsewhere. Agent limits are kept per this ID, not per the sign-in address, which an administrator can change |
| `dial_address` | string | no | *(agents with `AGENT_ALLOWED_NETWORKS` set, and listed servers on a port of the person's choosing)* the address the relay dialled: one of those resolved at ticket time (for an agent inside the agent networks; on a chosen port, none never dialled there: GUIDE.md, "A listed server on a port of your choosing") |

### `relay closed`

INFO. A session ended, for whatever reason.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no; as above | the server's name; for a personal connection its address (with its port, as above) |
| `port` | integer | no | the port dialled, present only when it is not 22, as in `relay opened` |
| `duration_ms` | integer | no | how long the session lasted, from the WebSocket opening |
| `bytes_to_server` | integer | no | bytes carried from the browser to the server (encrypted SSH) |
| `bytes_to_browser` | integer | no | bytes carried from the server to the browser |
| `browser_silent` | boolean | no | `true` when the relay dropped the session because the browser stopped answering pings (close code 4003) |
| `personal` | boolean | no | *(personal)* `true` |
| `session` | string | indirectly | *(personal)* the relay's own session ID, as in `relay opened` |
| `user` | string | yes | *(personal, sign-in)* the signed-in person |
| `client` | string | yes | *(personal, sign-in, `LOG_CLIENT_ADDRESS` not `off`)* where the browser connected from |
| `credential_kind` | string | no | *(agent sessions)* `agent` or `person`, as in `relay opened` |
| `subject` | string | yes | *(agent sessions, when the token names a stable ID)* as in `relay opened`: the person's stable ID at the issuer: `oid` at Entra ID, `sub` elsewhere. Agent limits are kept per this ID, not per the sign-in address, which an administrator can change |
| `agent_max_session` | boolean | no | *(agent sessions)* `true` when the relay ended it at `AGENT_MAX_SESSION` (close code 4006) |

### `relay refused`

INFO. A request to the relay was not carried: another site's page or a wrong host name (`reason=origin`), no valid
ticket (`ticket`, also a ticket redeemed with another `?port=` than it was issued for), a personal address outside the rules (`address`), one that is a listed server (`listed`; also a listed server
opened on a port of the person's choosing that is another known server's host and port), a server the person may not
see (`listed_hidden`: the mesh hides it from their host list, or it is an `SSH_TARGETS` entry the access service does
not list), whether it was asked for by its ID (answered as an ID nobody lists), typed as an address or reached by a
chosen port (answered as any server they may not reach), a chosen port on a host
the relay never dials on one (`port_not_allowed`: loopback, link-local, multicast, its own address), more
personal connections, or listed servers on a port of the person's choosing (GUIDE.md, "A listed server on a port of
your choosing"), asked for than `personal_limit` allows (30 a minute per person, or without sign-in per client
network, an IPv4 address or IPv6 /64, counting WebSockets only), a broken WebSocket handshake (no `reason`, with `err`), or a session the SSH gate closed after dialling
(GUIDE.md, "The relay carries only SSH"):

- `not_ssh_server`, close code 4007: what the server's port sent is positively not SSH (an identification line of
  another version or shape, a line too long or too many lines before it, a NUL, an HTTP status line, or a first packet
  that is no KEXINIT). Nothing but the client's identification line reached it, and nothing it sent reached the
  browser. Many such lines from one person: someone is trying ports;
- `ssh_timeout`, close code 4009: nothing decisive came within 20 seconds (a silent port, a client that sent no
  identification line, or a server that sends its KEXINIT only after the client's, which the relay holds back until
  the server's has come: such a server cannot be reached through the relay; the common ones send theirs at once);
- `server_closed`, close code 4002: the server closed the connection (or reset it) before a valid identification
  line, as an sshd at `MaxStartups` does; reported to the access service as `SERVER_CLOSED`, with no session events;
- `not_ssh_client`, close code 4008: the client's first bytes cannot be an SSH identification line; nothing reached
  the server;
- `ended`: the browser left, or the session was cut, before the gate decided.

A server that closes the connection after a valid identification line is not a refusal: that session is logged as
`relay opened` and `relay closed`, as one the server ended (4002). The request line follows with
the status (`101` for the gate's refusals, which come after the WebSocket opened).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `reason` | string | no | `origin`, `ticket`, `address`, `listed`, `listed_hidden`, `port_not_allowed`, `personal_limit`, `not_ssh_server`, `ssh_timeout`, `server_closed`, `not_ssh_client` or `ended` |
| `target` | string | no; a personal address may be a person's own machine | the server's name, or the personal address asked for |
| `port` | integer | no | *(the gate's refusals, and `listed`, `listed_hidden` or `port_not_allowed` for a chosen port)* the port dialled or asked for, present only when it is not 22 |
| `client_line_bytes` | integer | no | *(the gate's refusals)* how many bytes of the client's identification line reached the server: the only bytes that ever reach a port before it has shown that it speaks SSH; 0 when none did |
| `err` | string | no | the handshake's error |
| `user` | string | yes | *(personal addresses, chosen ports, `personal_limit` and the SSH gate's refusals, sign-in)* who asked |
| `client` | string | yes | *(as `user`, `LOG_CLIENT_ADDRESS` not `off`)* where the browser connected from |

### `relay target unreachable`

WARN. The server's SSH port could not be reached (the page sees close code 4001, whose message names the port). Many
in a row for one target: the server or the network to it is down.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no | the server's name or personal address |
| `port` | integer | no | the port dialled, present only when it is not 22 |
| `err` | string | no | the dial error |

## Agents

These lines appear only with `AGENT_ACCESS=on` (GUIDE.md, "Agents"), or for a request that says it is an agent's.

### `agent refused`

INFO. The relay's agent policy refused a ticket, a WebSocket or a certificate for an agent (the client said
`clientKind: "agent"`, or its token is the agent app's). The answer carries the same code.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `reason` | string | no | `agent_access_off` (403), `agent_target_not_allowed` (403: not in `AGENT_TARGETS`), `agent_network_not_allowed` (403: outside `AGENT_ALLOWED_NETWORKS`), `agent_limit` (429: sessions at once, tickets or certificates per minute), `agent_access_policy_required` (403: an access service is configured and `AGENT_REQUIRE_ACCESS_POLICY` is on, or, for an agent of the relay's (WAG), configured at all), `agent_certificates_off` (403: no certificate is signed for an agent, or, with WAG's agents' path, none for an agent of the agent app), `agent_not_allowed` (403: an agent of the relay's asked for something only a person may have, such as the AI suggestions), `via_client_not_allowed` (403: a person acting through a client asked for what needs the person themselves: a personal connection, the AI suggestions, or anything where the mesh checks their device) or `client_certificates_off` (403: no certificate path for people acting through a client) |
| `subject` | string | yes | *(when the token names one)* the person's stable ID at the issuer (`oid` at Entra ID, `sub` elsewhere), which the limits are kept per |
| `user` | string | yes | who asked |
| `via_client` | string | no | *(a person acting through a client: ID-JAG)* the client's ID |
| `client` | string | yes | *(`LOG_CLIENT_ADDRESS` not `off`)* where they connected from |

### `agent addresses dropped`

INFO. With `AGENT_ALLOWED_NETWORKS` set, a listed server's host for an agent resolved (once, at ticket time) to
addresses outside the agent networks, or ones the relay never dials: they are never dialled. When none is left the
ticket is refused (`agent refused`, `agent_network_not_allowed`).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no | the server's name |
| `dropped_addresses` | list | no | the addresses dropped |
| `kept` | integer | no | how many addresses are kept, the only ones the session dials |

### `agent target unresolved`

WARN. With `AGENT_ALLOWED_NETWORKS` set, a listed server's host name for an agent did not resolve within 5 seconds,
or to no address (502 `target_unresolved`).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no | the server's name |
| `err` | string | no | why |

### `chosen port target unresolved`

WARN. A listed server opened on a port of the person's choosing is named by a host name that did not resolve within
5 seconds, or to no address (502 `target_unresolved`): the addresses a chosen port may reach are checked, and the
session pinned to them, when the ticket (or, without sign-in, the WebSocket) is asked for.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no | the server's name |
| `err` | string | no | why |

### `chosen port known server unresolved`

WARN. For a listed server opened on a port of the person's choosing, a known server on that port (GUIDE.md, "A listed
server on a port of your choosing") is named by a host name that could not be resolved within 5 seconds (10 for all
of them) for a reason that may pass (a timeout, SERVFAIL for either address family, including one hidden behind the
other family's "no data", which a second lookup per family finds; a name that does not exist, or has no address of
one family, in DNS or the hosts file, is no reason). It might be the same host, so the port
is refused for now: 503 `access_unavailable`. Nothing about the person is logged.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `server_id` | string | no | the ID of the known server whose name could not be resolved |
| `err` | string | no | why |

### `agent access is on`

INFO, at startup, with `AGENT_ACCESS=on` and usable agent settings.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `targets` | integer | no | how many `AGENT_TARGETS` entries |
| `networks` | integer | no | how many `AGENT_ALLOWED_NETWORKS` entries |
| `max_session` | string | no | `AGENT_MAX_SESSION` |
| `max_per_person` | integer | no | `AGENT_MAX_SESSIONS_PER_PERSON` |
| `max_sessions` | integer | no | `AGENT_MAX_SESSIONS` |
| `agent_app` | boolean | no | `true` with `OIDC_AGENT_CLIENT_ID`: an agent's credential binds the policy; `false`: only clients that say so get it |
| `require_access_policy` | boolean | no | `AGENT_REQUIRE_ACCESS_POLICY` |

### `agents log in as the person: no certificate issuer path for agents, so an agent uses the person's own key and is that person on the server`

WARN, at startup, with agent access on: the relay controls which servers agents reach and for how long, not what
they are on the server (GUIDE.md, "Agents").

### `agent access binds cooperative clients only: without OIDC_AGENT_CLIENT_ID an agent is known by its client's word, and a client that says cli escapes the agent policy`

WARN, at startup, with agent access on and no agent app: only clients that say `clientKind: "agent"` (`shellsetu
mcp`) are held to the agent policy; a person's own script can say `cli`. Set `OIDC_AGENT_CLIENT_ID` to bind agents by
their credential.

## AI agents with WAG

These lines appear only with `WAG_ACCESS=on` (GUIDE.md, "AI agents with WAG"). Neither a grant nor an access token is
ever logged.

### `WAG access is on: agents may exchange a Workload Authorization Grant for an access token`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | the relay's issuer identifier, `https://PUBLIC_HOST` |
| `token_endpoint` | string | no | where agents exchange grants |
| `registrations` | string | no | the trusted issuers' registration ids from `WAG_CONFIG`, comma-separated |
| `token_lifetime` | string | no | `WAG_TOKEN_LIFETIME` |
| `token_requests_per_minute` | integer | no | `WAG_TOKEN_REQUESTS_PER_MINUTE` |
| `replay` | string | no | where used grants are remembered: `memory` or `redis` (never the URL) |
| `signing_key_source` | string | no | `RELAY_SIGNING_KEY`'s source: `file`, `awskms`, `gcpkms` or `azurekv` |
| `relay_resources` | string | no | `WAG_RELAY_RESOURCES`, comma-separated: the resources whose tokens the agent API takes (empty: none) |

### `agents' certificates are signed on an agents' path`

INFO, at startup, with WAG (or gateway mode) and certificates on: each agent of `WAG_CONFIG` (or `WAG_GATEWAY_CONFIG`) has its certificates signed for its own
principal only, by Vault's or OpenBao's agent role (`WAG_VAULT_*`), step-ca with a login token of the relay's, or the
relay's own CA.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `vault`, `openbao`, `step-ca`, `local`, or `wag-gateway` (`WAG_GATEWAY_SSH_SIGN`) |
| `agents` | integer | no | how many agents `WAG_CONFIG` (or, in gateway mode, `WAG_GATEWAY_CONFIG`) maps |

### `WAG access is off: its authorization server cannot be built`

WARN, at startup: the settings were read but the authorization server could not be made from them. Grants are
refused (the token endpoint does not exist).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `cause` | string | no | why |

### `the relay's signing key is ready`

INFO, once a key service has answered with the public half of `RELAY_SIGNING_KEY` (never for a key file, which is
ready at startup).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `key_source` | string | no | `awskms`, `gcpkms` or `azurekv` |
| `key` | string | no | the key's reference |
| `kid` | string | no | the key's RFC 7638 thumbprint, the `kid` of the relay's access tokens |

### `the relay's signing key cannot be read yet; WAG tokens wait for it`

WARN, every 30 seconds until the key service answers. Until then the token endpoint answers 503
`temporarily_unavailable`.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `key_source` | string | no | `awskms`, `gcpkms` or `azurekv` |
| `key` | string | no | the key's reference |
| `cause` | string | no | what the key service answered |

### `the relay's signing key is not a P-256 (ES256) key; WAG tokens are refused until it is`

WARN: the key service's key is of another type or curve.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `key_source` | string | no | `awskms`, `gcpkms` or `azurekv` |
| `key` | string | no | the key's reference |

### `WAG accepted`

INFO. A grant was checked (signature, `typ`, audience, lifetime, tenant pin, policy, single use) and exchanged for an
access token.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `registration` | string | no | the `WAG_CONFIG` registration the grant matched |
| `agent` | string | no | the agent: its issuer, pinned tenant and subject, never the subject alone |
| `agent_name` | string | no | the `WAG_CONFIG` agent the grant maps to; its access token's subject is `wag:<agent_name>` |
| `workspace` | string | no | the grant's `workspace` claim, when it has one |
| `agent_id` | string | no | the grant's `agent_id` claim, when it has one |
| `platform` | string | no | the grant's `platform` claim, e.g. `managed_agents` |
| `jti` | string | no | the grant's identifier, now used |
| `scope` | string | no | the scopes granted, space-separated |
| `resource` | string | no | the resource the access token is for (its audience) |
| `expires_in` | integer | no | the access token's life in seconds |

### `WAG refused`

INFO. A grant, or a token request, was refused; the answer carries the same OAuth error. Requests refused for too
many in a minute (429) are not logged.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `error` | string | no | the OAuth error: `invalid_grant`, `invalid_target`, `invalid_scope`, `invalid_request`, `unsupported_grant_type`, `temporarily_unavailable` or `server_error` |
| `reason` | string | no | oauth-wag's refusal code, e.g. `typ_invalid`, `issuer_unknown`, `tenant_unknown`, `expired`, `replay`, `agent_not_allowed`, `resource_not_allowed`, `agent_not_mapped` (a good grant that matches no agent of `WAG_CONFIG`, or several: the administrator must map it); `policy_denied` and `policy_unavailable` when the external policy said no or could not be asked (the grant is not spent); `request_invalid` for a request refused before its grant was looked at (not a form, a query string, a parameter repeated or missing, another grant type, a grant too large); `internal` when it is none of them |
| `actor` | string | no | who must act to fix it: `platform` (the agent's), `administrator` (this relay's), or empty |
| `cause` | string | no | detail for the operator; never the grant |
| `registration` | string | no | *(`agent_not_mapped` only)* the registration whose grant it was |
| `agent_id` | string | no | *(`agent_not_mapped` only)* the grant's `agent_id`: what an entry of `agents` matches |
| `sub` | string | no | *(`agent_not_mapped` only)* the grant's subject |
| `workspace` | string | no | *(`agent_not_mapped` only)* the grant's workspace, when it names one |
| `tenant` | string | no | *(`agent_not_mapped` only)* the grant's tenant (the platform's customer) |
| `agent_name` | string | no | *(`policy_denied` and `policy_unavailable` only)* the agent of the relay's the grant maps to |

### `a WAG was accepted but no access token could be signed`

ERROR. The grant was good, but the relay's signing key did not sign; the agent is told 503
`temporarily_unavailable` and may try again with a new grant.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `registration` | string | no | the registration the grant matched |
| `cause` | string | no | why the signature failed |

## People acting through a client (ID-JAG)

With `IDJAG_CONFIG` ([Agents acting for a person (ID-JAG)](GUIDE.md#agents-acting-for-a-person-id-jag)) a client
exchanges an identity assertion of a person's (an ID-JAG) at the token endpoint for an access token for that person
via the client. The relay's lines for that person carry `via_client` (see `relay opened`, `agent refused`,
`certificate issued`).

### `ID-JAG is on: clients may exchange an identity assertion for an access token for its person`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `registrations` | string | no | the identity providers' registrations, comma-separated |
| `resources` | string | no | the resources the access tokens may be for |
| `clients` | integer | no | how many clients are configured |
| `links` | integer | no | how many links make a provider's user one of the relay's people |
| `cimd` | boolean | no | whether clients identified by a URL (Client ID Metadata Documents) are taken |

### `ID-JAG is off: it cannot be built (WAG is not affected)`

WARN, at startup. `IDJAG_CONFIG` passed its checks but oauth-wag refused to build from it; WAG works on.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `cause` | string | no | why |

### `ID-JAG accepted`

INFO. A client authenticated, its ID-JAG was checked (signature, `typ`, audience, lifetime, client, tenant, single
use) and linked to a person, and an access token was issued for the person via the client.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `registration` | string | no | the `IDJAG_CONFIG` registration the grant matched |
| `user` | string | yes | the person the link names: the access token's subject |
| `client_id` | string | no | the client acting for them |
| `idjag_user` | string | yes | the provider's user: its issuer, tenant and subject |
| `jti` | string | no | the grant's identifier, now used |
| `scope` | string | no | the scopes granted, space-separated |
| `resource` | string | no | the resource the access token is for (its audience) |
| `expires_in` | integer | no | the access token's life in seconds |

### `ID-JAG refused`

INFO. A token request with an ID-JAG was refused; the answer carries the same OAuth error. Never a secret, a client
assertion or a grant.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `error` | string | no | the OAuth error: `invalid_client` (401), `invalid_grant`, `invalid_target`, `invalid_scope`, `invalid_request`, `temporarily_unavailable` or `server_error` |
| `reason` | string | no | the refusal code: one of the ID-JAG troubleshooting table's (GUIDE.md), e.g. `client_auth_required`, `client_secret_invalid`, `client_assertion_replay`, `user_unknown`, `idjag_off`, `policy_denied`, `policy_unavailable` |
| `actor` | string | no | who must act to fix it: `client`, `platform` (the client's or the identity provider's side), `administrator` (this relay's), or empty |
| `client_id` | string | no | the client the request named (Basic user or `client_id`), not yet authenticated when refused for that |
| `cause` | string | no | detail for the operator: what the client is not told (every client authentication failure answers `client authentication failed`) |

### `certificates of people acting through a client are signed on a path of their own`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `vault`, `openbao`, `step-ca`, `local`, or `wag-gateway` (`WAG_GATEWAY_SSH_SIGN`) |
| `principals` | string | no | the principals the relay's login token names (Vault, OpenBao, step-ca); empty with `local`, whose person policy decides |
| `audience` | string | no | `IDJAG_ISSUER_AUDIENCE`: the login token's audience, which picks the role (Vault, OpenBao) or the provisioner (step-ca); empty with `local` |

### `certificates of people acting through a client are off: the person policy names no principals`

WARN, at startup. With Vault, OpenBao or step-ca the relay names the person policy's principals in its login token,
and `VAULT_SSH_PRINCIPALS` or `STEP_CA_PRINCIPALS` names none: people acting through a client get no certificate.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `setting` | string | no | the setting to set |

## WAG through wag-gateway

In gateway mode (`WAG_ACCESS=gateway`, [WAG through wag-gateway](GUIDE.md#wag-through-wag-gateway)) the relay takes a
wag-gateway's access tokens and issues none. The gateway's agents and people appear in the relay's other lines as
the relay's own (`user=wag:<name>`, `user=… via_client=…`).

### `WAG through the gateway is on: the relay takes the gateway's access tokens and issues none`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `gateway_issuer` | string | no | `WAG_GATEWAY_ISSUER` |
| `jwks_url` | string | no | `WAG_GATEWAY_JWKS_URL` |
| `audiences` | string | no | `WAG_GATEWAY_AUDIENCE`, comma-separated |
| `agents` | integer | no | the agents `WAG_GATEWAY_CONFIG` maps |
| `people` | integer | no | the gateway users it links to people of the relay's |
| `login_key_source` | string | no | `WAG_GATEWAY_LOGIN_KEY`'s source (`file`, `awskms`, …); empty without one |
| `ssh_sign` | boolean | no | `WAG_GATEWAY_SSH_SIGN`: the gateway signs the certificates |

### `WAG through the gateway is off: it cannot be built`

WARN, at startup. The settings passed their checks but the login key could not be used.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `cause` | string | no | why |

### `gateway token refused`

INFO (DEBUG for a token that is not the gateway's at all: malformed, of a key the gateway does not have, or whose
signature fails). A token of the gateway's the relay does not take; the request is answered 401 `sign_in_required`.
A token the relay cannot check now because the gateway's keys cannot be read (`keys_unavailable`, answered 503) has
no line of its own: `the gateway's keys cannot be read` is logged instead, once per failed fetch, at most every 5 s.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `reason` | string | no | `malformed`, `key_unknown`, `signature_invalid`, `claims_invalid` (a claim the relay does not know, of another type, or missing), `audience_not_taken`, `expired`, `shape_unknown` (neither an agent's with a prefixed subject nor a person's via a client), `agent_not_mapped` (no entry of `agents`, or several), `person_not_linked` |
| `detail` | string | no | what exactly |
| `sub` | string | yes | the token's subject, when its signature held |
| `client_id` | string | no | the token's client, when its signature held |

### `the gateway's keys cannot be read`

WARN. A fetch of `WAG_GATEWAY_JWKS_URL` failed (a redirect, which is never followed, included). Keys the relay holds
keep working until they are 10 minutes old, never longer; until the key set is read again, a token the relay cannot
check (a key it does not hold, or keys past that age) is answered 503 `temporarily_unavailable` with `Retry-After: 1`,
and the key set is asked for again 5 s later at the earliest.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `cause` | string | no | why |

### `the gateway publishes the relay's login key: login tokens are no longer signed`

ERROR. A key set fetched from the gateway holds the relay's `WAG_GATEWAY_LOGIN_KEY` (the same public key, or its key
ID). From then on, until the relay restarts, it signs no login token and serves no key set: certificates from Vault,
OpenBao or step-ca stop. Give the relay a login key of its own.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `kid` | string | no | the login key's ID |

## External policy (AuthZEN / OPA)

With `POLICY_DECISION_POINT` set ([External policy (AuthZEN / OPA)](GUIDE.md#external-policy-authzen--opa)) the relay
asks a policy decision point before it issues an access token (WAG, ID-JAG), starts a session (a ticket) or signs a
certificate, after its own rules have allowed it. One line per decision; a refusal also shows in the answer
(`policy_denied`, `policy_unavailable`) and, at the token endpoint, in `WAG refused` or `ID-JAG refused`.

### `the external policy is on: it is asked before tokens, sessions and certificates`

INFO, at startup. Never the token or the subject key.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `protocol` | string | no | `authzen` or `opa` |
| `url` | string | no | where decisions are asked for: the AuthZEN evaluation endpoint, or OPA's `/v1/data/<path>` |
| `timeout` | string | no | `POLICY_TIMEOUT` |
| `cache_ttl` | string | no | `POLICY_CACHE_TTL` (`0s`: no yes is remembered) |
| `subjects` | string | no | `hmac` (people are named by an HMAC of their user ID) or `plain` (`POLICY_SUBJECT=plain`) |
| `plain_emails` | boolean | no | `POLICY_SUBJECT_EMAILS=on`: a plain user ID that reads as an e-mail address is sent too |
| `authenticated` | boolean | no | a bearer token is sent (`POLICY_TOKEN_FILE`) |

### `the external policy is misconfigured: every token, session and certificate is refused until the settings are fixed`

ERROR, at startup. `POLICY_DECISION_POINT` is set but a `POLICY_*` setting cannot be used (each problem is a warning
of its own, ending `the external policy refuses every token, session and certificate until it is fixed`). The policy
fails closed: every decision is `reason=misconfigured`, answered 503.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `protocol` | string | no | `authzen` or `opa`, when it could be read |
| `problems` | integer | no | how many settings cannot be used |

### `policy decision`

INFO for a refusal; DEBUG for a yes (asked or remembered). The relay's question and the point's answer, in short. A
refusal answers 403 `policy_denied` (a no, an undefined result, not a boolean, or a plain subject that reads as an
e-mail address), and no answer 503 `policy_unavailable`; at the token endpoint, 400 `invalid_grant` and 503
`temporarily_unavailable`, the grant unspent either way. The point is asked before the replay check, so a grant
presented again after it was spent may write a `policy decision` line before its `WAG refused` or `ID-JAG refused`
line with `reason=replay`.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `subject_type` | string | no | `agent`, `user` or `user_via_client` |
| `subject` | string | yes | the subject ID as sent: `wag:<name>` for an agent; for a person `hmac:<hex>` (pseudonymous: whoever holds the key can tell who it is), or their user ID with `POLICY_SUBJECT=plain`; empty when a plain ID that reads as an e-mail address was not sent |
| `action` | string | no | `issue_token`, `connect` or `issue_certificate` |
| `resource_type` | string | no | `mcp_resource`, `target` or `certificate_issuer` |
| `resource` | string | yes | the resource's ID: the token's resource, the server's ID, a personal connection's address as the relay dials it (`addr:192.0.2.10`, `addr:[2001:db8::1]:2222`: an address the person typed), or the issuer's name |
| `outcome` | string | no | `allow`, `deny` or `error` |
| `reason` | string | no | `allowed`, `cached` (a yes remembered); `denied`, `undefined` (OPA: no rule gave a result), `not_boolean`, `subject_email` (deny); `timeout`, `unreachable`, `status` (not exactly 200), `redirect` (never followed), `oversize` (over 64 KiB), `malformed` (not one JSON object, no `decision`, `decision` or `result` named twice, or another `X-Request-ID` echoed), `busy` (64 questions already being asked, or 4 about this subject: not asked), `misconfigured` (the settings cannot be used: not asked) (error) |
| `duration_ms` | integer | no | how long the decision took |
| `request_id` | string | no | the `X-Request-ID` sent, to find the decision in the point's own log (the same for identical questions asked at once, which are asked once); empty for a remembered yes, a subject not sent, `busy` or `misconfigured` |

## The remote MCP service

`shellsetu mcp serve --http` ([The remote MCP service](GUIDE.md#the-remote-mcp-service)) writes JSON lines on standard
error, with the same `time`, `level` and `msg` as the relay's.

### `remote MCP service serving`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `listen` | string | no | the address it listens on |
| `resource` | string | no | its resource (`--resource`) |
| `authorization_server` | string | no | the relay's issuer identifier its tokens must name |
| `relay` | string | no | where it reaches the relay |
| `tls` | boolean | no | whether it serves TLS itself |

### `mcp tool call`

INFO. One per tool call of an agent's, when it has ended. Never what the call carried or returned (no command,
output, path or file content) and never a token, key or certificate.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `agent` | string | no | the agent, `wag:<name>`; absent for a person acting through a client |
| `user` | string | yes | *(a person acting through a client: ID-JAG)* the person |
| `via_client` | string | no | *(as `user`)* the client's ID |
| `tool` | string | no | `list_servers`, `run_command`, `read_file` or `write_file`; `unknown` for any other name a client sent |
| `target` | string | no | the server the call named (empty for `list_servers`), at most 256 bytes |
| `outcome` | string | no | `ok`, `failed` (the tool answered with an error: refused by the relay or the server, a timeout), `refused` (more calls at once in the session than `--max-concurrent-calls`) or `error` (the call itself failed) |
| `duration_ms` | integer | no | how long it took |

### `mcp session refused`

INFO. A new MCP session over a limit: 429.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `agent` | string | no | the agent, `wag:<name>`; absent for a person acting through a client |
| `user` | string | yes | *(a person acting through a client: ID-JAG)* the person |
| `via_client` | string | no | *(as `user`)* the client's ID; a person's sessions are counted per client |
| `reason` | string | no | `max_sessions` or `max_sessions_per_agent` |

### `the relay's keys cannot be read`

WARN. A fetch of the relay's metadata or key set failed, or the metadata names another issuer than
`--authorization-server`. Keys the service already holds keep working until they are 10 minutes old, never longer
(with or without `--gateway`); then, and for a token of a key it does not hold, it answers 503 with `Retry-After` (not
401, so the agent keeps its token), and the relay is asked again 5 s later at the earliest, by the next such request. Alert when it repeats: agents whose keys the service has not seen cannot work.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `cause` | string | no | why |

## The access service

### `access service unreachable`

WARN. The access service could not be asked (host list or a ticket): the page is told to try again, and nothing is
opened. Alert on it: while it lasts nobody can open a listed server.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `err` | string | no | why: the network error or the unexpected answer (a `401` to a static token says so) |

### `access refused`

INFO. The access service said no to a person on a device (host list or ticket).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `reason` | string | no | the service's refusal code, e.g. `DEVICE_UNKNOWN`, `IDENTITY_MISMATCH`, `NOT_REACHABLE` |

### `relay session refused by the access service`

INFO. The access service refused to record a session after the server answered (close code 4004).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no | the server's name |
| `reason` | string | no | the service's refusal code |

### `relay session not recorded`

WARN. The access service could not be asked to record a session (close code 4005).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no | the server's name |
| `err` | string | no | why |

### `relay heartbeat failed`

WARN. A heartbeat to the access service went unanswered. After 2 minutes of these the relay ends its recorded
sessions (`relay sessions ended: the access service has not answered`).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `err` | string | no | why |
| `open` | integer | no | sessions the relay holds open |
| `unreported` | integer | no | ended sessions not yet reported |

### `relay sessions ended: the access service has not answered`

WARN. No heartbeat was answered for 2 minutes: the relay closed its recorded sessions (code 4005).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `sessions` | integer | no | how many were closed |

### `relay sessions cut by the access service`

INFO. A heartbeat's answer listed sessions to end (code 4004).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `sessions` | integer | no | how many were closed |

### `relay sessions not closed before stopping`

WARN, on SIGTERM. The relay ended every session it carries and waited for them within `SHUTDOWN_TIMEOUT_S`; these
had not finished, so their `relay closed` line and `session.closed` event are missing. A session still connecting to its
server when the relay stops is not counted: it has logged and emitted nothing yet, and is ended as soon as it would
start.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `sessions` | integer | no | how many sessions had not finished |

### `relay could not report its sessions before stopping`

WARN. At shutdown the last heartbeat went unanswered; the access service ends those sessions itself after 2 minutes.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `err` | string | no | why |
| `unreported` | integer | no | ended sessions the service was not told about |

### `the access service lists a server under an ID that starts with addr:; left out`

WARN. The access service's host list has an ID the relay keeps for personal connections; that server is not offered.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no | the server's name |

### `the access service lists a server on a port that is not 1 to 65535; left out`

WARN. The access service's host list gives a server a `port` outside 1 to 65535; that server is not offered, and a
ticket for it is refused (503) when the service's authorization names such a port.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `target` | string | no | the server's name |
| `port` | integer | no | the port the service gave |

## The mesh (NetBird, Tailscale)

These lines appear only with `NETBIRD_API_URL` or `TAILSCALE_LOCALAPI_SOCKET` (GUIDE.md, "Mesh access check (NetBird)"
and "Mesh access check (Tailscale)"). The mesh is asked after the relay's own decision and can only take access away;
while it cannot be asked, nothing new is opened. `provider` says which mesh: `netbird` or `tailscale`.

### `mesh gate on`

INFO, at startup: the mesh access check is on.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` or `tailscale` |
| `api_host` | string | no | *(NetBird)* the management API's host (`NETBIRD_API_URL` without its scheme), never the token |
| `socket` | string | no | *(Tailscale)* the LocalAPI socket's path (`TAILSCALE_LOCALAPI_SOCKET`) |
| `capability` | string | no | *(Tailscale)* the app capability read (`TAILSCALE_CAPABILITY`) |
| `device_mode` | string | no | `peer` or `user` (`NETBIRD_DEVICE`); always `peer` with Tailscale |
| `discovery` | boolean | no | `true`: the servers are found in the mesh (`NETBIRD_TARGET_GROUPS` or `TAILSCALE_TARGET_TAGS`), in place of `SSH_TARGETS` and the access service; `false`: they come from those |
| `discovery_source` | string | no | *(with `discovery` true)* the setting the servers are found by: `NETBIRD_TARGET_GROUPS` or `TAILSCALE_TARGET_TAGS` |
| `discovery_count` | integer | no | *(with `discovery` true)* how many group IDs or tags that setting names |
| `server_groups` | integer | no | *(NetBird)* how many group IDs `NETBIRD_SERVER_GROUPS` names |
| `identity_claim` | string | no | the sign-in claim compared with the device owner's e-mail (NetBird) or login name (Tailscale) (`MESH_IDENTITY_CLAIM`) |
| `email_verified_required` | boolean | no | a token's identity counts only with `"email_verified": true` (`MESH_REQUIRE_EMAIL_VERIFIED`) |
| `api_rate` | integer | no | *(NetBird)* the relay's budget of API requests a minute (`MESH_API_RATE`); half of it is kept for rechecks |
| `silence_limit` | string | no | how long a running session lasts without an answer (`MESH_SILENCE_LIMIT`), a Go duration such as `2m30s` |

### `mesh discovery target unmatched`

WARN. With `NETBIRD_TARGET_GROUPS` or `TAILSCALE_TARGET_TAGS`: a list read from the mesh has no peer in one of the
target groups, or no node of this tailnet carrying one of the target tags (a typo, a group emptied, a tag dropped),
whether or not the others match. Logged when the set of such groups or tags changes, never once per request; nothing is logged while every one
matches.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` or `tailscale` |
| `unmatched` | string | no | the group IDs or tags that match nothing, comma-separated, sorted |

### `mesh refused`

INFO. The mesh said no to a person on a device: for the host list (the whole list is refused, no `target`), a
ticket, a session opening (close code 4004; the server is not dialled), or a certificate (no `target`). The page shows
the reason's text.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` or `tailscale` |
| `reason` | string | no | `DEVICE_UNKNOWN`, `IDENTITY_MISMATCH`, `NOT_REACHABLE` or `NOT_A_SERVER` |
| `target` | string | no; a personal address may be a person's own machine | *(ticket or session)* the server's name, or the personal address |
| `user` | string | yes | who asked (the user claim) |
| `client` | string | yes | *(`LOG_CLIENT_ADDRESS` not `off`)* where the browser connected from |

### `mesh unreachable`

WARN. The mesh could not be asked, or did not answer in a usable way (network, timeout, `429`, `5xx`, a refused
token, the relay's own budget `MESH_API_RATE` spent, an ambiguous answer; with Tailscale also a socket that is not
there or answers `403`, a tailscaled that is not running (no network map yet, logged out, its key expired), and a
capability value that is not `{"targets": [...]}`, whose node `err` names): the host list, the ticket, the session
opening or the certificate is refused (503 `access_unavailable`, close code 4005), or a recheck left some running
sessions unanswered (only those age towards `MESH_SILENCE_LIMIT`; `err` is the first reason that is not one person's
own). For people's requests it is written at most once every 10 seconds; for rechecks once a round. Alert on it:
while it lasts nobody can open a server. One person's own reasons are not written here but as
`mesh unavailable to a person`; nor is a question cut short because the person gave up (a closed tab, an aborted
request), which says nothing about the mesh.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` or `tailscale` |
| `err` | string | indirectly: with Tailscale, the name of a node whose grant is unusable | why: the method, the API path and the status or network error (Tailscale: `whois` or `status on <socket>` and the status or error, tailscaled's state when it is not running, or the unusable capability with the name and ID of the node it was granted to, so that the grant can be found); never the token or a query |

### `mesh unavailable to a person`

INFO. The mesh was not asked, or not about all of a person's devices, for a reason of that person's own: their limit
of the mesh's requests (30 a minute; with Tailscale, 30 decisions a minute) is reached, or in user mode none of the 8 devices asked reaches the server and
they have more (or more than 32 logged in). That person's ticket, session opening or certificate is refused (503
`access_unavailable`, close code 4005; a host list leaves out a server for want of devices asked, and is refused
whole for the limit or for more than 32 peers); everyone else is answered. For people's requests it is written at most once every 10
seconds; for rechecks once a round, when no other reason left sessions unanswered (no `user` then). No alert: it says
nothing of the mesh; many of them from one person mean that person asks very often, or has many devices.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` or `tailscale` |
| `err` | string | no | which of the person's reasons |
| `user` | string | yes | *(not for rechecks)* who asked (the user claim) |
| `client` | string | yes | *(not for rechecks; `LOG_CLIENT_ADDRESS` not `off`)* where the browser connected from |

### `mesh token refused`

ERROR, at most once a minute. The management API answered `401` or `403` to the relay's token
(`NETBIRD_API_TOKEN`): it has expired (a personal access token lasts the 1 to 365 days chosen at its creation),
was revoked, or its user lacks the rights to read peers and users. Nothing is
opened until it is replaced (and the relay restarted). `mesh unreachable` lines follow.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` |
| `status` | integer | no | `401` or `403` |

### `mesh rate limit reached`

WARN, at most once a minute. The relay's own budget of requests to the mesh API (`MESH_API_RATE`) is spent: decisions
that need a request meanwhile are refused (503), never allowed. Half the budget is kept for the rechecks of running
sessions, so this line usually means tickets and host lists found only that half left. Raise the budget if the API's
own limit allows it (GUIDE.md, "Mesh access check (NetBird)", "Capacity").

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` |
| `budget` | integer | no | requests a minute (`MESH_API_RATE`) |

### `relay sessions cut by the mesh`

INFO. A recheck of the running sessions (every `MESH_RECHECK_EVERY`) found the mesh no longer allows these: they were
closed with code 4004. Each session is answered on its own.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` or `tailscale` |
| `sessions` | integer | no | how many were closed |

### `relay sessions ended: the mesh has not answered`

WARN. The mesh has not confirmed these running sessions for `MESH_SILENCE_LIMIT`: they were closed with code 4005.
Sessions the mesh did confirm meanwhile are not among them. In user mode it can also come from one person
alone: when the device that reached a server is no longer among the 8 of theirs that are asked (they logged in more
devices since the session opened), the mesh is not asked about it and that person's session ends here, although the
mesh answered.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` or `tailscale` |
| `sessions` | integer | no | how many were closed |
| `silent_for` | string | no | the longest time without an answer among them, a Go duration such as `2m10s` |

### `TRUSTED_PROXIES does not name the proxy in front: the mesh sees the proxy's address, not the device's`

WARN, once (per process), with the mesh on: a request came with `X-Forwarded-For` from an address that is not in
`TRUSTED_PROXIES`. The header is not believed, so the mesh is asked about the proxy's address and refuses everyone
with `DEVICE_UNKNOWN`. No fields.

### `a sign-in carries no identity the mesh can match: check MESH_IDENTITY_CLAIM and MESH_REQUIRE_EMAIL_VERIFIED`

WARN, once (per process), with the mesh on: a valid sign-in had no usable identity: the `MESH_IDENTITY_CLAIM` claim
is missing or not a string, or `email_verified` is not `true` (or, with `MESH_REQUIRE_EMAIL_VERIFIED`, missing). That
person is refused with `IDENTITY_MISMATCH`; if everyone is, the issuer does not send the claim. No fields.

### `the mesh sees a loopback client address: run tailscaled with kernel networking (TS_USERSPACE=false), not userspace networking`

WARN, once (per process), with the Tailscale check on: a request came from a loopback address. tailscaled in
userspace networking hands the relay the tailnet's connections from `127.0.0.1`, so the device cannot be known and
everyone is refused with `DEVICE_UNKNOWN` (GUIDE.md, "Mesh access check (Tailscale)"). No fields.

### `NETBIRD_DEVICE=user: any of the person's NetBird peers counts as their device, not only the one they connect from`

WARN, at startup, with `NETBIRD_DEVICE=user`: the weaker mode is on. No fields.

## Certificates

### `certificate issued`

INFO. The relay had a certificate signed for a person (`POST /api/v1/certificates`). Never the token or the
certificate.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `user` | string | yes | who it was issued to |
| `serial` | string | indirectly | its serial, canonical decimal (sshd logs it as `(serial N)`) |
| `valid_before` | string | no | when it expires, RFC 3339 UTC |
| `client_kind` | string | no | `browser`, `cli` or `agent`: what the client said it is (a claim, never a check; `browser` when it said nothing) |
| `credential_kind` | string | no | *(sign-in)* `agent` when the token is the agent app's (`OIDC_AGENT_CLIENT_ID`), whatever the client said; `person` otherwise (GUIDE.md, "Agents") |
| `issuer` | string | no | `vault`, `openbao`, `step-ca`, `local`, or `wag-gateway` (`WAG_GATEWAY_SSH_SIGN`) |
| `agent` | string | no | *(an agent of the relay's, WAG)* its name in `WAG_CONFIG` (in gateway mode, `WAG_GATEWAY_CONFIG`); `user` is then `wag:<name>` |
| `registration` | string | no | *(an agent of the relay's)* the registration its grant matched |
| `workspace` | string | no | *(an agent of the relay's)* its grant's `workspace`, when it had one |
| `agent_id` | string | no | *(an agent of the relay's)* its grant's `agent_id`, when it had one |
| `principal` | string | no | *(an agent of the relay's)* the one principal its certificate carries, from its mapping |
| `via_client` | string | no | *(a person acting through a client: ID-JAG)* the client's ID, which the certificate's key ID names too |

### `certificate refused by the issuer`

INFO. The issuer refused to sign (403 to the page). With `local`: the relay's own policy refused (the page asked
for a principal it does not grant, or the person's sign-in name cannot be a principal).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `vault`, `openbao`, `step-ca` or `local` |
| `reason` | string | no | the issuer's own short reason |

### `certificate issuer reachable`

INFO. The background check (at startup, then every 5 minutes, logging only a change) reached the issuer.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `vault`, `openbao`, `step-ca` or `local` |
| `addr` | string | no | the issuer's address (`local`: the CA key file's path, or `<key source>:<key>`) |

### `certificate issuer unreachable`

WARN. The background check could not reach the issuer, or the cause changed (GUIDE.md, "Certificates", has a table
of causes and what to do). Alert on it: with step-ca nobody gets a certificate while it lasts.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `vault`, `openbao`, `step-ca` or `local` |
| `addr` | string | no | the issuer's address (`local`: the CA key file's path, or `<key source>:<key>`) |
| `cause` | string | no | a sentence saying why (TLS trust, DNS, refused, timeout, a status, the root fingerprint) |
| `pages_sign` | string | no | *(Vault)* `browser`: pages sign with Vault themselves meanwhile |

### `certificate issuer unreachable while signing`

WARN. A signing request could not reach the issuer (503 to the page).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `vault`, `openbao`, `step-ca` or `local` |
| `cause` | string | no | as above |

### `certificate issuer answered with something unusable`

WARN. The issuer answered with something that is not a user certificate for the key (502 to the page).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `vault`, `openbao`, `step-ca` or `local` |

### `a Vault token could not be revoked; it expires by itself`

WARN. After signing, revoking the relay's short-lived Vault login failed.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `vault` or `openbao` |
| `cause` | string | no | why the request failed |
| `status` | integer | no | Vault's answer, when it answered |

### `certificates come from step-ca`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `addr` | string | no | step-ca's address |
| `people_provisioner` | string | no | `STEP_CA_PROVISIONER`, the name given to the people's provisioner, for the log only: step-ca picks the provisioner by the token's issuer and audience (the people's by their sign-in's; the agents' by `WAG_ISSUER_AUDIENCE` and people via clients' by `IDJAG_ISSUER_AUDIENCE`, named in their own lines) |

### `certificates are signed by the relay's own CA`

INFO, at startup, with `CERT_ISSUER=local` and a usable key. Never the key.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `key_source` | string | no | where the key is: `file`, `awskms`, `gcpkms` or `azurekv` |
| `key_file` | string | no | *(file)* the key file |
| `key` | string | no | *(a cloud key service)* the key's ARN, resource name or URL; its fingerprint follows in `the CA public key was read from the key service` |
| `ca_key_type` | string | no | *(file)* the CA key's type, e.g. `ssh-ed25519` |
| `ca_fingerprint` | string | no | *(file)* the CA public key's fingerprint, `SHA256:…` (`ssh-keygen -lf` of the key servers trust) |
| `ttl` | string | no | `LOCAL_CA_TTL` |
| `principals` | string | no | `LOCAL_CA_PRINCIPALS`, comma-separated |
| `user_principal` | boolean | no | `LOCAL_CA_USER_PRINCIPAL` |
| `required_claim` | string | no | the name of the claim `LOCAL_CA_REQUIRED_CLAIM` requires; empty: none |
| `extensions` | string | no | the extensions every certificate grants |
| `source_address` | string | no | `LOCAL_CA_SOURCE_ADDRESS`; empty: none |

### `the CA key is in a cloud key service; its fingerprint is logged once it has been read`

INFO, at startup, with `LOCAL_CA_KEY=awskms:…`, `gcpkms:…` or `azurekv:…`. Nothing has been asked of the service yet.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `key_source` | string | no | `awskms`, `gcpkms` or `azurekv` |
| `key` | string | no | the key's ARN, resource name or URL |

### `a CA key in a cloud key service is experimental: it has been tested against stand-ins, not the real service; check one signature end to end before relying on it`

WARN, at startup, with `LOCAL_CA_KEY=awskms:…`, `gcpkms:…` or `azurekv:…`, right after the line above. The signers for
the cloud key services are tested against stand-ins of their APIs only; see the guide's "A CA key in a cloud key
service" for the one check to make before relying on one.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `key_source` | string | no | `awskms`, `gcpkms` or `azurekv` |

### `the CA public key could not be read from the key service; nothing is signed until it is`

WARN, once, when the first read of the CA key's public half fails (unreachable, no permission, a key type that
cannot be a CA key). Later failures and the recovery are the `certificate issuer unreachable` / `reachable` lines.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `key_source` | string | no | `awskms`, `gcpkms` or `azurekv` |
| `key` | string | no | the key's ARN, resource name or URL |
| `cause` | string | no | why, as in `certificate issuer unreachable` |

### `the CA public key was read from the key service`

INFO, once, when the background check (or the first signing) has read the CA key's public half from its cloud key
service and accepted it as a CA key. Until then nothing is signed and `GET /api/v1/certificates/ca` answers 404.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `key_source` | string | no | `awskms`, `gcpkms` or `azurekv` |
| `key` | string | no | the key's ARN, resource name or URL |
| `ca_key_type` | string | no | e.g. `ecdsa-sha2-nistp256` |
| `ca_fingerprint` | string | no | the CA public key's fingerprint, `SHA256:…` |

### `the Vault client trusts extra CA certificates besides the system's`

INFO, at startup, with `VAULT_CA_CERT`.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `setting` | string | no | `VAULT_CA_CERT` |
| `cas` | string | no | each CA's subject and SHA-256, `; `-separated |

## Sign-in

### `sign-in issuer unreachable`

WARN. The sign-in issuer's discovery document or keys could not be read when needed (503 to the page, or the page
told sign-in is unavailable). Alert on it: nobody can sign in while it lasts and nothing is cached.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `err` | string | no | why |

### `sign-in refused: the name is reserved for agents`

WARN. While WAG is on, a token the sign-in issuer accepted names a person whose sign-in name starts with `wag:`,
which is how the relay's agents are known in logs, events and limits: 403 `user_name_reserved`. A person who can
choose their own name at the issuer (some issuers let `preferred_username` be edited) tried to pass for an agent, or
the user claim (`OIDC_USER_CLAIM`) is one such names can appear in. Look into it.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `user` | string | yes | the name the token gave |
| `client` | string | yes | *(`LOG_CLIENT_ADDRESS` not `off`)* where they connected from |

### `the sign-in issuer can't be reached yet`

WARN, at startup: reading the issuer ahead of time failed. It is asked again when someone signs in.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `err` | string | no | why |

### `sign-in is misconfigured: the relay refuses every session until the settings are fixed`

ERROR, at startup. The sign-in settings are incomplete or invalid: the relay refuses everything with 503
(`misconfigured`). The problems were logged just before as warnings (below).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `problems` | integer | no | how many problems were found |

### `sign-in required`

INFO, at startup: sign-in is on.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `issuer` | string | no | `OIDC_ISSUER` |
| `certificate_issuer` | string | no | `vault`, `openbao`, `step-ca`, `local` or empty |
| `access_service` | boolean | no | an access service is configured |
| `access_service_static_token` | boolean | no | it is reached with `ACCESS_API_TOKEN` |
| `cli_sign_in` | boolean | no | the command-line client's sign-in is on (`OIDC_CLI_*`) |
| `trusted_proxies` | integer | no | entries of `TRUSTED_PROXIES` |
| `relay_instance` | string | no | `RELAY_INSTANCE` |
| `mesh` | boolean | no | the mesh access check is on (`NETBIRD_API_URL` or `TAILSCALE_LOCALAPI_SOCKET`; `mesh gate on` was logged earlier at startup, not necessarily as the line before) |

Bad tokens are logged at DEBUG only (`sign-in refused`, field `err`): anyone can send one.

## Configuration problems

**Warnings from the settings** are WARN lines whose `msg` is a sentence and that have no other field. Each names the
variable it is about first, or starts with `sign-in is misconfigured, the relay refuses every session: ` followed by
the problem when it is a sign-in setting (then the ERROR line above follows). For example:

```json
{"time":"…","level":"WARN","msg":"sign-in is misconfigured, the relay refuses every session: VAULT_JWT_ROLE is not set"}
{"time":"…","level":"WARN","msg":"LOG_SEARCH_URL has the placeholder {token}; only {serial}, {host}, {user}, {session}, {start} and {end} are filled (write a literal brace as %7B or %7D); the page shows no log link until it is fixed"}
```

Alert on any WARN at startup whose `msg` contains a variable name in capitals. The sentences themselves may be
reworded; the variable's name in them is not.

Two of them say that the relay's own CA (`CERT_ISSUER=local`) signs for everyone who can sign in, because no
`LOCAL_CA_REQUIRED_CLAIM` limits who gets a certificate (the relay still starts and signs):

- `LOCAL_CA_PRINCIPALS grants <names> to everyone who can sign in: …`, when a fixed principal is an administrative
  account (`root`, `admin`, ...).
- `LOCAL_CA_USER_PRINCIPAL=true without LOCAL_CA_REQUIRED_CLAIM: …`, when the user principal is on: everyone who can
  sign in with a name in `LOCAL_CA_USER_DOMAIN` gets the account of that name, also for an address many people receive
  (a shared mailbox, a distribution list, a catch-all), since a verified address proves only access to the mailbox.

The fixed ones:

### `PUBLIC_HOST is not set: the relay accepts any host name that matches its Origin`

WARN, at startup. No fields.

### `SSH_TARGETS is not set: the relay refuses every connection`

WARN, at startup, without an access service. No fields.

### ``the web app isn't built (web/dist has no index.html): / answers 503 until `npm run build` in web/``

WARN, at startup. No fields.

### `EVENTS_WEBHOOK_SECRET is not set: session events are sent unsigned`

WARN, at startup, with `EVENTS_WEBHOOK_URL`.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `receiver` | string | no | the webhook's host |

## AI suggestions

Only with `AI_PROVIDER` (GUIDE.md, "AI suggestions"). **No line ever holds what was asked or answered**: not the
selected text, the person's words, the working directory or any other context, not the model's answer, not the
provider's error message (it can repeat the prompt). There is no setting that logs them. The lines say who asked, for
which session's server, what kind of request, and what it cost.

A request that the person cancels (Esc, closing the panel, asking again, leaving the page) writes no line, but it
counts against the limits like any other: each request reserves an estimate of its tokens before anything of it is
redacted (a token for every byte of the request and of the prompt around it, and the most the provider may answer), a request is let through only while what is
spent and reserved is under the budget (so a budget is passed by at most the last request's estimate), and the
estimate is replaced by the provider's usage when it reports one. A request that is cancelled, times out or fails keeps its estimate, since the provider may
have billed it. A refusal or a cut-off answer (`assist no answer`) is charged what the provider reports. An instance
remembers at most 50,000 people: past that, the one who asked least recently and has nothing running is forgotten, and
gets a full day's budget back (the total for everyone keeps what they used).

### `assist answered`

INFO. The provider answered a person's request and the page was given the answer.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `user` | string | yes | *(sign-in)* the signed-in person |
| `client` | string | yes | *(`LOG_CLIENT_ADDRESS` not `off`)* where the browser connected from |
| `target` | string | no; a personal connection's address may be a person's own machine | the server of the session the request was made in |
| `kind` | string | no | `explain` or `command` |
| `provider` | string | no | `anthropic` or `openai` |
| `model` | string | no | the model asked (`AI_MODEL`) |
| `input_tokens` | integer | no | input tokens the provider counted (cached ones included; with a refusal fallback, every attempt) |
| `output_tokens` | integer | no | output tokens, thinking included |
| `redacted` | integer | no | how many secrets the relay replaced on top of the page's own redaction (0 normally: more means a page that did not redact) |
| `duration_ms` | integer | no | how long the provider took |

### `assist refused`

INFO. A request was refused before the provider was asked: `reason=off` (a kind not in `AI_KINDS`), `no_session`
(no open session of this person's has that handle), `rate_limited` (`AI_RATE_PER_HOUR`), `budget` (`AI_TOKENS_PER_DAY`
or `AI_TOKENS_PER_DAY_TOTAL`, reservations of requests still running included), `too_large` (`AI_MAX_INPUT_BYTES`) or
`busy` (as many redactions running as the relay has CPUs; the page is told to try again in a second).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `user` | string | yes | *(sign-in)* who asked |
| `client` | string | yes | *(`LOG_CLIENT_ADDRESS` not `off`)* where the browser connected from |
| `kind` | string | no | `explain` or `command`; empty when the request was too large to read |
| `reason` | string | no | `off`, `no_session`, `rate_limited`, `budget` or `too_large` |

### `assist provider failed`

WARN. The provider could not be reached, answered an error status, took longer than `AI_TIMEOUT_S`, or sent
something that is not its API's answer (each after one retry where a retry can help: 408, 409, 429, 5xx and network
errors, after the provider's `Retry-After` when `AI_TIMEOUT_S` leaves room for it, and not at all otherwise). A
redirect (3xx) is not followed: it is logged here with its status. The page says "The AI service didn't answer"; the
terminal is not affected. Alert on many in a row.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `anthropic` or `openai` |
| `status` | integer | no | the provider's HTTP status; 0 when it never answered |
| `cause` | string | no | `status`, `timeout`, `network` or `malformed` |
| `duration_ms` | integer | no | how long it took, both tries |

### `assist no answer`

INFO. The provider answered, but with nothing the page can use: the model declined (`refusal`, also after a refusal
fallback), was cut off (`max_tokens`, `length`), was filtered (`content_filter`), or its answer did not fit the schema
or held no safe command (`malformed`). The tokens count against the limits all the same.

Every `stop_reason` this line can hold:

| Value | Provider | Meaning |
| --- | --- | --- |
| `refusal` | both | the model declined (on anthropic, also after the refusal fallback); on openai, a `refusal` message |
| `max_tokens` | anthropic | the answer reached its `max_tokens` (thinking counts: see `AI_EFFORT` in GUIDE.md) |
| `model_context_window_exceeded` | anthropic | the request and answer did not fit the model's context window |
| `pause_turn`, `tool_use`, `stop_sequence` | anthropic | not expected (no tools, no stop sequences are sent); logged as the API said |
| `length` | openai | the answer reached `max_completion_tokens` |
| `content_filter` | openai | the endpoint's content filter removed the answer |
| `malformed` | both | an answer came, but it did not fit the schema, or none of its commands was safe to offer |
| `none` | both | no stop reason, or no choice and no content in the answer |
| `other` | both | a stop reason not listed here (a newer API's) |

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `user` | string | yes | *(sign-in)* who asked |
| `client` | string | yes | *(`LOG_CLIENT_ADDRESS` not `off`)* where the browser connected from |
| `kind` | string | no | `explain` or `command` |
| `provider` | string | no | `anthropic` or `openai` |
| `stop_reason` | string | no | one of the values in the table above (the provider's reason, or why the relay rejected the answer) |
| `input_tokens` | integer | no | as in `assist answered` |
| `output_tokens` | integer | no | as in `assist answered` |
| `duration_ms` | integer | no | how long the provider took |

### `AI suggestions are on`

INFO, at startup. Never the key.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `anthropic` or `openai` |
| `model` | string | no | `AI_MODEL` |
| `url_host` | string | no | the host (and port) of `AI_API_URL`, never its path |
| `kinds` | list | no | `AI_KINDS` |
| `rate_per_hour` | integer | no | `AI_RATE_PER_HOUR` |
| `tokens_per_day` | integer | no | `AI_TOKENS_PER_DAY` |
| `tokens_per_day_total` | integer | no | `AI_TOKENS_PER_DAY_TOTAL` |
| `max_input_bytes` | integer | no | `AI_MAX_INPUT_BYTES` |
| `timeout_s` | integer | no | `AI_TIMEOUT_S` |
| `sign_in_required` | boolean | no | `false` only with `AI_ALLOW_WITHOUT_SIGN_IN=on` on a relay without sign-in |

### `AI suggestions are on without sign-in: limits are per client address`

WARN, at startup, with `AI_ALLOW_WITHOUT_SIGN_IN=on` and no sign-in. The client address is the one the proxies in
`TRUSTED_PROXIES` forward (an IPv6 address counts by its /64). Everyone behind one address (a NAT, a proxy that is
not in `TRUSTED_PROXIES`) shares one set of limits, and anyone who can open the page can use the provider. No fields.

### `AI suggestions are off: there is no sign-in and AI_ALLOW_WITHOUT_SIGN_IN is not on`

WARN, at startup, with `AI_PROVIDER` set on a relay without sign-in. No fields.

### `AI suggestions are off: sign-in is misconfigured`

WARN, at startup, with `AI_PROVIDER` set while the sign-in settings are broken. No fields.

AI settings that are missing or invalid are configuration warnings (below): `AI suggestions are off: AI_API_URL is
missing or invalid (…)`, and the like, naming the variable. Other `AI_*` settings set without `AI_PROVIDER` are one
warning that names them, never their values: `AI suggestions are off: AI_PROVIDER is not set; ignored: AI_API_KEY,
AI_MODEL`.

## Session events

### `webhook event dropped`

WARN. A session event (docs/WEBHOOKS.md) will not reach the receiver. Alert on it where the events matter.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `event` | string | no | the event's type: `session.opened`, `session.closed`, `certificate.issued` |
| `event_id` | string | no | the event's `id` |
| `reason` | string | no | `queue_full` (more than 1,000 waiting), `refused` (a 3xx or 4xx other than 429), `retries_exhausted` (4 tries), `stopped` (the relay is stopping) |
| `attempts` | integer | no | how often it was tried (0 when it never was) |
| `status` | integer | no | the receiver's last answer, when it answered |
| `err` | string | no | the last error, when there was one (never the URL) |

### `session events are sent to a webhook`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `receiver` | string | no | the webhook's host (never its path or query) |
| `signed` | boolean | no | `EVENTS_WEBHOOK_SECRET` is set |

## Requests and the process

### `request`

INFO for every request (DEBUG for `/health` and the relay's probe). Never the query string, so no ticket.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `method` | string | no | the HTTP method |
| `path` | string | no | the path, without the query |
| `status` | integer | no | the answer's status (101 for a relayed session, when it ends) |
| `duration_ms` | integer | no | how long the request took (a session's whole length for 101) |

### `handler panic`

ERROR. A handler crashed; the request got a 500.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `method` | string | no | the HTTP method |
| `path` | string | no | the path |
| `panic` | any | no | what the panic said |

### `write response`

WARN. An answer could not be written (the client went away).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `err` | string | no | why |

### `starting`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `go` | string | no | the Go version |
| `gomaxprocs` | integer | no | `GOMAXPROCS` (from the container's CPU limit) |
| `cpus` | integer | no | the machine's CPUs |

### `serving one host name only`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `public_host` | string | no | `PUBLIC_HOST` |

### `client addresses in the log are limited`

INFO, at startup, when `LOG_CLIENT_ADDRESS` is not `full`.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `setting` | string | no | `LOG_CLIENT_ADDRESS` |
| `value` | string | no | `truncated` or `off` |

### `personal connections are on: people may connect to addresses that are not listed servers`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `networks` | integer | no | entries of `SSH_ALLOWED_NETWORKS` |
| `access_service_asked` | boolean | no | always `false`: the access service is not asked about them |

### `keychains are kept in AWS Secrets Manager`

INFO, at startup, with `KEYCHAIN_DRIVER=aws` and valid `KEYCHAIN_AWS_*` settings ([KEYCHAIN.md](KEYCHAIN.md), "AWS
Secrets Manager"). The page reaches AWS itself with the person's ID token; the relay never calls AWS, so nothing
else about the AWS keychain is ever logged here (look in CloudTrail).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `region` | string | no | `KEYCHAIN_AWS_REGION` |
| `role_arn` | string | no | `KEYCHAIN_AWS_ROLE_ARN` |
| `secret_prefix` | string | no | `KEYCHAIN_AWS_SECRET_PREFIX` |
| `kms_key` | boolean | no | `true` when `KEYCHAIN_AWS_KMS_KEY_ID` is set |

### `experimental: not yet tested against real AWS; complete the administrator checks in docs/KEYCHAIN.md before relying on the AWS keychain`

WARN, at every startup with `KEYCHAIN_DRIVER=aws` and valid `KEYCHAIN_AWS_*` settings, right after `keychains are
kept in AWS Secrets Manager`. The AWS keychain is **experimental**: it has been tested only against a stand-in for STS
and Secrets Manager. It is a reminder, not a fault: the keychain works as configured. It stops only when the driver is
changed; complete the checks in [KEYCHAIN.md](KEYCHAIN.md) ("Required before relying on it") first. Not logged when
the AWS settings are invalid (the keychain is off then, with its own warning).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `setting` | string | no | `KEYCHAIN_DRIVER` |
| `value` | string | no | `aws` |

### `keychains are kept in GCP Secret Manager`

INFO, at startup, with `KEYCHAIN_DRIVER=gcp` and valid `KEYCHAIN_GCP_*` settings ([KEYCHAIN.md](KEYCHAIN.md), "GCP
Secret Manager"). The page reaches Google itself with the person's ID token; the relay never calls Google, so nothing
else about the GCP keychain is ever logged here (look in Cloud Audit Logs).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `project` | string | no | `KEYCHAIN_GCP_PROJECT` |
| `quota_project` | string | no | `KEYCHAIN_GCP_QUOTA_PROJECT` (the project when not set) |
| `workforce_pool` | string | no | `KEYCHAIN_GCP_WORKFORCE_POOL` |
| `workforce_provider` | string | no | `KEYCHAIN_GCP_WORKFORCE_PROVIDER` |
| `location` | string | no | `KEYCHAIN_GCP_LOCATION`; empty for global secrets |
| `secret_prefix` | string | no | `KEYCHAIN_GCP_SECRET_PREFIX` |
| `subject_claim` | string | no | `KEYCHAIN_GCP_SUBJECT_CLAIM`: the claim's name, not anyone's value |

### `experimental: not yet tested against real Google Cloud; complete the administrator checks in docs/KEYCHAIN.md before relying on the GCP keychain`

WARN, at every startup with `KEYCHAIN_DRIVER=gcp` and valid `KEYCHAIN_GCP_*` settings, right after `keychains are
kept in GCP Secret Manager`. The GCP keychain is **experimental**: it has been tested only against a stand-in for
Google's STS and Secret Manager. It is a reminder, not a fault: the keychain works as configured. It stops only when
the driver is changed; complete the checks in [KEYCHAIN.md](KEYCHAIN.md) ("GCP: required before relying on it")
first. Not logged when the GCP settings are invalid (the keychain is off then, with its own warning).

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `setting` | string | no | `KEYCHAIN_DRIVER` |
| `value` | string | no | `gcp` |

### `keychains are kept in browsers although Vault is configured (KEYCHAIN_DRIVER=local)`

INFO, at startup, with `KEYCHAIN_DRIVER=local` and Vault configured: people's keychains are in their browsers, not in
Vault (a valid choice, for a Vault that only signs certificates; [KEYCHAIN.md](KEYCHAIN.md)). No fields.

### `relay targets come from the access service`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `max_sessions` | integer | no | `RELAY_MAX_SESSIONS` |

### `relay targets come from the mesh`

INFO, at startup, with `NETBIRD_TARGET_GROUPS` or `TAILSCALE_TARGET_TAGS`. `mesh gate on`, with `discovery` true, was
logged earlier at startup; other lines may come between the two.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `provider` | string | no | `netbird` or `tailscale` |
| `max_sessions` | integer | no | `RELAY_MAX_SESSIONS` |

### `relay targets`

INFO, at startup, with `SSH_TARGETS`.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `count` | integer | no | how many targets |
| `max_sessions` | integer | no | `RELAY_MAX_SESSIONS` |

### `runtime env for the web app`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `variables` | list | no | the names of the `VITE_*` variables served to the page (not their values) |

### `listening`

INFO, at startup.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `addr` | string | no | the address the server listens on |

### `shutting down`

INFO, on SIGTERM.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `timeout` | string | no | `SHUTDOWN_TIMEOUT_S` as a duration, e.g. `10s` |

### `stopped`

INFO. The process stopped cleanly. No fields.

### `server stopped`

ERROR. The server could not start or failed; the process exits with status 1.

| Field | Type | Personal data | Meaning |
| --- | --- | --- | --- |
| `err` | string | no | why |

Errors of Go's HTTP server itself are WARN lines whose `msg` is Go's own text, with no other field. Two of them
name a client address, whatever `LOG_CLIENT_ADDRESS` says, as Go writes them:

- `http: panic serving <address>: …`: a handler panicked outside the relay's own recovery (which covers every
  route, so this should not happen).
- `http: TLS handshake error from <address>: …`: only where the server itself terminates TLS, which this service
  does not (the ingress does).

## Show logs (LOG_SEARCH_URL)

A session tab's status bar can link to the operator's log search, opened in a new tab: set `LOG_SEARCH_URL` to a
URL template. The page fills these placeholders for the tab's current connection, each value URL-encoded:

| Placeholder | Filled with |
| --- | --- |
| `{serial}` | the serial of the certificate the connection logged in with (the person's certificate or imported key with a certificate); empty for a password, a key without a certificate, or a keychain identity |
| `{host}` | the server's address, as in the host list |
| `{user}` | the signed-in person; empty without sign-in |
| `{session}` | the relay's session ID; **empty in the page today** (the page is not told it). Kept for templates shared with other tools |
| `{start}` | when the connection came up, RFC 3339 UTC with milliseconds (`2026-12-04T09:58:03.511Z`) |
| `{end}` | when the link was clicked, same form |

Rules, checked at startup (a template that breaks one is warned about and no link is shown) and again by the page:
https only (http for `localhost` and `127.0.0.1`); no user or password; only the placeholders above, in lower case;
no other brace (write a literal `{` or `}` as `%7B` or `%7D`, which Grafana's JSON in a URL needs); no placeholder in
the scheme or host (the template filled with two different values must point at the same scheme and host, so a
session can never choose where the link goes); at most 4096 characters.

- **The template is public.** `/api/v1/config` answers it to anyone who can open the page, signed in or not: never
  put a token, an API key or an internal detail you would not show a visitor in it. Let the log tool's own sign-in
  protect the logs.
- **What a filled link carries is personal data.** `{user}` (and `{host}`, `{serial}`) end up in the URL: in the
  browser's history and in the log tool's own access logs. Leave `{user}` out where that matters; `{serial}` is
  usually enough to find the session.
- Values are encoded with `encodeURIComponent`, and `!`, `'`, `(`, `)` and `*` as well (Kibana's rison reads them as
  syntax).

sshd logs a certificate login as `Accepted publickey for <user> from <address> port <port> ssh2: ED25519-CERT
SHA256:<fingerprint> ID <key id> (serial <serial>) CA ED25519 SHA256:<CA fingerprint>`, so the serial is the way to
find a session in the server's own log.

**Grafana Explore with Loki** (LogQL `{job="sshd"} |= "(serial {serial})"` between `{start}` and `{end}`; the JSON
of `panes` percent-encoded, the placeholders left as they are; replace `loki-uid` with the data source's UID and
`job` with your label):

```
https://grafana.example.com/explore?schemaVersion=1&orgId=1&panes=%7B%22ws%22:%7B%22datasource%22:%22loki-uid%22,%22queries%22:%5B%7B%22refId%22:%22A%22,%22datasource%22:%7B%22type%22:%22loki%22,%22uid%22:%22loki-uid%22%7D,%22expr%22:%22%7Bjob%3D%5C%22sshd%5C%22%7D%20%7C%3D%20%5C%22(serial%20{serial})%5C%22%22%7D%5D,%22range%22:%7B%22from%22:%22{start}%22,%22to%22:%22{end}%22%7D%7D%7D
```

The relay's own lines for the same session, in the same Grafana (where the relay's output is collected under
`app="web-ssh"`): `{app="web-ssh"} | json | cert_serial="{serial}"`.

**Kibana Discover** (KQL on the sshd message, the time range in `_g`):

```
https://kibana.example.com/app/discover#/?_g=(time:(from:'{start}',to:'{end}'))&_a=(query:(language:kuery,query:'process.name:sshd%20and%20message:%22serial%20{serial}%22'))
```

**Splunk** (search on the sshd sourcetype; Splunk's `earliest` and `latest` URL parameters do not take RFC 3339, so
the template bounds the search relatively and leaves `{start}` and `{end}` out):

```
https://splunk.example.com/en-US/app/search/search?q=search%20sourcetype%3Dsshd%20%22(serial%20{serial})%22%20OR%20%22{host}%22&earliest=-24h&latest=now
```
