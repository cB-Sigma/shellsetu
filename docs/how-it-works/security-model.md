# Security model

The relay's rules are the product's security. This page lists what ShellSetu will and will not do, and what is left
to your other systems. The full detail is in the guide's
[The relay and its rules](../GUIDE.md#the-relay-and-its-rules).

## What is protected, and where

| Asset | Where it lives | Who can see it |
| --- | --- | --- |
| The SSH session (keystrokes, output, files) | encrypted end to end between the client and sshd | the client and the server only; the relay sees ciphertext |
| The private key | made in the tab (or the CLI process) in memory; never sent, never stored | the tab only. A reload makes a new one |
| An imported key, passphrase or password | the tab's memory; a password only for one login attempt | the tab only, unless the person saves it in their [keychain](../integrations/keychain.md) |
| Sign-in tokens | the tab's memory; for the CLI, the OS keychain or a file only the user can read | the tab, the relay (to verify), and your CA (to sign) |
| The certificate | the tab's memory | the relay keeps only its serial, key fingerprint, owner and expiry, in memory |

## The relay's rules

**Named servers only.** A request names a target; the address comes from the configuration (`SSH_TARGETS`), the
access service's answer, or the mesh, never from the request. An unknown name is refused before the WebSocket opens.
The one exception, off unless you set `SSH_ALLOWED_NETWORKS`, is a personal connection to an IP address inside the
networks you name.

**Never this machine.** On a port the person chose and for personal connections, loopback, link-local (where cloud
metadata services live), multicast, broadcast, unspecified and the relay's own addresses are never dialled. Host
names are resolved once and the session dials only the addresses kept.

**Only SSH, whatever the port.** After dialling, nothing is copied either way until both sides have shown that they
speak SSH: the client's identification line, then the server's identification line and the start of its first
binary packet, a KEXINIT. Every port the relay dials receives the client's identification line and nothing else
until the server answers as SSH. A port where a database or web server listens is closed with 4007, and nothing it
sent reaches the browser. So the relay is no tunnel to other services.

**This service's own page only.** With `PUBLIC_HOST` set, the `Host` header must be that name and the `Origin` header
absent or exactly `https://<PUBLIC_HOST>`. Every route except `GET /health` answers 421 to another host name, which
stops a DNS-rebinding page. A request without any `Origin` header (the CLI, curl) is let through and held to
everything else; a foreign origin, including `Origin: null`, never is.

**Bounded.** At `RELAY_MAX_SESSIONS` (default 64) further sessions are refused with 503. The relay pings the browser
every 25 seconds and drops one that does not answer within 20; messages are binary and at most 1 MiB. Personal
connections and ports of the person's choosing are rate-limited to 30 a minute per person.

**A strict Content-Security-Policy.** The page runs only its own files and talks only to this server (and, with
sign-in, the issuer and Vault). No inline or remote script; no framing.

## With sign-in

- **The relay verifies the token itself**: the RS256 signature against the issuer's keys, the issuer, the audience,
  the validity (60 seconds of clock difference) and that it names a person. An issuer that cannot be reached with
  nothing cached is 503, never "let in".
- **A ticket, not a token, opens the WebSocket.** The page POSTs for a ticket with the token in the `Authorization`
  header. A ticket is 32 random bytes that work once, for 30 seconds, for that server on that port, from the same
  client address. Tokens never travel in a URL, and request logs never include the query.
- **Certificates are signed by the relay**, from a public key and the person's token. It never receives a private
  key. With Vault it revokes its login's token whatever happened, and it logs neither token nor certificate.
- **The access service decides twice**: at `authorize` before the ticket, and at `sessions` before any byte is
  carried. A session it does not record, or tells the relay to cut, is closed.
- **The mesh can only take access away**, and it is asked again while a session runs.
- **Incomplete settings fail closed.** Any part set up halfway makes the relay refuse everything with 503
  `misconfigured`; it never falls back to the trial's open relay.

## Clients and claims

Some things the relay is told, it cannot check, and it says so:

- **Which certificate a session logs in with** is the client's claim (`certificateSerial`,
  `certificateFingerprint`). The SSH connection is encrypted, so the relay cannot see which certificate was presented.
  The server's own log is the evidence; these fields are how to find the line. When the relay signed that
  certificate for the same person, it adds `certificateVerified: true`.
- **Which kind of client opened a session** (`browser`, `cli`, `agent`) is the client's claim, and it may narrow,
  never widen. With an agent app (`OIDC_AGENT_CLIENT_ID`), an agent is known by its credential instead. See
  [AI agents](../terminal-and-agents/ai-agents.md).

## AI agents with WAG

With `WAG_ACCESS=on` the relay is also an authorization server, for agents on a platform such as Claude Managed
Agents or Claude Tag ([AI agents with WAG](../terminal-and-agents/wag.md)).

- **Who is trusted for what.** A platform you register in `WAG_CONFIG` is trusted only to say which of its customer's
  agents is calling, within its registration's tenant pin and policy. The relay decides what that agent may reach (its
  mapping in `WAG_CONFIG`, within `AGENT_TARGETS`) and which one account its certificate carries; that account is
  never one a person's certificate can carry under the relay's person policy.
- **Grants are used once and briefly.** A grant is checked for signature, type, audience (the relay), time, tenant,
  policy and mapping, and accepted once (`jti`, in memory, or Redis across replicas). The access token the relay issues
  is for one resource only and lives minutes (`WAG_TOKEN_LIFETIME`), with no refresh token; the relay's agent API
  takes it only for a resource in `WAG_RELAY_RESOURCES`, and checks the agent's mapping again on every use.
- **What is never forwarded.** The grant never leaves the relay. Your CA never sees the grant or the access token:
  with Vault, OpenBao or step-ca the relay logs in with a one-minute token of its own (`token_use` `issuer_login`, an
  audience of its own), which the agents' role or provisioner accepts and nothing else does. No token, key or
  certificate is logged, by the relay or the MCP service.
- **The token the MCP service forwards.** The remote MCP service presents the agent's access token to the relay, which
  issued it. This departs from the letter of MCP's rule against token passthrough; it is safe here because the relay
  is the token's issuer and the agent API's authorization server, re-checks the token and the mapping on every use,
  and the token lives minutes. Its limit: a token stolen in that time can do at the relay what the MCP service can do
  for that agent (list its servers, get tickets and a certificate for its account), bypassing the service's
  `--read-only` and limits but never the agent's mapping, the agent policy or the relay's limits. RFC 8693 token
  exchange at the relay is the planned follow-up.
- **Bounded.** Token requests per client network (`WAG_TOKEN_REQUESTS_PER_MINUTE`); the agent limits per agent; and,
  at the MCP service, sessions in all and per agent, calls in flight per session, body size, idle and session
  timeouts. A session belongs to the agent whose token opened it.
- **People cannot pass for agents.** While WAG is on, a person whose sign-in name reads as `wag:…` is refused.

What it does not cover: a certificate, once signed for an agent, works off the relay on every server that trusts the
CA, as a person's does; give agents a CA of their own and keep their accounts' rights on the servers narrow.

## Agents acting for a person (ID-JAG)

With `IDJAG_CONFIG` a client acts for a person of yours with an identity assertion from your identity provider
([Agents acting for a person (ID-JAG)](../GUIDE.md#agents-acting-for-a-person-id-jag)).

- **Who is trusted for what.** Your identity provider (a registration) is trusted to say which of its users the
  assertion is for, and for which client; your links, never the assertion, say which person of yours that user is.
  A client is trusted for nothing until it authenticates: with a key (`private_key_jwt`, preferred: single-use
  assertions for the relay alone) or a secret over HTTP Basic, compared against its Argon2id hash in constant time.
  A client without authentication, a secret in the form, or a CIMD client that does not authenticate is refused.
- **The same bounds as the person.** The token's subject is the person, so the access service, `AGENT_TARGETS` and the
  person's agent limits apply; the relay checks the client and the link again on every use. It is never an agent of
  the relay's: never the agents' certificate path, never their mappings.
- **What needs the person themselves is refused**: personal connections, the AI suggestions, a mesh that checks the
  person's device; the keychain and the command-line sign-in never take the relay's tokens.
- **What is never forwarded.** As for WAG: the assertion stays at the relay, and your CA sees only a one-minute login
  token of the relay's (`token_use` `person_via_client_login`, an audience of its own, `act` naming the client), which
  only the role or provisioner for people via clients accepts. Certificates name the client in their key ID.
- **Separate from WAG.** The grant's `typ` alone decides which path takes it, without fallback; a problem in
  `IDJAG_CONFIG` turns ID-JAG off and leaves WAG as it was.

What it does not cover: a client you register can act for every person a link names, within those people's own
rights; register clients you trust, and remove a client or a link to stop it at once.

## WAG through wag-gateway

In gateway mode (`WAG_ACCESS=gateway`, [WAG through wag-gateway](../GUIDE.md#wag-through-wag-gateway)) the gateway is
the authorization server and the relay issues no access token.

- **Who is trusted for what.** The gateway is trusted to have checked the grant or the person's assertion and the
  client, and to sign only tokens of its two documented shapes. The relay decides, as ever, which of its agents a
  gateway agent is and which of its people a gateway user is, from its own `WAG_GATEWAY_CONFIG`: a gateway cannot act
  for an agent or a person the relay has not mapped, or for anyone as `wag:…`.
- **Strict tokens.** Only the gateway's issuer, keys (https) and the relay's audiences; every claim known; anything
  else is refused, not guessed at.
- **Exclusive.** No token endpoint, `WAG_CONFIG`, `IDJAG_CONFIG` or `RELAY_SIGNING_KEY` beside it. The relay's only key,
  `WAG_GATEWAY_LOGIN_KEY`, signs one-minute login tokens for its certificate paths, and stops at once if the gateway is
  ever seen publishing it.
- **Certificates** keep the relay's paths and roles, or, with `WAG_GATEWAY_SSH_SIGN`, come from the gateway within the
  relay's mapping, outliving neither the token nor the relay's own certificate lifetime. That mapping bounds only what
  the relay asks for: any holder of a token for the MCP service's resource can call the gateway's `/ssh/sign` itself,
  so the gateway's `ssh_principals` are the real bound. Pin its CA (`WAG_GATEWAY_SSH_CA_KEY`) and keep those
  principals as tight as the mapping.

## External policy (AuthZEN / OPA)

With `POLICY_DECISION_POINT` ([External policy (AuthZEN / OPA)](../integrations/policy.md)) an external policy
decision point is asked before a token is issued, a session started or a certificate signed.

- **It can only narrow.** It is asked after every rule of the relay's own; anything but the JSON literal `true` is a
  refusal, and so is every failure to get an answer (a timeout, another status, a redirect, which is never followed,
  an answer over 64 KiB or malformed). Only yeses are remembered, for at most 60 s.
- **A refused grant is not spent.** At the token endpoint the point is asked before the grant's `jti` is recorded.
- **What it learns.** Who (an agent's relay name; a person as an HMAC-SHA256 of their user ID under a key the relay
  holds, unless `POLICY_SUBJECT=plain` is chosen, and never an e-mail address unless that is chosen too), what, on
  which server, issuer or resource, and when. Never a token, grant or key. A point that is told plain IDs, or holds
  the subject key, can tell who is who: run it with the same care as the relay's log store.
- **Its settings fail closed.** Once `POLICY_DECISION_POINT` is set, a `POLICY_*` setting that cannot be used is an
  ERROR, and everything the point gates is refused until it is fixed: a relay never runs without the point it was
  told to ask.
- **What it sees is what is dialled.** A personal connection is asked about by the address and port the relay dials,
  written one way whatever the request spelled, and every session is asked about with its port.
- **With Vault or OpenBao, `issue_certificate` is advisory** unless Vault is reachable only through the relay: the
  page can sign with Vault directly (until the relay reaches Vault, or when it answers `issuer_unavailable`), and
  anyone who can reach Vault can too. Keep Vault's signing path reachable only from the relay, and rely on `connect`,
  which every session through the relay is asked about.
- **Bounded.** At most 64 questions at once, and 4 about any one subject (one more is refused, never queued), so one
  subject cannot make the point busy for the others; identical questions at once are asked once. Refusals count
  against a person's signings like certificates; only the point's own failures do not.
- **Rules must cover personal connections.** A personal connection is asked about as `addr:<address>`: a rule that
  names only server IDs does not cover it.
- **Without sign-in, closed.** `POLICY_DECISION_POINT` without sign-in refuses every session (503).

## What is not the relay's job

- **What a person may do on a server.** That is the server account and its sudo rules. A certificate's principals
  decide which accounts it opens.
- **Revoking a certificate.** Certificates are short-lived instead. A certificate, once signed, works off the relay,
  with any SSH client, on every server that trusts the CA. The access service and mesh checks cover sessions through
  the relay only: to make them binding, let only the relay reach port 22 or bind certificates to the relay's address
  (see [Make ShellSetu the only way in](../getting-started/prepare-your-servers.md#make-shellsetu-the-only-way-in)).
- **Recording session content.** The relay cannot see it. Use the server's own audit (auditd) for that; see
  [Logs and SIEM](../integrations/logs-siem.md).
- **The security of your identity provider, CA, access service and SSH servers.**

## Reporting a vulnerability

Report privately through GitHub Security Advisories; see [Security](../project/security.md).
