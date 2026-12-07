# Production checklist

Go through this before people rely on ShellSetu. Every item is something the relay or its documentation asks of an
operator.

## The relay

- [ ] **`PUBLIC_HOST` is set** to the one host name people use. Without it the relay's origin rule rests on the
      request's own `Host` header, and a warning is logged at startup.
- [ ] **TLS ends at the ingress**, which passes the `Host` header through unchanged and supports WebSockets. The
      page's origin is `https://<PUBLIC_HOST>`.
- [ ] **`TRUSTED_PROXIES` names the proxy in front**, and the relay's port is reachable only through it. A device
      inside `TRUSTED_PROXIES` that reaches the relay directly could write any address in `X-Forwarded-For`.
- [ ] **Probes use `GET /health`**: every other route answers 421 to a host name other than `PUBLIC_HOST`.
- [ ] **`RELAY_MAX_SESSIONS`** (default 64) fits your team. Limits are per instance.
- [ ] **Sign-in is on** (`OIDC_ISSUER`, `OIDC_CLIENT_ID`), or the page is reachable only by the intended people. In
      the trial, anyone who can reach the page can use the relay.
- [ ] **The log has no warnings left** after startup. A part set up halfway is logged once as an error and makes the
      relay refuse everything (503 `misconfigured`).

## Identity

- [ ] **`OIDC_USER_CLAIM` is a claim people cannot change themselves.** Entra ID's `preferred_username` can be set
      by an administrator or a guest's home tenant: see [Entra ID](../integrations/identity/entra-id.md).
- [ ] **`OIDC_MAX_AUTH_AGE`** is set if you want to bound how old a sign-in may be (the token then needs `auth_time`).

## Certificates

- [ ] The issuer is **reachable**: the log says `certificate issuer reachable`.
- [ ] **Principals are narrow.** With Vault, the role decides; with the built-in CA, avoid `root` in
      `LOCAL_CA_PRINCIPALS` unless `LOCAL_CA_REQUIRED_CLAIM` limits who gets a certificate (the relay warns).
- [ ] **Certificate lifetimes are short.** There is no revocation list with the built-in CA: keep `LOCAL_CA_TTL`
      short (default 8h).
- [ ] With Vault or OpenBao, the **JWT role is also restricted at Vault** (for example `token_bound_cidrs`): while
      the relay cannot reach Vault, the page signs with Vault itself, and anyone holding the token can do the same.
- [ ] With the built-in CA, the **key file is readable by the relay alone** (mode `0400`; the relay refuses a file
      others may read).

## Servers and access

- [ ] **ShellSetu is the only way in:** port 22 on your servers accepts only the relay, or every certificate carries
      the relay's address in `source-address`. Otherwise access removed in your platform or network does not stop a
      certificate used directly. See [Make ShellSetu the only way in](prepare-your-servers.md#make-shellsetu-the-only-way-in).

- [ ] Every server's sshd **trusts only the CA it should** (`TrustedUserCAKeys`), and its principals map to the
      accounts you intend.
- [ ] **`SSH_ALLOWED_NETWORKS` is unset**, or names only networks that hold no server you rely on the access service
      to protect. Personal connections are neither authorized nor recorded by the access service.
- [ ] With an **access service**, it decides again at `sessions`, refuses another server's port there, and ends
      sessions no relay has reported for 2 minutes. See [Write an access service](../byo/access-service.md).
- [ ] With a **mesh check**, the NetBird token's expiry is in your calendar, or tailscaled runs with kernel
      networking. See [NetBird](../integrations/mesh/netbird.md), [Tailscale](../integrations/mesh/tailscale.md).

## Records

- [ ] The relay's **standard output is collected** and kept. Without an access service it is the only record of who
      opened which session (with the webhook, if you set one).
- [ ] **sshd's log is collected** from every server, so the certificate serial links a relay session to the login.
- [ ] **Retention and access** to the logs and events are decided: they name people and their addresses (personal
      data). `LOG_CLIENT_ADDRESS=truncated` or `off` writes less. Say in your privacy notice that sessions are logged.
- [ ] The **webhook secret** is set if you send events (`EVENTS_WEBHOOK_SECRET`, at least 32 characters).

## Secrets

These settings are secrets; set them from your secret store, never in a manifest in plain text:
`ACCESS_API_TOKEN`, `ACCESS_API_CLIENT_SECRET`, `NETBIRD_API_TOKEN`, `EVENTS_WEBHOOK_SECRET`, `AI_API_KEY` (or
`AI_API_KEY_FILE`), and the built-in CA's key file and passphrase file. Nothing in `VITE_*` may be secret: it reaches
the browser.

## Optional parts

- [ ] **Agents** stay off unless you mean them to be on (`AGENT_ACCESS`). If on, `AGENT_TARGETS` is as narrow as it
      can be. See [AI agents](../terminal-and-agents/ai-agents.md).
- [ ] **AI suggestions** stay off unless you chose a provider (`AI_PROVIDER`). They send terminal text the person
      selects to that provider, after redaction.
