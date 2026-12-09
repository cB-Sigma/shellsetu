# Integrations

ShellSetu does not bring its own users, CA, network or audit store. It uses yours. Each integration below is optional,
is switched on by its own settings, and needs nothing installed on your servers beyond a trusted CA for certificates.

| Area | The system you already run | What ShellSetu does with it |
| --- | --- | --- |
| **Sign-in** | [Entra ID](identity/entra-id.md), [Okta](identity/okta.md), [Keycloak](identity/keycloak.md), or [any OpenID Connect provider](identity/oidc.md) | signs people in (authorization code with PKCE, a public client); the relay verifies every token itself |
| **SSH CA** | [Vault](ssh-ca/vault.md), [OpenBao](ssh-ca/openbao.md), [step-ca](ssh-ca/step-ca.md), or [its own CA key](ssh-ca/built-in-ca.md) (optionally in [AWS KMS, Google Cloud KMS or Azure Key Vault](ssh-ca/cloud-kms.md), experimental) | has a short-lived certificate signed for a key made in the tab; [sshd](ssh-ca/sshd.md) only needs `TrustedUserCAKeys` |
| **Keychain** | [Vault or OpenBao KV version 2](keychain.md) | keeps each person's own keys and passwords in their own folder, never on the relay |
| **Mesh network** | [Tailscale](mesh/tailscale.md), [NetBird](mesh/netbird.md) | can veto any session by device and reach; can list the servers from tags or groups |
| **Your platform** | [Backstage](backstage.md), or [your own access service](../byo/access-service.md) | lists each person's servers, authorizes every session, keeps the record, and cuts sessions it withdraws |
| **Policy** | [an AuthZEN 1.0 PDP or Open Policy Agent](policy.md) | asks it before a token, a session or a certificate, after the relay's own rules: it can only say no |
| **Logs and SIEM** | [Loki and Grafana, Kibana, Splunk, auditd](logs-siem.md), any [webhook receiver](webhooks.md) | a JSON audit log, a "Show logs" link at the certificate serial, and signed session events |

## How they combine

- **Sign-in comes first.** Certificates, an access service, a mesh check and agents all need sign-in. Set one of them
  without `OIDC_ISSUER` and the relay refuses everything until you fix it.
- **One source of servers.** `SSH_TARGETS`, an access service, or mesh discovery. Never two.
- **Checks only narrow.** The mesh check and the external policy run after the relay's own decision and can only take access away. A
  setting that cannot be read turns its feature off, never wider.
- **Each one fails closed.** An unreachable issuer, access service, mesh or policy decision point means "no", never "yes".

Not on the list? [Bring your own system](../byo/access-service.md): the access service API, the webhook and the log
search link are small, documented contracts.
