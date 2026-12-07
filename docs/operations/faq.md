# FAQ

## Is it really free?

Yes. ShellSetu is licensed under the Apache License 2.0 and you host it yourself. There is no per-seat licence and no
paid tier.

## Do I need to install anything on my servers?

No agent. With certificates, each server's sshd needs to trust your CA (`TrustedUserCAKeys`). Without certificates, not
even that: people use keys or passwords the servers already accept. See [Prepare your servers](../getting-started/prepare-your-servers.md).

## Do I need to install anything on laptops?

No. The SSH client runs in the browser tab. The `shellsetu` command-line client is optional, for people who prefer a
terminal and for AI agents.

## Can the relay see what people type?

No. The SSH session is encrypted end to end between the tab and the server; the relay copies ciphertext. It never has
a key, a keystroke, terminal output or a file. Record what happens in a session on the server (auditd); see
[Logs and SIEM](../integrations/logs-siem.md). The one exception is AI suggestions, off by default: when a person turns
them on and asks, the relay sees the text of that one request, redacted, and passes it to the provider you chose.

## Which identity providers work?

Any OpenID Connect provider that signs tokens with RS256 and supports a public client with PKCE: Entra ID, Okta,
Keycloak and others. See [Identity providers](../integrations/identity/oidc.md).

## Do I need Vault?

No. Certificates can come from Vault, OpenBao, step-ca, or the relay's own CA key. Or none: people then log in with
keys or passwords they already have.

## Where does the server list come from?

One of: a static list (`SSH_TARGETS`), your mesh (Tailscale tags or NetBird groups), or your platform through an
access service (Backstage, or your own). See [Set it up](../getting-started/set-it-up.md#4-choose-where-the-server-list-comes-from).

## Can someone use the relay to reach things that are not SSH servers?

No. The relay dials only servers an administrator named, and carries only SSH: a port that does not answer as an SSH
server is closed before anything but the client's identification line reaches it, and nothing it sent reaches the
browser. Loopback, link-local and the relay's own addresses are never dialled on a chosen port or a personal
connection. See [Security model](../how-it-works/security-model.md).

## What happens when someone leaves?

Disable them in your identity provider: no new sign-in and no new certificate. Existing certificates expire on their
own. With an access service or a mesh check, running sessions are cut when access is withdrawn. See
[Offboarding](../getting-started/prepare-your-servers.md#offboarding).

## Does it support port forwarding, jump hosts or split panes?

No. Not included: split panes, downloading a folder as one archive, port forwarding, jump hosts.

## Can I record sessions?

Not in the relay: it cannot see inside the encrypted session. Use the server's own audit. Uploading a session
recording to the access service is listed as not built yet.

## Can I run more than one replica?

Yes, with care: tickets, the list of issued certificates and the limits are per instance. See
[Deployment](deployment.md#more-than-one-replica).

## Does it work on phones and tablets?

Yes. Up to 700 px wide (and on a touch screen less than 500 px high) the page takes a phone layout with a drawer and a
key bar (Esc, Tab, Ctrl, Alt, arrows, and more). Tablets keep the desktop layout.

## Is the key exchange post-quantum?

Where the server offers it. The client offers the hybrid `mlkem768x25519-sha256` first, and the status bar marks each
session **Post-quantum** or **Classical**.

## Can AI agents use it?

Yes, through `shellsetu mcp`, inside limits you set on the relay. Agent access is off until you turn it on. See
[AI agents](../terminal-and-agents/ai-agents.md).

## Where do I report a security problem?

Privately, through GitHub Security Advisories. See [Security](../project/security.md).
