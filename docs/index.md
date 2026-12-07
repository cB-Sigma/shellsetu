---
title: ShellSetu
description: Free, self-hosted SSH in a browser tab that plugs into what your company already runs.
---

# ShellSetu

**Free, self-hosted SSH in a browser tab, wired into what you already run: your identity provider, your Vault, your
network, your platform and your logs.**

![A 40-second tour: sign in with your identity provider, Vault signs a short-lived certificate, SSH in a browser tab, the network decides who reaches what, your platform (here Backstage) decides who gets which server, and every session lands in your logs](media/shellsetu-tour.webp){ width="800" }

## Watch the demo

<video controls playsinline preload="metadata" width="100%" poster="media/shellsetu-tour.webp">
  <source src="media/video/shellsetu-demo.mp4" type="video/mp4">
  <track kind="captions" src="media/video/shellsetu-demo.vtt" srclang="en" label="English" default>
  <a href="https://github.com/cB-Sigma/shellsetu/blob/demo-media/shellsetu-demo.mp4">Watch the 2-minute demo</a>
</video>

**Your platform decides access, shown with Backstage** (1 min)

<video controls playsinline preload="metadata" width="100%" poster="media/backstage-catalog-servers.webp">
  <source src="media/video/shellsetu-access-demo.mp4" type="video/mp4">
  <track kind="captions" src="media/video/shellsetu-access-demo.vtt" srclang="en" label="English">
  <a href="https://github.com/cB-Sigma/shellsetu/blob/demo-media/shellsetu-access-demo.mp4">Watch it on GitHub</a>
</video>

Giving people a shell on a server usually means VPN clients, SSH keys copied onto laptops, a spreadsheet of who has
access, and often a paid access product on top. You already own the pieces: an identity provider, almost certainly
Vault, and probably an internal network. ShellSetu connects them and gives your team SSH in a browser tab, in a
terminal, and to AI agents. It is free (Apache-2.0) and you host it yourself.

**No new vendor, no per-seat licence, nothing to install on laptops, nothing but a trusted CA on your servers.**

## Plugs into what you already run

Each integration is optional, and none needs a ShellSetu agent on your servers.

<div class="grid cards" markdown>

-   :material-account-key: **Your identity provider**

    ---

    People sign in with Entra ID, Okta, Keycloak or any other OpenID Connect provider. The relay verifies every
    token itself.

    [:octicons-arrow-right-24: Identity providers](integrations/identity/oidc.md)

-   :material-certificate: **Your SSH CA**

    ---

    Vault, OpenBao or step-ca signs a short-lived certificate for a key made in the tab. Or the relay holds a CA key
    of its own. Nothing to import, nothing to hand out.

    [:octicons-arrow-right-24: SSH certificate authority](integrations/ssh-ca/index.md)

-   :material-lan: **Your network**

    ---

    Tailscale or NetBird can veto any session: the person's device must be allowed to reach the server, and access
    removed there ends running sessions at the next recheck.

    [:octicons-arrow-right-24: Tailscale](integrations/mesh/tailscale.md) · [NetBird](integrations/mesh/netbird.md)

-   :material-view-dashboard: **Your platform**

    ---

    Whatever already knows who owns which server (Backstage, a catalog, an in-house portal) decides who may open
    it, through one small access service API.

    [:octicons-arrow-right-24: Backstage](integrations/backstage.md) · [Write your own](byo/access-service.md)

-   :material-text-search: **Your logs and SIEM**

    ---

    The certificate serial is in the relay's audit log and in sshd's log, so one search finds the whole session.
    A "Show logs" link opens Grafana/Loki, Kibana or Splunk at that serial.

    [:octicons-arrow-right-24: Logs and SIEM](integrations/logs-siem.md) · [Webhooks](integrations/webhooks.md)

-   :material-robot: **Your terminal and your AI agents**

    ---

    The `shellsetu` command-line client and its MCP server use the relay exactly as the page does, with the same
    sign-in, access checks and audit trail. Agents are off until you allow them.

    [:octicons-arrow-right-24: Command-line client](terminal-and-agents/cli.md) · [AI agents](terminal-and-agents/ai-agents.md)

</div>

## How it works, in one picture

The SSH client is Go compiled to WebAssembly and runs **in the page**, so the session is encrypted end to end between
the tab and your server. The small Go relay beside it only copies bytes, and only to servers your systems allow.

```mermaid
flowchart LR
  subgraph clients["Your people and agents"]
    tab["Browser tab<br/>(SSH client in WebAssembly)"]
    cli["shellsetu CLI"]
    mcp["shellsetu mcp<br/>(AI agent)"]
  end
  relay["ShellSetu relay<br/>copies encrypted bytes,<br/>named servers only"]
  sshd["Your servers<br/>(sshd)"]
  tab -- "WebSocket" --> relay
  cli -- "WebSocket" --> relay
  mcp -- "WebSocket" --> relay
  relay -- "TCP, SSH only" --> sshd
```

Read [What is ShellSetu?](what-is-shellsetu.md) next, or go straight to [Try it](getting-started/try-it.md).

## Where to go next

<div class="grid cards" markdown>

-   [:octicons-rocket-24: **Try it**](getting-started/try-it.md): one `docker run`, no settings.
-   [:octicons-checklist-24: **Set it up**](getting-started/set-it-up.md): from zero to production, step by step.
-   [:octicons-server-24: **Prepare your servers**](getting-started/prepare-your-servers.md): one `TrustedUserCAKeys` line, and what a certificate looks like.
-   [:octicons-shield-check-24: **Security model**](how-it-works/security-model.md): what the relay will and will not do.
-   [:octicons-gear-24: **Settings**](reference/settings.md): every setting, grouped by area.

</div>
