# Set it up

This is the whole path from nothing to a production deployment, in order. Each step switches on one part, links to
the page with the details for the system you run, and ends with a check. You can stop after any step: everything
after step 1 is optional, and each part is switched on by its own settings.

Throughout, the service is published as `https://ssh.example.com`. Replace it with your own host name.

```mermaid
flowchart LR
  s1["1. Run the relay"] --> s2["2. Connect your IdP"] --> s3["3. Connect your CA,<br/>prepare your servers"] --> s4["4. Choose the<br/>server list"] --> s5["5. Logs and SIEM"] --> s6["6. Optional:<br/>keychain, webhooks,<br/>CLI and agents"]
```

!!! tip "Incomplete settings fail closed"
    While you work through the steps, a part that is set up only halfway (say `OIDC_ISSUER` without
    `OIDC_CLIENT_ID`, or Vault without sign-in) never falls back to the trial. The relay keeps running, logs which
    setting is missing, and refuses every session, ticket and host list with 503 `misconfigured`. Read the log after
    every change.

## 1. Run the relay

ShellSetu is one image: `ghcr.io/cb-sigma/shellsetu:0.1.0`. It listens on 8080, runs as a non-root user (65532) on a
distroless base, writes nothing to disk, and needs no environment to start. TLS ends at your ingress or load
balancer, in front of it.

=== "Docker"

    ```sh
    docker run -d --name shellsetu -p 8080:8080 \
      -e PUBLIC_HOST=ssh.example.com \
      -e TRUSTED_PROXIES=10.42.0.0/16 \
      -e SSH_TARGETS=web-1=10.20.0.14,db-1=10.20.0.15 \
      ghcr.io/cb-sigma/shellsetu:0.1.0
    ```

    Put a TLS-terminating reverse proxy in front that passes the `Host` header through unchanged and supports
    WebSockets, and set `TRUSTED_PROXIES` to the address or network it connects from.

=== "Kubernetes"

    ```yaml
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: shellsetu
    spec:
      replicas: 1
      selector:
        matchLabels: {app: shellsetu}
      template:
        metadata:
          labels: {app: shellsetu}
        spec:
          containers:
            - name: shellsetu
              image: ghcr.io/cb-sigma/shellsetu:0.1.0
              ports:
                - containerPort: 8080
              env:
                - {name: PUBLIC_HOST, value: ssh.example.com}
                - {name: TRUSTED_PROXIES, value: 10.42.0.0/16}   # the network your ingress connects from
                - {name: SSH_TARGETS, value: "web-1=10.20.0.14,db-1=10.20.0.15"}
              readinessProbe:
                httpGet: {path: /health, port: 8080}
              securityContext:
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                allowPrivilegeEscalation: false
    ```

    Expose it through your ingress controller as `ssh.example.com`, with TLS, WebSocket support and the `Host`
    header passed through unchanged. A probe must use `GET /health`: every other route answers 421 to a host name
    that is not `PUBLIC_HOST`, including the pod's IP address. See [Deployment](../operations/deployment.md) for
    secrets, several replicas and shutdown.

**`PUBLIC_HOST` is required in production.** With it set, every request for another host name gets 421 (except
`GET /health`), and the relay accepts only the origin `https://ssh.example.com`. That is what stops a DNS-rebinding
page from using an administrator's browser against the relay.

**`TRUSTED_PROXIES`** names the proxy in front. Only from those addresses is `X-Forwarded-For` believed, and then its
last entry is the client address that the access service, the mesh check and the log see. The relay's port must then
be reachable only through that proxy.

**Check it works**

- `curl -fsS https://ssh.example.com/health` answers `{"status":"ok"}`.
- The page loads at `https://ssh.example.com` and lists `web-1` and `db-1`.
- The log shows the startup lines (`starting`, `listening`) and no warning about `PUBLIC_HOST`.

## 2. Connect your identity provider

Sign-in is switched on by `OIDC_ISSUER` and `OIDC_CLIENT_ID`. The page signs people in with the authorization code
flow and PKCE as a **public client** (no secret), and the relay verifies every token itself.

At your identity provider, register a single-page (public) application whose redirect URI is the page's origin with a
trailing slash, `https://ssh.example.com/`. Then:

```sh
OIDC_ISSUER=https://login.example.com/realms/acme     # exactly the token's "iss"
OIDC_CLIENT_ID=shellsetu
```

| You run | Read |
| --- | --- |
| Microsoft Entra ID | [Entra ID](../integrations/identity/entra-id.md) |
| Okta | [Okta](../integrations/identity/okta.md) |
| Keycloak | [Keycloak](../integrations/identity/keycloak.md) |
| Anything else that speaks OpenID Connect | [OpenID Connect](../integrations/identity/oidc.md), [Other providers](../integrations/identity/other-providers.md) |

Choose `OIDC_USER_CLAIM` (default `preferred_username`) with care: it is the name the access service, the log and the
built-in CA see, so it must be a claim people cannot change themselves.

**Check it works**

- `curl -fsS https://ssh.example.com/api/v1/config` shows `"signIn":{"state":"on",…}`.
- Opening the page sends you to your provider and back; the sidebar shows your name.
- `GET /api/v1/targets` without a token now answers 401.

## 3. Connect your CA, and prepare your servers

With a certificate issuer, there is nothing to import: after sign-in the tab makes an Ed25519 key, the relay has your
CA sign its public half for the signed-in person, and the certificate is renewed before it expires.

| You run | Settings | Read |
| --- | --- | --- |
| HashiCorp Vault | `VAULT_ADDR`, `VAULT_JWT_ROLE`, `VAULT_SSH_SIGN_PATH` | [Vault](../integrations/ssh-ca/vault.md) |
| OpenBao | the same, with `CERT_ISSUER=openbao` | [OpenBao](../integrations/ssh-ca/openbao.md) |
| step-ca | `STEP_CA_URL`, `STEP_CA_ROOT_FINGERPRINT` | [step-ca](../integrations/ssh-ca/step-ca.md) |
| Nothing yet | `CERT_ISSUER=local` and a CA key | [Built-in CA](../integrations/ssh-ca/built-in-ca.md), [Cloud KMS](../integrations/ssh-ca/cloud-kms.md) (experimental) |

Then **prepare your servers**: each one trusts the CA's public key, which is the only change there. No agent, no
keys per person, no `authorized_keys`:

```sh
# /etc/ssh/sshd_config.d/50-shellsetu.conf
TrustedUserCAKeys /etc/ssh/trusted_user_ca.pub
```

[Prepare your servers](prepare-your-servers.md) has the whole procedure: where the CA key comes from, which account a
certificate opens (a directory, shared accounts with `AuthorizedPrincipalsFile`, or configuration management), and
offboarding.

**Check it works**

- The identity card in the sidebar shows a certificate with its principals and a countdown to its expiry.
- The relay's log has `certificate issuer reachable` at startup and one `certificate issued` line per certificate.
- A click on a server logs straight in, and the server's own log names the certificate:
  `Accepted publickey for … ED25519-CERT SHA256:… ID … (serial 4242) CA …`.

## 4. Choose where the server list comes from

The relay only ever dials servers an administrator named. Choose one source:

| Source | When | Settings | Read |
| --- | --- | --- | --- |
| **A static list** | a handful of servers, everyone who signs in sees all of them | `SSH_TARGETS` | [Settings](../reference/settings.md#the-relay) |
| **Your mesh** | your servers are Tailscale nodes or NetBird peers | `TAILSCALE_TARGET_TAGS` or `NETBIRD_TARGET_GROUPS`, with that mesh's access check | [Tailscale](../integrations/mesh/tailscale.md), [NetBird](../integrations/mesh/netbird.md) |
| **Your platform** | something already knows who owns which server | `ACCESS_API_URL` and a token | [Backstage](../integrations/backstage.md), [Write your own](../byo/access-service.md) |

The mesh access check can also sit on top of a static list or an access service: it can only take access away, and
it ends a running session when the device loses its reach. Only one source of servers may be set; setting two (say
mesh discovery and `SSH_TARGETS`) is a broken configuration and the relay refuses everything.

**Check it works**

- The host list shows the servers you expect, and someone outside the group or team sees fewer (or none).
- With an access service or a mesh, removing a person's access ends their running session (the tab says
  *Access ended*) within one heartbeat (20 seconds) or one mesh recheck (60 seconds by default).

## 5. Turn on logs and your SIEM

The relay writes one JSON object per line to standard output. With sign-in and no access service, those lines are
the session record, so collect them.

1. Ship the relay's standard output to your log stack, as you would any container's.
2. Ship sshd's log (and, for what happens inside a session, auditd's) from your servers.
3. Set `LOG_SEARCH_URL` so each session tab has a "Show logs" link to the session in Grafana, Kibana or Splunk.

```sh
LOG_SEARCH_URL='https://grafana.example.com/explore?…{serial}…{start}…{end}'
```

Read [Logs and SIEM](../integrations/logs-siem.md) for the line format, the templates and auditd.

**Check it works**

- In your log search, `relay opened` and `relay closed` lines arrive for a test session.
- The session tab's status bar has **Show logs**, and it opens your search at that certificate's serial.

## 6. Optional parts

Each of these is independent.

- **Keychain.** Let people keep their own keys and passwords in their own folder in Vault or OpenBao (KV version 2).
  [Keychain](../integrations/keychain.md).
- **Webhooks.** Send signed `session.opened`, `session.closed` and `certificate.issued` events to your SIEM, chat or
  Backstage. [Webhooks](../integrations/webhooks.md).
- **Command-line client.** Turn on `shellsetu login` with a second public client (`OIDC_CLI_CLIENT_ID`).
  [Command-line client](../terminal-and-agents/cli.md).
- **AI agents.** Allow `shellsetu mcp` sessions within limits you set (`AGENT_ACCESS=on`, `AGENT_TARGETS`).
  [AI agents](../terminal-and-agents/ai-agents.md).

**Check it works**: each page ends with its own check.

## Before you call it production

Go through the [production checklist](production-checklist.md).
