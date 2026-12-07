# Tailscale

Your servers and your people's devices are already on your tailnet, and its policy file already says who may reach
what. ShellSetu asks the `tailscaled` running beside the relay before every decision: is the browser's device a node
of the signed-in person, and does the policy grant it this server? It can only take access away, and a running
session ends when the grant is withdrawn.

## What it gives you

- **A device check**: a sign-in used on someone else's laptop opens nothing.
- **Your policy decides reach**, through an app capability in your tailnet policy file. The relay evaluates no
  policy itself.
- **Revocation of running sessions**: every `MESH_RECHECK_EVERY` (60 seconds by default) a "no" closes the session
  with 4004.
- **Optionally, the server list itself**, from nodes with the tags you name (`TAILSCALE_TARGET_TAGS`).
- No API token: the relay reads tailscaled's LocalAPI over a unix socket.

## Prerequisites

- [Sign-in](../identity/oidc.md) on. Tailscale's login names must match a sign-in claim (`MESH_IDENTITY_CLAIM`, `email`
  by default), so the same identity provider (or the same people) on both sides.
- A `tailscaled` beside the relay (a sidecar in its pod or network namespace), with **kernel networking**, tagged.
- People reach the relay **over the tailnet**, and the servers are listed by their Tailscale IP addresses or tags.
- Not NetBird at the same time: the relay asks one mesh.

## Setup in Tailscale

### The policy file

Three things in the tailnet policy file:

```jsonc
"tagOwners": {"tag:shellsetu-relay": ["group:admins"]},
"grants": [
  // People reach the relay's page and WebSocket at all (its https port).
  {"src": ["group:ops", "autogroup:member"], "dst": ["tag:shellsetu-relay"], "ip": ["tcp:443"]},
  // The relay dials the servers on port 22 (and on any other port SSH_TARGETS or the access service names).
  {"src": ["tag:shellsetu-relay"], "dst": ["tag:prod", "tag:staging", "100.101.102.103"], "ip": ["tcp:22"]},
  // Which servers each person may open through the relay: the capability, one grant per set of servers.
  {"src": ["group:ops"], "dst": ["tag:shellsetu-relay"],
   "app": {"example.com/cap/shellsetu": [{"targets": ["tag:prod", "100.101.102.103"]}]}},
  {"src": ["autogroup:member"], "dst": ["tag:shellsetu-relay"],
   "app": {"example.com/cap/shellsetu": [{"targets": ["tag:staging"]}]}}
]
```

- Each capability value is exactly `{"targets": [...]}`: one key, spelled so, holding strings. A target is a
  Tailscale IP address (no network) or a tag. Anything else (`ports`, a network, a DNS name, `*`, `group:`) makes that
  device's capability unusable: its decisions are refused with 503, never read as narrower or wider.
- Name the capability on a domain you own (`<domain>/cap/<name>`, lowercase); `tailscale.com` and `tailscale.io` are
  Tailscale's.
- The capability limits only what the relay does. A certificate, once signed, works on any server that trusts the CA
  from any device the network lets reach it, so keep the tailnet's `ip` grants to port 22 no wider than the
  capability.

### The relay's node

Enrol the relay's `tailscaled` with a **pre-authorized, non-ephemeral, single-use auth key** tagged
`tag:shellsetu-relay`, so that its identity is not a person's. Do not run it with `--shields-up`.

Run it with a TUN device. In the official image that is `TS_USERSPACE=false`, with the `NET_ADMIN` capability and
`/dev/net/tun`. In userspace networking (the image's default) every tailnet connection reaches the relay from
`127.0.0.1`, so no device is known.

Share its LocalAPI socket with the relay's container only, in a directory only root and the relay's user can enter.
A sketch for Kubernetes:

```yaml
      volumes:
        - name: tailscale-socket
          emptyDir: {}
      containers:
        - name: tailscale
          image: tailscale/tailscale:<version>
          env:
            - {name: TS_USERSPACE, value: "false"}
            - {name: TS_SOCKET, value: /var/run/tailscale/tailscaled.sock}
            - {name: TS_EXTRA_ARGS, value: "--advertise-tags=tag:shellsetu-relay"}
            - name: TS_AUTHKEY
              valueFrom: {secretKeyRef: {name: tailscale-auth, key: authkey}}
          securityContext:
            capabilities: {add: [NET_ADMIN]}
          volumeMounts:
            - {name: tailscale-socket, mountPath: /var/run/tailscale}
        - name: shellsetu
          image: ghcr.io/cb-sigma/shellsetu:0.1.0
          env:
            - {name: TAILSCALE_LOCALAPI_SOCKET, value: /var/run/tailscale/tailscaled.sock}
            - {name: TAILSCALE_CAPABILITY, value: example.com/cap/shellsetu}
          volumeMounts:
            - {name: tailscale-socket, mountPath: /var/run/tailscale, readOnly: true}
```

Adapt it to how you run tailscaled (state, `/dev/net/tun`, the image's version); what ShellSetu needs is only the
socket, kernel networking and the tag.

## ShellSetu settings

```sh
TAILSCALE_LOCALAPI_SOCKET=/var/run/tailscale/tailscaled.sock
TAILSCALE_CAPABILITY=example.com/cap/shellsetu
# optional:
TAILSCALE_TARGET_TAGS=tag:prod,tag:staging      # list the servers from these tags instead of SSH_TARGETS
MESH_IDENTITY_CLAIM=email                       # the default
MESH_RECHECK_EVERY=60s                          # the default, 10s to 300s
TRUSTED_PROXIES=10.42.0.7                       # the proxy in front, by its own address
```

| Setting | Default | What it does |
| --- | --- | --- |
| `TAILSCALE_LOCALAPI_SOCKET` | unset | **switches the Tailscale check on** (needs sign-in): the absolute path of the socket |
| `TAILSCALE_CAPABILITY` | unset | the app capability naming the servers, `<domain>/cap/<name>`. Required |
| `TAILSCALE_TARGET_TAGS` | unset | tags whose nodes are the server list ([servers found in the mesh](../../GUIDE.md#servers-found-in-the-mesh)); not with `SSH_TARGETS` or an access service |
| `MESH_IDENTITY_CLAIM` | `email` | the sign-in claim compared with the node owner's login name (ASCII case ignored, nothing else) |
| `MESH_REQUIRE_EMAIL_VERIFIED` | `true` for `email` outside Entra ID | whether the token must say `"email_verified": true` |
| `MESH_RECHECK_EVERY` | `60s` | how often running sessions are asked about again |
| `MESH_SILENCE_LIMIT` | `2m30s` by default | how long a running session lasts without an answer before it is closed with 4005 |

**`TRUSTED_PROXIES`** must name the proxy in front by its own address. An entry overlapping `100.64.0.0/10`,
`fd7a:115c:a1e0::/48` or loopback is a broken configuration with the Tailscale check on: any node in it could name
another's address in `X-Forwarded-For`. So a proxy on the relay's own host, or `tailscale serve`, in front of the relay
is not supported.

## What is asked

For each decision (the host list, a ticket, the session's opening, a certificate, and every recheck), once tailscaled
says it is `Running`:

1. **The device**: `WhoIs` of the address the browser connected from must be a node that has that address as its
   own. Otherwise `DEVICE_UNKNOWN`.
2. **Its owner**: a person (not a tagged node, not shared in), whose login name equals the sign-in's
   `MESH_IDENTITY_CLAIM`. Otherwise `IDENTITY_MISMATCH`.
3. **The server**: a node of this tailnet that has the target's address as its own. Otherwise `NOT_A_SERVER`.
4. **The reach**: the capability the device has towards the relay names the server, by address or tag. Otherwise
   `NOT_REACHABLE`.

Nothing is cached past one decision or one recheck round, and no API budget is spent. A person may cause 30 decisions
a minute.

## Check it works

1. The log at startup: `mesh gate on` (with `discovery=true` if you set `TAILSCALE_TARGET_TAGS`).
2. Sign in from a tailnet device: the host list shows only the servers your grant names.
3. Open a session, then take the server out of your grant: within one recheck the tab shows *Access ended* (4004), and
   the log has `relay sessions cut by the mesh`.
4. Sign in from a device that is not yours, or not over the tailnet: the page says the device is unknown.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Everyone gets `DEVICE_UNKNOWN`, and the log says `the mesh sees a loopback client address …` | tailscaled runs in userspace networking: set `TS_USERSPACE=false` with `NET_ADMIN` and `/dev/net/tun` |
| Everyone gets `DEVICE_UNKNOWN` | people reach the relay through a proxy not in `TRUSTED_PROXIES`, or not over the tailnet |
| Everyone gets `IDENTITY_MISMATCH` | login names differ from the sign-in claim (a GitHub or Google login on Tailscale); look for `a sign-in carries no identity the mesh can match` |
| Every server is `NOT_REACHABLE` | the relay runs with `--shields-up`, or the capability's name differs from `TAILSCALE_CAPABILITY` |
| 503 `access_unavailable` and `mesh unreachable` naming a capability | the grant's value is not exactly `{"targets": [...]}` |
| 503 everywhere, `misconfigured` | one setting without the other, a relative socket path, a capability without `/cap/`, or `TRUSTED_PROXIES` overlapping the tailnet or loopback |

## Limits

- No `user` mode: the device proof cannot be dropped.
- Servers are addresses and tags only: no networks behind subnet routers, no DNS names.
- When tailscaled cannot reach the coordination server, it answers from its last network map: a grant taken away is
  not seen until it is back in touch. Watch the relay node's connection as you would any node's.
- Checked against Tailscale's LocalAPI shapes, not yet against a live tailnet. Headscale is untested.
