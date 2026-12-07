# NetBird

Your servers and your people's devices are already peers in NetBird, and its policies already say which peers may
reach which. ShellSetu asks NetBird's management API before every decision: is the browser's device a peer of the
signed-in person, and may it reach this server? It can only take access away, and a running session ends when the
reach is withdrawn.

## What it gives you

- **A device check**: a sign-in used on someone else's laptop opens nothing.
- **NetBird's own policies decide reach** (`accessible-peers`). The relay evaluates no policy itself.
- **Revocation of running sessions**: every `MESH_RECHECK_EVERY` (60 seconds by default) a "no" closes the session
  with 4004.
- **Optionally, the server list itself**, from the peers in groups you name (`NETBIRD_TARGET_GROUPS`).

## Prerequisites

- [Sign-in](../identity/oidc.md) on, and NetBird users whose e-mail address equals a sign-in claim
  (`MESH_IDENTITY_CLAIM`, `email` by default; NetBird usually takes it from the same identity provider).
- NetBird running beside the relay (a sidecar in its pod or network namespace), so it can dial the servers' NetBird
  addresses, and people reaching the relay **over NetBird** (or set `NETBIRD_DEVICE=user`, below).
- Servers listed by their NetBird IP addresses.
- Not Tailscale at the same time: the relay asks one mesh.

## Setup in NetBird

**1. A service user with the Auditor role.** In the NetBird dashboard: **Team → Service Users → Create service user**,
role **Auditor** (or Admin). The User role sees only its own peers, so every person would be refused with
`DEVICE_UNKNOWN`. Auditor reads peers, users and accessible peers without being able to change anything.

**2. A personal access token** for that service user. It expires after the 1 to 365 days you choose: **put a reminder
in your calendar** a week or two before.

**3. The group IDs.** The relay takes group **IDs**, never names:

```sh
curl -fsS -H "Authorization: Token $NETBIRD_API_TOKEN" https://api.netbird.io/api/groups \
  | jq -r '.[] | "\(.id)\t\(.name)"'
```

Use your management server's address instead of `api.netbird.io` if you host NetBird yourself.

**4. Policies.** Your NetBird policies already decide which people's peers may reach which servers. Keep them as they
are; the relay reads their result.

## ShellSetu settings

```sh
NETBIRD_API_URL=https://api.netbird.io
NETBIRD_API_TOKEN=<service user's token>              # a secret
NETBIRD_SERVER_GROUPS=<group-id-servers>
# optional:
NETBIRD_TARGET_GROUPS=<group-id-prod>,<group-id-staging>   # list servers from these groups instead of SSH_TARGETS
NETBIRD_DEVICE=peer                                   # the default
MESH_IDENTITY_CLAIM=email                             # the default
MESH_API_RATE=100/min                                 # the default
TRUSTED_PROXIES=10.42.0.0/16                          # the network your ingress connects from
```

| Setting | Default | What it does |
| --- | --- | --- |
| `NETBIRD_API_URL` | unset | **switches the NetBird check on** (needs sign-in): the management API origin, https, no path |
| `NETBIRD_API_TOKEN` | unset | the service user's token, sent as `Authorization: Token <token>` to that origin only. Required, a secret |
| `NETBIRD_SERVER_GROUPS` | unset | group IDs whose peers are servers; a target that is no peer in them is `NOT_A_SERVER`. Required |
| `NETBIRD_TARGET_GROUPS` | unset | group IDs whose peers are the server list. Each must also be in a server group to be reachable |
| `NETBIRD_DEVICE` | `peer` | `peer`: the address the browser connects from must be the person's own peer. `user`: any of the person's peers counts (weaker, for a relay not reached over NetBird; logged at startup) |
| `MESH_IDENTITY_CLAIM` | `email` | the sign-in claim compared with the NetBird user's e-mail (ASCII case ignored, nothing else). At Entra ID prefer `upn` or `preferred_username` |
| `MESH_REQUIRE_EMAIL_VERIFIED` | `true` for `email` outside Entra ID | whether a token must say `"email_verified": true` |
| `MESH_CACHE_TTL` | `30s` | how old an answer the host list may use (`0s` to `120s`) |
| `MESH_RECHECK_EVERY` | `60s` | how often running sessions are asked about again (`10s` to `300s`) |
| `MESH_SILENCE_LIMIT` | `2m30s` by default | how long a session lasts without an answer before it is closed with 4005 |
| `MESH_API_RATE` | `100/min` | the relay's own budget of NetBird API requests (`1/min` to `1200/min`); half is kept for rechecks |

**`TRUSTED_PROXIES`** must not name a network from which people's devices reach the relay directly. The relay warns
when it overlaps NetBird's `100.64.0.0/10`; check it yourself if you changed that range or use NetBird's IPv6.

## What is asked

1. **The device**: the peer whose NetBird IP is the address the browser connected from (`GET /api/peers`). None, or
   one whose login expired or awaits approval: `DEVICE_UNKNOWN`.
2. **Its owner**: the peer's NetBird user (`GET /api/users`) is an active person (not a service user, not blocked)
   whose e-mail equals the sign-in claim. Otherwise `IDENTITY_MISMATCH`.
3. **The server**: the target's address is a peer in one of `NETBIRD_SERVER_GROUPS`. Otherwise `NOT_A_SERVER`.
4. **The reach**: that peer is among the device's accessible peers (`GET /api/peers/{id}/accessible-peers`).
   Otherwise `NOT_REACHABLE`.

Tickets and sessions share reads at most 5 seconds old: a revocation reaches new sessions within 5 seconds and running
ones at the next recheck.

### Capacity

Several relays in front of one NetBird account share NetBird's own rate limit (NetBird cloud: 120 requests a minute),
so their `MESH_API_RATE` budgets together must stay under it. With the defaults, rechecks always get their answers for
up to 48 devices with running sessions. To size for more, raise `MESH_API_RATE` as far as NetBird allows, or lengthen
`MESH_RECHECK_EVERY`. The guide's [Capacity](../../GUIDE.md#mesh-access-check-netbird) section has the arithmetic.

## Check it works

1. The log at startup: `mesh gate on` (with `discovery=true` if you set `NETBIRD_TARGET_GROUPS`).
2. Sign in from your NetBird peer: the host list shows only servers your peer may reach.
3. Open a session, then turn off the NetBird policy that allows it: within one recheck the tab shows *Access ended*
   (4004), and the log has `relay sessions cut by the mesh`.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Everyone gets `DEVICE_UNKNOWN`, no error in the log | the service user has the User role; give it Auditor |
| Everyone gets `DEVICE_UNKNOWN` | people reach the relay through a proxy not in `TRUSTED_PROXIES`, or not over NetBird (consider `NETBIRD_DEVICE=user`) |
| Everyone gets `IDENTITY_MISMATCH` | the sign-in claim is not the NetBird e-mail, or `email_verified` is missing (Entra ID); look for `a sign-in carries no identity the mesh can match` |
| 503 everywhere and `mesh token refused` (ERROR) once a minute | the token expired or was revoked: create a new one, set it, restart |
| 503 `access_unavailable` under load, `mesh rate limit reached` | the budget is spent; see Capacity |
| `mesh discovery target unmatched` | a target group has no peer: check the ID |

## Limits

- `accessible-peers` is not port-aware; NetBird's firewall on the server applies to the relay's own peer.
- Whether `accessible-peers` honours posture checks is not yet verified: enforce posture in NetBird's firewall too.
- Each check reads the whole peer list; on accounts with thousands of peers, answers are several megabytes (32 MB is
  the limit).
- A personal access token cannot be renewed: replace it and restart.
