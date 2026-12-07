# Backstage

Your Backstage catalog already knows your servers and which team owns each. With the ShellSetu plugins, that is what
decides who may open which server: a server is a catalog `Resource` owned by a team, a person may open the servers
their teams own, and removing them from the team cuts their running session. The catalog also shows every session.

The three plugins live in the repository under
[`contrib/backstage-plugin-shellsetu`](https://github.com/cb-sigma/shellsetu/tree/main/contrib/backstage-plugin-shellsetu)
and are published to npm under Apache-2.0.

| Package | What it does | Needs |
| --- | --- | --- |
| `backstage-plugin-shellsetu-backend` | receives the relay's signed [webhook](webhooks.md) and keeps sessions and certificates | the relay's webhook; nothing else |
| `backstage-plugin-shellsetu-access-backend` | ShellSetu's [access service](../byo/access-service.md), answered from the catalog, and the record of every session | sign-in on the relay |
| `backstage-plugin-shellsetu` | the **ShellSetu sessions** page, and the **SSH access** and **SSH sessions** tabs | the backends |

Use the sessions backend and the frontend for an audit view of any relay; add the access backend to decide access
from the catalog.

## Prerequisites

- Backstage **1.57 or later**, with the **new backend system** and the **new frontend system**.
- For the access backend: [sign-in](identity/oidc.md) on the relay, and catalog users whose `spec.profile.email` is
  the relay's user claim.

!!! danger "The access backend is in the access path to your servers"
    It refuses everything until you say which catalog locations servers, users and groups may come from, and you must
    also restrict who can write those entities. Read [Securing the catalog](#securing-the-catalog) before you enable
    it.

## The access backend

### Servers in the catalog

```yaml
apiVersion: backstage.io/v1alpha1
kind: Resource
metadata:
  name: pay-1
  annotations:
    shellsetu.io/host: 10.20.0.14          # required: an IP address or DNS name, what the relay dials
    shellsetu.io/port: '2222'              # optional, 1 to 65535; 22 when absent
    shellsetu.io/access-groups: team-sre   # optional: more groups whose members may open it
spec:
  type: ssh-server
  owner: group:team-payments               # must be a group
```

The target ID the relay sees is the entity reference, `resource:default/pay-1`. **A person may open a server** when
the catalog `User` whose `spec.profile.email` is the relay's verified user claim is a **direct member** of the owner
group or of an access group. Group nesting is not followed. The catalog is read on every request.

### Install

```sh
yarn --cwd packages/backend add backstage-plugin-shellsetu-access-backend
```

```ts
// packages/backend/src/index.ts
backend.add(import('backstage-plugin-shellsetu-access-backend'));
```

```yaml
# app-config.yaml
shellsetuAccess:
  relayToken: ${SHELLSETU_ACCESS_TOKEN}     # openssl rand -hex 32; at least 32 characters
  trust:
    servers:
      locations: [url:https://git.example.com/infra/catalog/blob/main/servers.yaml]
    people:
      locations: [url:https://git.example.com/infra/catalog/blob/main/org.yaml]
      membershipFrom: group                 # the default; or "either"
  readAll:
    groups: [group:default/security-auditors]
  allowedHosts: [10.20.0.0/16, '*.servers.example.com']   # optional
  allowChosenPorts: false                                 # the default
```

### On the relay

```sh
ACCESS_API_URL=https://backstage.example.com/api/shellsetu-access
ACCESS_API_TOKEN=<the same token>
```

The access backend accepts **only the static token**, not the relay's OAuth 2.0 client credentials.

### Trust

An entity counts only when the catalog says it came from where you said: its `backstage.io/managed-by-origin-location`
is one of `locations`, **and** its `backstage.io/managed-by-location` is one of `locations` or `subLocations`.
Namespaces can only narrow this; a namespace alone is never trusted. With `membershipFrom: group` (the default) a
membership counts only when the trusted group lists the user itself in `spec.members`.

### Securing the catalog

- **Limit what each location may emit** with `catalog.rules`, so only your org and server files contain `User`,
  `Group` and `Resource`:

    ```yaml
    catalog:
      rules:
        - allow: [Component, System, API, Location]
      locations:
        - type: url
          target: https://git.example.com/infra/catalog/blob/main/org.yaml
          rules:
            - allow: [User, Group]
        - type: url
          target: https://git.example.com/infra/catalog/blob/main/servers.yaml
          rules:
            - allow: [Resource]
    ```

- **Protect those files** with branch protection and reviews, or use an org provider for users and groups and trust
  its origin location.
- **Register your trusted locations first** and alert on catalog conflicts: an entity reference belongs to whichever
  location registered it first.
- **Restrict who may register or change locations** (`catalog.location.create`, `catalog.location.delete`,
  `catalog.entity.refresh`).

### Ports

By default a session must use the server's own port; any other is refused (`403 NOT_REACHABLE`). With
`allowChosenPorts: true` a person may choose another, except one where the same machine is another known server.

## The sessions backend

```sh
yarn --cwd packages/backend add backstage-plugin-shellsetu-backend
```

```ts
backend.add(import('backstage-plugin-shellsetu-backend'));
```

```yaml
shellsetu:
  webhookSecret: ${SHELLSETU_WEBHOOK_SECRET}   # the relay's EVENTS_WEBHOOK_SECRET, at least 32 characters
  readAll:
    users: [user:default/grace]                # optional: who may read everyone's records (users only)
```

On the relay:

```sh
EVENTS_WEBHOOK_URL=https://backstage.example.com/api/shellsetu/events
EVENTS_WEBHOOK_SECRET=<the same secret>         # openssl rand -hex 32
```

It verifies each event's signature exactly as [Webhooks](webhooks.md) describes, keeps a repeat once, and answers `204`
to event types it does not know.

## The frontend

```sh
yarn --cwd packages/app add backstage-plugin-shellsetu
```

With `app.packages: all` it is discovered; otherwise add it to `createApp({ features: [...] })`. Optionally, a "Logs"
link on each session:

```yaml
shellsetu:
  sessionTrailUrl: https://grafana.example.com/d/ssh-session-trail/ssh-session-trail?var-serial={serial}&var-host={host}&from={from}&to={to}
```

Its placeholders are `{serial}`, `{host}`, `{user}`, `{session}`, and `{from}` and `{to}` (the session's start and
end in Unix milliseconds, widened by a minute). Without the access backend, the two entity tabs say that the access
service is not installed; disable `entity-content:shellsetu/ssh-access` and `entity-content:shellsetu/ssh-sessions` to
remove them.

## Who sees what

By default everyone sees only their own sessions. Reading everyone's is an explicit opt-in in each backend
(`shellsetu.readAll.users`, `shellsetuAccess.readAll`) that an allow-all permission policy cannot grant, plus the
permissions `shellsetu.sessions.read` and `shellsetu.access.sessions.read` when the permission framework is on.

## Check it works

1. Without trust settings or a token, the access backend logs why at error level and answers every relay request
   `503`: the relay allows nothing. Fix the settings first.
2. With them, sign in to ShellSetu as a member of `team-payments`: the host list has `pay-1`.
3. Open `pay-1`'s **SSH access** tab in Backstage: you are listed through `team-payments`, with your live session and
   its certificate serial.
4. Remove yourself from the team in the catalog file: once the catalog has processed it, your next session is refused
   and the running one is cut at the relay's next heartbeat.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Every relay request answered `503` | no usable `relayToken`, no trusted locations, or an invalid setting; the backend's log says which |
| The host list is empty for a person | no trusted `User` with that `spec.profile.email`, or the group does not list them itself (`membershipFrom`) |
| `403 IDENTITY_MISMATCH` from `targets` | the user claim is not exactly one e-mail address, or two users have it |
| A removed member keeps access for minutes | the catalog re-reads a location every 100 to 150 seconds by default, plus up to one heartbeat (20 seconds) |
| The relay is refused with 401 | `ACCESS_API_TOKEN` differs from `relayToken` |

## Limits

- Static token only.
- `clientAddress` is stored, not checked: this service trusts the sign-in alone. Stack the relay's
  [Tailscale](mesh/tailscale.md) or [NetBird](mesh/netbird.md) check on top to tie requests to a device.
- Nothing is deleted from either backend's tables: add retention that fits your rules.
- Each plugin's README in the repository has the full reference.
