# backstage-plugin-shellsetu-access-backend

[ShellSetu](https://github.com/cb-sigma/shellsetu)'s **access service**, answered from the Backstage catalog: which
servers each person may open through the ShellSetu relay, and the record of every session. It implements the access
service API 1.6.0 ([docs/ACCESS_SERVICE.md](https://github.com/cb-sigma/shellsetu/blob/main/docs/ACCESS_SERVICE.md),
[docs/access-service.openapi.yaml](https://github.com/cb-sigma/shellsetu/blob/main/docs/access-service.openapi.yaml)).

Compatibility: Backstage 1.57 or later, new backend system.

**This plugin is in the access path to your servers. Read "Securing the catalog" before you enable it.**

## The rule

- **Servers** are catalog `Resource` entities with `spec.type: ssh-server`:

  ```yaml
  apiVersion: backstage.io/v1alpha1
  kind: Resource
  metadata:
    name: pay-1
    annotations:
      shellsetu.io/host: 10.20.0.14 # required: an IP address or DNS name, what the relay dials
      shellsetu.io/port: '2222' # optional, 1 to 65535; 22 when absent
      shellsetu.io/access-groups: team-sre # optional: more groups whose members may open it, comma-separated
  spec:
    type: ssh-server
    owner: group:team-payments # must be a group
  ```

  The target ID the relay sees is the entity reference (`resource:default/pay-1`).
- **A person may open a server** when the catalog `User` whose `spec.profile.email` is the relay's verified user claim
  is a **direct member** of the server's owner group or of one of its access groups.
- **Deny by default.** Each of these refuses:
  - a user claim that is not exactly one e-mail address, no trusted `User` with that address, or more than one;
  - a server, user or group that does not come from a trusted location (below), or that is orphaned
    (`backstage.io/orphan`);
  - a membership the trusted group does not state itself: by default only the group's own `spec.members` makes someone
    a member (`membershipFrom`, below), and only between a trusted user and a trusted group;
  - a server whose host is outside `allowedHosts`, or whose host, port or owner is malformed;
  - a port other than the server's own, unless `allowChosenPorts` is on (below).
- E-mail addresses are compared with ASCII letter case ignored and nothing else (no Unicode case folding). Group
  nesting is not followed. The catalog is read on every request; nothing is cached.

## Install

```bash
yarn --cwd packages/backend add backstage-plugin-shellsetu-access-backend
```

```ts
// packages/backend/src/index.ts
backend.add(import('backstage-plugin-shellsetu-access-backend'));
```

```yaml
# app-config.yaml
shellsetuAccess:
  relayToken: ${SHELLSETU_ACCESS_TOKEN} # openssl rand -hex 32; at least 32 characters
  # Required: the locations servers, and users and groups, may come from (see "Trust" below).
  trust:
    servers:
      locations: [url:https://git.example.com/infra/catalog/blob/main/servers.yaml]
    people:
      locations: [url:https://git.example.com/infra/catalog/blob/main/org.yaml]
      membershipFrom: group # default; or "either"
  # Who may read everyone's sessions in the tabs (default: everyone sees only their own; see "Reading the record").
  readAll:
    groups: [group:default/security-auditors]
  # Optional: the only hosts a server may point at (CIDRs, addresses, names, *.example.com). Unset: any.
  allowedHosts: [10.20.0.0/16, '*.servers.example.com']
  # Optional, default false: let people choose another port of a server (API 1.6.0).
  allowChosenPorts: false
```

On the relay (sign-in must be on):

```bash
ACCESS_API_URL=https://backstage.example.com/api/shellsetu-access
ACCESS_API_TOKEN=<the same token>
```

Without a usable token, without trusted locations for servers and for people, or with any other invalid setting
(`allowedHosts` entries that are not a full CIDR, an address or a host name, such as `10.40/16` or `10.60.0.1/16`
with host bits set; an empty `readAll` entry), the plugin starts,
logs why at error level, and answers every relay request `503`: the relay then allows nothing.

## Trust

An entity counts only when the catalog says it came from where you said:

- its `backstage.io/managed-by-origin-location` (the root of the location tree that brought it in) is one of
  `locations`, **and**
- its `backstage.io/managed-by-location` (the location that emitted it) is one of `locations` or `subLocations`. A
  `Location` entity inside a trusted file therefore does not pass its trust on to the files it points at: list those
  in `subLocations` if you mean to trust them. Matching is exact: a glob location (`.../servers/*.yaml`) is the
  origin of every file it matches, and each matched file must be listed in `subLocations`;
- `namespaces`, when given, narrow this further. **A namespace alone is never trusted**: it is chosen by whoever writes
  the entity. A rule with namespaces and no locations is a configuration error (`503`).

The **Who may open it** list of the SSH access tab applies the same rule.

**Whose word makes a member** (`trust.people.membershipFrom`). The catalog builds the `memberOf` relation from either
side: a group's `spec.members` or a user's `spec.memberOf`. With `group` (the default) a membership counts only when
the trusted group lists the user itself, so a user record cannot add itself to a group, and the group's file (which
its owners review) is the one that decides. With `either`, a trusted user's `spec.memberOf` counts too. Some org
providers write only one side (for example a provider that fills `User.spec.memberOf` from team membership): if yours
writes only the user side, set `either`, knowing that whoever can write a user record in the trusted location can then
place that user in any trusted group.

## Securing the catalog

The rule is only as strong as who can write the entities it reads. With Backstage's defaults any signed-in user can
register a location, and a location can describe any `Resource`, `User` or `Group`. The trust settings stop entities
from other locations from counting, but you must also:

- **Limit what each location may emit** with `catalog.rules`, so that only your org and server files can contain
  `User`, `Group` and `Resource`:

  ```yaml
  catalog:
    rules:
      - allow: [Component, System, API, Location] # no Resource, User or Group from registered locations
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

- **Protect those files** (branch protection and reviews on the repository), or use an org provider (LDAP, Microsoft
  Graph, Okta) for users and groups, whose origin location you then trust.
- **Watch for name squatting.** An entity reference belongs to whichever location registered it first; a later
  location emitting the same reference is a conflict the catalog refuses. Someone who registers `group:default/team-x`
  or `resource:default/pay-1` from an untrusted location before your file does takes that name: this plugin then
  ignores the squatter (it is not trusted), but your real entity is missing until the conflict is resolved. Register
  your trusted locations first, and alert on catalog conflicts.
- **Restrict who may register or change locations** with a permission policy for `catalog.location.create`,
  `catalog.location.delete` and `catalog.entity.refresh`.

## Ports

By default a session must use the server's own port: any other is refused (`403 NOT_REACHABLE`), and the heartbeat
cuts a running session whose port is no longer allowed. With `allowChosenPorts: true`, a person may pick another port,
except one on which the same machine is another known server: the known set is **every** `ssh-server` Resource with a
usable host and port, trusted or not, valid or not. Hosts are compared by canonical address (IPv4-mapped IPv6 as IPv4)
and names are resolved; a name that does not exist matches nothing, and a lookup that fails now refuses the session.
The heartbeat checks again, so a server that appears on a chosen port later cuts the session; so does a lookup that
fails at the heartbeat (fail closed). Each lookup is bounded (3 seconds), at most 32 names are resolved for one
question, and nothing is resolved unless chosen ports are on. `/sessions` answers with the port dialled.

## The API

| Relay call | Answer |
| --- | --- |
| `POST /targets` | the person's servers, by name; `403 IDENTITY_MISMATCH` for an unknown person |
| `POST /authorize` | `allowed: true` with `host`, `port` (when not 22) and `name`, or `allowed: false` with `IDENTITY_MISMATCH` or `NOT_REACHABLE` |
| `POST /sessions` | decided again, then recorded as `OPEN`; the same report again is answered the same; the same session ID with another person, device, server, relay or port is `409 SESSION_CONFLICT` |
| `POST /sessions/heartbeat` | records closes (the first is kept), and lists in `disconnect` every reported session that is not this relay instance's open session and every one whose access no longer holds |

The relay must send `Authorization: Bearer <relayToken>`, compared in constant time; anything else is `401`. Every
field is validated (`400` otherwise); unknown fields are ignored. An error reading the catalog or the database, or a
name that cannot be resolved now, is `503`. Only the static token is supported; the relay's OAuth 2.0 client
credentials option is not.

**How soon a removal takes effect.** A membership removed in the catalog refuses the next ticket as soon as the
catalog has processed the change, and cuts running sessions at the relay's next heartbeat after that (the relay
sends one every 20 seconds). The catalog's own processing usually dominates: by default it re-reads a location every
100 to 150 seconds, and an org provider on its own schedule. Plan for minutes, not seconds, unless you shorten them.

`clientAddress` is stored, not checked: this service trusts the sign-in alone. To tie a request to a device, stack
the relay's NetBird or Tailscale check on top ([docs/GUIDE.md](https://github.com/cb-sigma/shellsetu/blob/main/docs/GUIDE.md),
"Mesh access check (NetBird)" and "Mesh access check (Tailscale)"); it can only take access away.

## Reading the record

Two read routes for signed-in **users** (the `shellsetu` frontend's tabs use them; no credentials is `401`, a service
token `403`), paged with `limit` (up to 100) and `offset`. The entity is read with the reader's own credentials, so
catalog permissions apply.

- `GET /api/shellsetu-access/servers/:namespace/:name`: the server, who may open it and through which group, and its
  sessions;
- `GET /api/shellsetu-access/users/:namespace/:name/sessions`: one person's sessions.

> **By default everyone sees only their own sessions**, and another user's list is `403`. Reading everyone's needs an
> explicit `shellsetuAccess.readAll`, which an allow-all permission policy, the one `@backstage/create-app` installs,
> cannot grant: `users` are matched against the signed-in user directly; a reader is in one of the `groups` only by
> the same rule as SSH access (a trusted user, a trusted group, listed by the group itself unless `membershipFrom` is
> `either`), read from the catalog, never from the sign-in token's ownership references, which include groups a user
> merely claims in their own record. Entries are entity references (`ada` is `user:default/ada`, `sec-admins` is
> `group:default/sec-admins`); one that is not is dropped with a warning naming it and grants nothing, while SSH access
> carries on. An empty entry is a configuration error (`503`). With the permission
> framework on, a named reader must **also** be allowed `shellsetu.access.sessions.read` (exported as
> `accessSessionsReadPermission`); with it off, `readAll` alone decides. Each answer says `scope: "own" | "all"`.

## Data and caveats

- One table, `shellsetu_access_sessions`, created by knex migrations (`migrations/`, skipped when
  `backend.database.migrations.skip` applies).
- **Retention**: nothing is deleted. The record names people and where they connected from; add retention that fits
  your rules.
- **Read access**: the people list shows names and e-mail addresses of everyone who may open a server to anyone who
  can see the server in the catalog.

## Development

`yarn backstage-cli package test`: the rule, hosts, ports and settings, the API against an in-memory catalog (including
the attacks found in review: untrusted and forged entities, orphans, hosts outside the allowed set, chosen ports onto
other servers by name, mapped address or a malformed entity, and the heartbeat re-check), the read routes and their
permissions, and the plugin started with `startTestBackend`. Database tests run on SQLite, and on Postgres 17 when
`BACKSTAGE_TEST_DATABASE_POSTGRES17_CONNECTION_STRING` is set.
