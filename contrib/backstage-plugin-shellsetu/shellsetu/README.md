# backstage-plugin-shellsetu

The Backstage frontend for [ShellSetu](https://github.com/cb-sigma/shellsetu), the self-hosted browser SSH console:

- the page **ShellSetu sessions** (`/shellsetu`), from
  [`backstage-plugin-shellsetu-backend`](https://github.com/cb-sigma/shellsetu/tree/main/contrib/backstage-plugin-shellsetu/shellsetu-backend#readme): sessions (state, who, kind of
  client and credential, server and address dialled, start and duration, certificate serial, end reason, traffic) and
  the certificates the relay issued, paged on the server, filtered by `?serial=` (where the relay's `LOG_SEARCH_URL`
  can point);
- with [`backstage-plugin-shellsetu-access-backend`](https://github.com/cb-sigma/shellsetu/tree/main/contrib/backstage-plugin-shellsetu/shellsetu-access-backend#readme), an **SSH
  access** tab on every `Resource` of type `ssh-server` (who may open it and through which group, its live and past
  sessions) and an **SSH sessions** tab on every `User`.

Compatibility: Backstage 1.57 or later, **new frontend system** only.

## Install

```bash
yarn --cwd packages/app add backstage-plugin-shellsetu
```

With `app.packages: all` the plugin is discovered; otherwise add it to `createApp({ features: [...] })`.

Optional configuration:

```yaml
shellsetu:
  # A "Logs" link on each session, to a log search for it. Placeholders: {serial} {host} {user} {session}, and
  # {from} {to} (the session's start and end in Unix milliseconds, widened by a minute), each URL-encoded.
  sessionTrailUrl: https://grafana.example.com/d/ssh-session-trail/ssh-session-trail?var-serial={serial}&var-host={host}&from={from}&to={to}
```

**Without the access backend** the two entity tabs say that the access service is not installed. To remove them,
disable their extensions:

```yaml
app:
  extensions:
    - entity-content:shellsetu/ssh-access: false
    - entity-content:shellsetu/ssh-sessions: false
```

## Who sees what

The backends decide, and say so in each answer (`scope: "own" | "all"`); the pages show a notice when the reader sees
only their own sessions. By default that is everyone: reading everyone's is an explicit opt-in in each backend
(`shellsetu.readAll.users`, `shellsetuAccess.readAll`), plus the permissions `shellsetu.sessions.read` and
`shellsetu.access.sessions.read` when the permission framework is on. This package exports both permissions, for
policies.
