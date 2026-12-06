# backstage-plugin-shellsetu-backend

Receives the [ShellSetu](https://github.com/cb-sigma/shellsetu) relay's signed session events webhook
([docs/WEBHOOKS.md](https://github.com/cb-sigma/shellsetu/blob/main/docs/WEBHOOKS.md)) and keeps them, for the
**ShellSetu sessions** page of [`backstage-plugin-shellsetu`](https://github.com/cb-sigma/shellsetu/tree/main/contrib/backstage-plugin-shellsetu/shellsetu#readme): who opened which
server, when, for how long, with which certificate, and how each session ended.

It needs nothing else from ShellSetu: no access service, no change to the relay.

Compatibility: Backstage 1.57 or later, new backend system.

## Install

```bash
yarn --cwd packages/backend add backstage-plugin-shellsetu-backend
```

```ts
// packages/backend/src/index.ts
backend.add(import('backstage-plugin-shellsetu-backend'));
```

```yaml
# app-config.yaml
shellsetu:
  webhookSecret: ${SHELLSETU_WEBHOOK_SECRET} # the relay's EVENTS_WEBHOOK_SECRET, at least 32 characters
```

On the relay:

```bash
EVENTS_WEBHOOK_URL=https://backstage.example.com/api/shellsetu/events
EVENTS_WEBHOOK_SECRET=<the same secret>   # openssl rand -hex 32
```

Without the secret, or with one shorter than 32 characters, the plugin starts, logs an error, and answers every event
`503` (the relay then drops it with a warning). Surrounding white space is not part of the secret.

## What it checks

`POST /api/shellsetu/events` is open to unauthenticated callers in Backstage's sense; the signature is the
authentication, verified exactly as [docs/WEBHOOKS.md](https://github.com/cb-sigma/shellsetu/blob/main/docs/WEBHOOKS.md)
says:

- `X-WebSSH-Signature` must be `sha256=` and the HMAC-SHA256 of `X-WebSSH-Timestamp + "." + the raw body`, compared in
  constant time, with a timestamp within five minutes; anything else is `401`. These refusals are logged as a
  warning at most once a minute, with a count.
- The event must have `v: 1`, an `id` of 32 hex characters, a `type`, an RFC 3339 `time`, and, for a session event, a
  `session.id` (a string of at most 64 characters); otherwise `400`. Types it does not know are answered `204` and
  not kept, as the document asks.
- The same event again (same `id`, same body) is kept once; the same `id` with another body is `409`.

## Who sees what

The read routes (`GET /api/shellsetu/sessions`, `GET /api/shellsetu/certificates`, paged with `limit` up to 100 and
`offset`, filtered with `serial`) need a signed-in **user**: no credentials is `401`, a service token `403`.

> **By default everyone sees only their own records** (sessions and certificates whose `user` is the e-mail address
> of their catalog User). Reading everyone's needs an explicit opt-in that an allow-all permission policy (the one
> `@backstage/create-app` installs) cannot grant:
>
> ```yaml
> shellsetu:
>   readAll:
>     users: [user:default/grace, user:default/katherine] # "grace" is read as user:default/grace
> ```
>
> **Only users, no groups.** This plugin has no trust settings that could decide a group membership, and the sign-in
> token's ownership references include groups a user merely claims in their own catalog record; `readAll.groups` is
> therefore ignored with a startup warning, as is an entry that is not a user reference. With the permission framework
> on (`permission.enabled: true`) a listed user must **also** be allowed `shellsetu.sessions.read` (exported as
> `sessionsReadPermission`), for fine-grained policies; with it off, `readAll` alone decides.

Each answer carries `scope: "all" | "own"`, which the frontend shows.

## Data and caveats

- Two tables in the plugin's database (`shellsetu_events`, `shellsetu_sessions`), created by knex migrations
  (`migrations/`, skipped when `backend.database.migrations.skip` applies to this plugin).
- **Retention**: nothing is deleted. Events name people and where they connected from: they are personal data
  (docs/WEBHOOKS.md, "Privacy"). Add a retention job that fits your rules.
- **Refused attempts are not in the webhook**: the relay sends no event for them. They are in the relay's own log
  ([docs/LOGS.md](https://github.com/cb-sigma/shellsetu/blob/main/docs/LOGS.md), `relay refused`, `mesh refused`).
- `certificate.verified: false` means unknown (another relay instance, a restart, a person's own key), not forged.

## Development

`yarn backstage-cli package test` runs the signature, event, store and router tests; the database tests run on SQLite,
and on Postgres 17 too when `BACKSTAGE_TEST_DATABASE_POSTGRES17_CONNECTION_STRING` is set.
