# ShellSetu for Backstage

Three Backstage packages for [ShellSetu](https://github.com/cb-sigma/shellsetu), the self-hosted browser SSH console.
They live here next to ShellSetu and are published to npm from this folder, under Apache-2.0.

| Folder | Package | What it does |
| --- | --- | --- |
| [`shellsetu-backend`](./shellsetu-backend/) | `backstage-plugin-shellsetu-backend` | receives the ShellSetu relay's signed session events webhook and keeps them; needs nothing else from ShellSetu |
| [`shellsetu-access-backend`](./shellsetu-access-backend/) | `backstage-plugin-shellsetu-access-backend` | ShellSetu's **access service**, answered from the catalog: `ssh-server` Resources, and who may open them by group membership; keeps the record of every session |
| [`shellsetu`](./shellsetu/) | `backstage-plugin-shellsetu` | the **ShellSetu sessions** page, and the **SSH access** (servers) and **SSH sessions** (users) tabs |

Use the first and the frontend for an audit view of any relay; add the access backend to decide access from the
catalog. Each can be installed alone, except that the tabs need the access backend (without it they say so).

Compatibility: Backstage 1.57 or later, new backend system and **new frontend system**.

## Before you rely on them

- **The access backend is in the access path to your servers.** It refuses everything until you tell it which catalog
  locations servers, users and groups may come from (namespaces can only narrow that: they are chosen by whoever
  writes an entity), and you must also restrict who can write those entities: its README, "Securing the catalog".
- **Read access.** Both backends show a signed-in user only their own sessions. Reading everyone's needs an explicit
  `readAll` list in each backend's configuration (an allow-all permission policy cannot grant it; the sessions backend
  takes users only, the access backend users and groups decided by its own membership rule), and, with the permission
  framework on, the permission `shellsetu.sessions.read` or `shellsetu.access.sessions.read` too.
- **Retention.** Nothing is deleted; the records are personal data. Add retention that fits your rules.
- **Static token only.** The access backend accepts the relay's `ACCESS_API_TOKEN`, not its OAuth 2.0 client
  credentials.
- **Revocation latency** depends on how soon the catalog processes a change (minutes by default), plus up to one relay
  heartbeat (20 seconds) for running sessions.

## Development

This folder is an npm workspace of the three packages, with its own lockfile (`package-lock.json`). With Node 24:

```sh
cd contrib/backstage-plugin-shellsetu
npm ci
npm run tsc      # type-check all three (the frontend's build needs its output)
npm run lint
npm test
npm run build
```

Database tests run on SQLite, and on Postgres 17 when `BACKSTAGE_TEST_DATABASE_POSTGRES17_CONNECTION_STRING` is set.
To try them in a Backstage 1.57 app (new backend system and new frontend system), copy the three folders into its
`plugins/` and add them to `packages/app` and `packages/backend` as each package's README shows.

The workflow `.github/workflows/backstage-plugins.yml` runs the same on every pull request and push that touches this
folder.

### Dependency advisories

`overrides` in `package.json` lift vulnerable transitive packages where the newer version keeps the API its parent
calls; each one was checked against the code that uses it. For example, `css-what` 8 under `css-select` 4 (in
`@backstage/cli`'s `svgo`, `cssnano` and `html-webpack-plugin` → `pretty-error` → `renderkid`) clears three css-what
advisories and with them that whole chain. These advisories remain, because their only fix is a major version that
Backstage does not support yet or that breaks the package that uses it. `npm audit` lists them (21 entries: 2 high,
14 moderate, 5 low), and most of the entries are packages that only contain one of these:

- `react-router` 6 (high: GHSA-x8j4-g9rr-8j87, a ReDoS in route matching; moderate: GHSA-wrjc-x8rr-h8h6,
  GHSA-7m2v-44vx-v55w, GHSA-337j-9hxr-rhxg): fixed in 7 only. The current Backstage packages this plugin uses
  (`core-components`, `core-plugin-api`, `plugin-catalog-react`) still require `react-router-dom` ^6.30.2. Here it is
  a development dependency; the frontend plugin takes it as a peer dependency, so a Backstage app uses its own copy.
- `tar` 7 under `@backstage/backend-defaults` 0.19 (high: the node-tar extraction advisories, GHSA-7c32-79xj-j3jp and
  others): fixed in 8 only. An override to tar 8 breaks that version's `TarArchiveResponse` (its `Parser` and
  `extract` calls fail, and `archive()` crashes the process). It comes in through `@backstage/backend-test-utils`, for
  the tests here, which read no archives; a Backstage backend uses its own `backend-defaults`. Backstage's next
  release line (`backend-defaults` 0.20, `backend-test-utils` 1.13) moves to tar 8; take it once it is released.
- `glob` 7 and 8 (moderate: GHSA-c6wh-w8c3-cv3g) under `npm-packlist`, `replace-in-file` and `react-dev-utils`, all
  part of `@backstage/cli`: they call glob's callback API, which the fixed glob no longer has. Build tooling only, and
  the flaw needs an absolute `ignore` pattern under a folder whose path contains braces.
- `uuid` 3 under `@material-table/core` (moderate: GHSA-w5hq-g745-h8pq): uuid 11 has no default export, which
  material-table calls (`uuid.default.v4()`), and the flaw is in v3, v5 and v6 with a `buf` argument, while
  material-table only calls v4 without one. This one is in the frontend plugin's runtime tree, through
  `@backstage/core-components`.
- `elliptic` (low: GHSA-848j-6mx2-7j84) in the browser polyfills of `@backstage/cli`: no fixed version exists.

For `@backstage/cli` and its `cli-*` modules, `npm audit` offers `@backstage/cli` 0.35.4: that is a downgrade, and it
still contains the same glob and elliptic.

## Releasing

The three packages are released together, with one version.

1. Set the same `version` in `shellsetu-backend/package.json`, `shellsetu-access-backend/package.json` and
   `shellsetu/package.json`, run `npm install --package-lock-only` here so the lockfile's workspace entries follow,
   and merge that to `main`.
2. Tag that commit `backstage-plugins-v<version>` (for example `backstage-plugins-v0.1.0`) and push the tag.
3. The workflow checks that the tag matches all three versions and, once the checks pass, builds and publishes with
   `npm publish --provenance --access public`: `backstage-plugin-shellsetu-backend`, then
   `backstage-plugin-shellsetu-access-backend`, then `backstage-plugin-shellsetu`. A version already on npm is
   skipped, so a failed run can be re-run from the same tag.

It needs the repository secret `NPM_TOKEN`: an npm automation (or granular, publish-only) token of the account that
owns the three package names. Only `dist`, the configuration schema, the migrations (backends), `README.md`,
`LICENSE` and `package.json` are published (each package's `files`).
