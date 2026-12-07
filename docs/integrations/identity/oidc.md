# OpenID Connect (any provider)

You already have an identity provider, and your people already sign in there. ShellSetu uses it as is: people sign in
with it, and the relay verifies every token itself. Nothing is synced, and there is no user list in ShellSetu.

This page covers what every provider needs. The pages for [Entra ID](entra-id.md), [Okta](okta.md),
[Keycloak](keycloak.md) and [other providers](other-providers.md) add what is specific to each.

## What it gives you

- **Sign-in** for the page: the authorization code flow with PKCE (S256) as a **public client**, with no client secret
  and no OIDC library in the page.
- **A verified person** on every request: the relay checks the token's RS256 signature against the issuer's keys, the
  issuer, the audience, the validity (60 seconds of clock difference allowed), and that it names a person.
- **The basis for everything else**: certificates, the access service, the mesh check and agents all need sign-in.

## Prerequisites

- An OpenID Connect issuer whose discovery document answers at `<issuer>/.well-known/openid-configuration`, over
  https (plain http only for `localhost` and `127.0.0.1`, for development).
- Tokens **signed with RS256**. The relay accepts no other algorithm.
- The relay can reach the issuer (it reads the discovery document and the signing keys), and people's browsers can
  reach it (they sign in there and call its token endpoint directly).
- ShellSetu published under one host name, `PUBLIC_HOST` (here `ssh.example.com`).

## At your provider

Register one application for the page:

| Setting at the provider | Value |
| --- | --- |
| Client type | public (single-page application, no secret) |
| Grant | authorization code, with PKCE (S256) |
| Redirect URI | `https://ssh.example.com/`: the page's origin with a trailing slash, exactly |
| Post-logout redirect URI | `https://ssh.example.com/`, if your provider asks (the page sends it with `client_id` at sign-out, when the provider has an end-session endpoint) |
| Allowed origin (CORS) | `https://ssh.example.com`: the browser calls the token endpoint itself |
| Refresh tokens | allowed, if sign-ins should renew without leaving the page (the default scopes ask for `offline_access`) |

## ShellSetu settings

```sh
OIDC_ISSUER=https://idp.example.com/            # exactly the "iss" of a token
OIDC_CLIENT_ID=shellsetu-web
# optional:
OIDC_AUDIENCE=shellsetu-web                     # default: the client ID
OIDC_SCOPES="openid profile offline_access"     # the default; must include openid
OIDC_TOKEN_USE=id_token                         # the default; or access_token
OIDC_USER_CLAIM=preferred_username              # the default
OIDC_MAX_AUTH_AGE=12h                           # optional: the oldest sign-in accepted (needs auth_time)
```

| Setting | Default | What it does |
| --- | --- | --- |
| `OIDC_ISSUER` | unset | **switches sign-in on.** The issuer's URL exactly as in a token's `iss` |
| `OIDC_CLIENT_ID` | unset | the page's client ID (a public client). Required with `OIDC_ISSUER` |
| `OIDC_AUDIENCE` | the client ID | the `aud` the relay requires in a person's token |
| `OIDC_SCOPES` | `openid profile offline_access` | scopes asked for at sign-in, space-separated; must include `openid` |
| `OIDC_TOKEN_USE` | `id_token` | which token the page presents to the relay and to Vault: `id_token` or `access_token`. With step-ca it must be `id_token` |
| `OIDC_USER_CLAIM` | `preferred_username` | the claim that names the person |
| `OIDC_MAX_AUTH_AGE` | unset | the oldest sign-in accepted, a Go duration from `1m` to `720h`; a token without `auth_time` is refused |

The page learns its part of these from `GET /api/v1/config` at load, so one image serves every deployment. The
relay reads the discovery document in the background: startup never waits for the issuer.

## Claims and groups

**The user claim names the person everywhere.** It is the sign-in address the access service is told, the `user` in
the log and the webhook, and, with the built-in CA, possibly a principal. **Choose a claim people cannot change
themselves.** If people can edit it at the provider, they can name themselves as someone else.

**Groups and roles are not read by the relay for access.** The relay tells an access service who signed in (the user
claim) and from which address, never their groups; the service looks groups up itself, in your directory or catalog.
Groups and roles are read in three places only:

| Where | Setting | What it reads |
| --- | --- | --- |
| The built-in CA | `LOCAL_CA_REQUIRED_CLAIM=groups=ssh-users` | a **top-level** claim; equal to the value, or an array holding it. A dotted name such as `realm_access.roles` is not a path and never matches |
| The agent app | `OIDC_AGENT_ROLE` | `roles` (a string or a list), or `groups` only when the token has no `roles` |
| Vault's JWT role | your Vault role's `bound_claims` | whatever you bind there; see [Vault](../ssh-ca/vault.md) |

With Entra ID, a person in more groups than fit in a token gets no `groups` claim at all; use app roles (`roles`)
there.

## Command-line and agent sign-in

The page's sign-in does not turn on `shellsetu login`. The command line uses **a separate public client** whose tokens
are bound to this relay's origin, and it stays off until you set `OIDC_CLI_CLIENT_ID` (and `PUBLIC_HOST`):

```sh
OIDC_CLI_CLIENT_ID=shellsetu-cli
OIDC_CLI_SCOPES="openid offline_access"     # the default: bare scope names only
OIDC_CLI_DEVICE=off                          # on allows shellsetu login --device
```

At the provider, the CLI client needs:

- the authorization code flow with PKCE and a **loopback redirect on any port**, `http://127.0.0.1/callback`
  (RFC 8252); refresh tokens if sign-ins should last; the device grant only if you turn it on;
- an **API (resource) whose identifier is the relay's origin**, `https://ssh.example.com`, that this client may get
  JWT access tokens for. The token's `aud` must be exactly that origin (a token with two audiences is refused), its
  authorized party (`azp`, `client_id` or `cid`) the CLI client, and it must carry the user claim.

Providers that cannot bind a token to the relay's origin leave the command line off; the page is unaffected. The
pages for each provider say what it needs. An optional third client, the agent app (`OIDC_AGENT_CLIENT_ID`), is
covered in [AI agents](../../terminal-and-agents/ai-agents.md).

## Check it works

```sh
curl -fsS https://ssh.example.com/api/v1/config
```

answers `"signIn":{"state":"on","issuer":…,"clientId":…,"authorizationEndpoint":…,"tokenEndpoint":…}` (and `cli`
when the command line is on). Then open the page: you are sent to your provider and back, and the sidebar shows your
name.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| The page says the service is not set up; every request is 503 `misconfigured` | a sign-in setting is missing or invalid; the log names it. Fix it and restart |
| 503 and the log says the issuer can't be reached | the relay cannot read the discovery document or keys. It keeps cached keys usable for 6 hours while the issuer is down; with nothing cached it refuses |
| 401 after sign-in | the token failed verification: wrong `OIDC_ISSUER` (it must equal `iss` exactly, trailing slash included), an `aud` that is not `OIDC_AUDIENCE`, a token signed with something other than RS256, or no user claim |
| The provider refuses the redirect | register `https://ssh.example.com/` exactly, with the trailing slash |
| The browser's token request fails | the provider does not allow the page's origin, or the client is registered as confidential and wants a secret |
| 401 saying the sign-in is too old | `OIDC_MAX_AUTH_AGE` is set and the token has no `auth_time`, or an older one |

## Limits

- RS256 only.
- A session outlives the token it was opened with: the sign-in is checked when the ticket is issued, not during the
  session. What ends a running session is the access service, the mesh, the server or the person.
- The relay does not follow redirects when reading the issuer.
