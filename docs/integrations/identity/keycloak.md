# Keycloak

Your people already sign in with Keycloak. ShellSetu uses that realm as is: the page is a public client, and the
relay verifies the token itself. Read [OpenID Connect](oidc.md) first for what every provider needs; this page adds
what is specific to Keycloak, with `kcadm.sh` commands.

## What it gives you

- Sign-in with your realm's users, identity brokering and required actions.
- A verified name for the access service, the log and the CA.
- The command-line client and an agent app, with an audience mapper.

## Prerequisites

- A Keycloak realm (here `acme` at `https://kc.example.com`) and an administrator account.
- ShellSetu published at `https://ssh.example.com`.

## Setup in Keycloak

Sign `kcadm.sh` in first:

```sh
kcadm.sh config credentials --server https://kc.example.com --realm master --user admin
```

### The sign-in client (the page)

```sh
kcadm.sh create clients -r acme \
  -s clientId=shellsetu-web \
  -s publicClient=true \
  -s standardFlowEnabled=true \
  -s directAccessGrantsEnabled=false \
  -s implicitFlowEnabled=false \
  -s 'redirectUris=["https://ssh.example.com/"]' \
  -s 'webOrigins=["https://ssh.example.com"]' \
  -s 'attributes."pkce.code.challenge.method"=S256' \
  -s 'attributes."post.logout.redirect.uris"=https://ssh.example.com/'
```

`webOrigins` lets the browser call the token endpoint. The ID token's `aud` is the client ID, which is what the relay
requires by default.

### Claims and groups

- **The user claim.** The default, `preferred_username`, is the Keycloak username. If your realm lets people edit
  their username or register themselves, choose a claim they cannot set. For the built-in CA's own-name principal use
  `OIDC_USER_CLAIM=email` with verified e-mail, and **never** set `LOCAL_CA_TRUST_USER_CLAIM=true` on such a realm.
- **Groups for `LOCAL_CA_REQUIRED_CLAIM`.** The relay reads a **top-level** claim only: `realm_access.roles` is not a
  path it follows and never matches. Map what you need to a top-level claim, for example group membership:

    ```sh
    CID=$(kcadm.sh get clients -r acme -q clientId=shellsetu-web --fields id --format csv --noquotes)
    kcadm.sh create clients/$CID/protocol-mappers/models -r acme \
      -s name=groups -s protocol=openid-connect -s protocolMapper=oidc-group-membership-mapper \
      -s 'config."claim.name"=groups' -s 'config."full.path"=false' \
      -s 'config."id.token.claim"=true' -s 'config."access.token.claim"=true'
    ```

    The claim must be one people cannot edit themselves (not a user-profile attribute they may change).

## ShellSetu settings

```sh
OIDC_ISSUER=https://kc.example.com/realms/acme
OIDC_CLIENT_ID=shellsetu-web
# defaults: OIDC_SCOPES="openid profile offline_access", OIDC_USER_CLAIM=preferred_username
```

## Command-line and agent sign-in

The CLI client needs an **audience mapper that writes the relay's origin in `aud`, and no other audience**: a token
with two audiences is refused. Turn "Full scope allowed" off, so the `roles` scope does not add the `account`
audience.

```sh
kcadm.sh create clients -r acme \
  -s clientId=shellsetu-cli \
  -s publicClient=true \
  -s standardFlowEnabled=true \
  -s directAccessGrantsEnabled=false \
  -s fullScopeAllowed=false \
  -s 'redirectUris=["http://127.0.0.1/callback"]' \
  -s 'attributes."pkce.code.challenge.method"=S256'
# add  -s 'attributes."oauth2.device.authorization.grant.enabled"=true'  only if you set OIDC_CLI_DEVICE=on

CLI=$(kcadm.sh get clients -r acme -q clientId=shellsetu-cli --fields id --format csv --noquotes)
kcadm.sh create clients/$CLI/protocol-mappers/models -r acme \
  -s name=relay-audience -s protocol=openid-connect -s protocolMapper=oidc-audience-mapper \
  -s 'config."included.custom.audience"=https://ssh.example.com' \
  -s 'config."access.token.claim"=true' -s 'config."id.token.claim"=false'
```

```sh
OIDC_CLI_CLIENT_ID=shellsetu-cli
# OIDC_CLI_SCOPES="openid offline_access"   (default)
# OIDC_CLI_DEVICE=on                         only to allow shellsetu login --device
```

Keycloak puts the client in `azp`, which the relay checks against `OIDC_CLI_CLIENT_ID`. The access token must also
carry the user claim; `preferred_username` comes with Keycloak's default `profile` scope. An agent app
(`OIDC_AGENT_CLIENT_ID`) is a third client set up the same way; see [AI agents](../../terminal-and-agents/ai-agents.md).

## Check it works

- `curl -fsS https://ssh.example.com/api/v1/config` shows `"state":"on"` and `https://kc.example.com/realms/acme`
  endpoints.
- Signing in sends you to the realm's login page and back.
- Decode a CLI access token (after `shellsetu login`, the client checks it for you): `aud` must be exactly
  `"https://ssh.example.com"`, not a list with `account`.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| "Invalid redirect uri" at Keycloak | register `https://ssh.example.com/` exactly, with the trailing slash |
| The browser's token request fails with a CORS error | add `https://ssh.example.com` to the client's Web origins |
| `shellsetu login` says the token is bound to another audience | the token has two audiences (`account` too): set `fullScopeAllowed=false`, or remove the `roles` scope's audience |
| `LOCAL_CA_REQUIRED_CLAIM=realm_access.roles=…` refuses everyone | dotted names never match; map roles or groups to a top-level claim |

## Limits

- Tokens must be RS256, Keycloak's default; a realm whose default signature algorithm is changed to another is refused.
