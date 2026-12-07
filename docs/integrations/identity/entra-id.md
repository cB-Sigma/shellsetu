# Microsoft Entra ID

Your people already sign in with Entra ID. ShellSetu uses that sign-in as is: the page signs them in as a
single-page application, and the relay verifies the v2.0 token itself. Read [OpenID Connect](oidc.md) first for what
every provider needs; this page adds what is specific to Entra ID.

## What it gives you

- Sign-in with your tenant's accounts, Conditional Access and MFA, as for any other app.
- A verified name for the access service, the log and the CA.
- Optionally the command-line client and an agent app, each a registration of its own.

## Prerequisites

- An Entra ID tenant, and permission to register applications (and to grant admin consent, for the relay's own app).
- ShellSetu published at `https://ssh.example.com` (`PUBLIC_HOST=ssh.example.com`).

## Setup in Entra ID

### The sign-in app (the page)

1. **App registrations → New registration**, name it `shellsetu`, single tenant.
2. **Authentication → Add a platform → Single-page application**, redirect URI `https://ssh.example.com/` (exactly,
   with the trailing slash). A "Web" platform entry does **not** work: Entra then demands a secret and refuses the
   browser's token request.
3. No client secret, no implicit grant.

With the Azure CLI:

```sh
APP_ID=$(az ad app create --display-name shellsetu --sign-in-audience AzureADMyOrg --query appId -o tsv)
OBJECT_ID=$(az ad app show --id "$APP_ID" --query id -o tsv)
az rest --method PATCH \
  --uri "https://graph.microsoft.com/v1.0/applications/$OBJECT_ID" \
  --body '{"spa":{"redirectUris":["https://ssh.example.com/"]}}'
echo "OIDC_CLIENT_ID=$APP_ID"
```

The ID token's `aud` is the client ID, which is what the relay requires by default.

### Claims

Entra's `preferred_username` is the default user claim. It is **mutable**: an administrator, or a guest's home tenant,
can set it. By itself it does not prove who someone is; an access service that checks the device the browser connects
from limits that. Prefer one of these, depending on what uses it:

| Used by | Recommended claim | Notes |
| --- | --- | --- |
| The access service, the log | `preferred_username` (default) or `upn` | add `upn` as an optional claim of the ID token (*Token configuration*) |
| The mesh check (`MESH_IDENTITY_CLAIM`) | `upn` or `preferred_username` | Entra sends no `email_verified`, and its `email` is the `mail` attribute, which administrators can set. With `email`, the relay warns |
| The built-in CA's own-name principal | `upn` with `LOCAL_CA_TRUST_USER_CLAIM=true` | in a single-tenant app without guests |
| `LOCAL_CA_REQUIRED_CLAIM`, `OIDC_AGENT_ROLE` | `roles` (app roles) | a person in more groups than fit in a token gets **no** `groups` claim (the groups overage) |

### The relay's own app (only for an access service with client credentials)

If your access service accepts OAuth 2.0 client credentials instead of a static token:

1. Register a second app for the relay, with a client secret or certificate.
2. On the **access service's** registration (`<access-service-app-id>`), create an app role such as `Ssh.Relay`
   (allowed member types: Applications).
3. On the relay's registration, **API permissions → Add a permission → My APIs**, choose the access service,
   **Application permissions**, `Ssh.Relay`, and **Grant admin consent**.

## ShellSetu settings

```sh
OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
OIDC_CLIENT_ID=<client-id>
# optional: OIDC_USER_CLAIM=upn

# only with an access service using client credentials:
ACCESS_API_URL=https://access.example.com
ACCESS_API_CLIENT_ID=<relay-app-id>
ACCESS_API_CLIENT_SECRET=<secret>
ACCESS_API_SCOPE=<access-service-app-id>/.default
```

The relay treats an issuer as Entra ID only when it is exactly `https://login.microsoftonline.com/<tenant>/v2.0`
(also `login.microsoftonline.us` or `login.partner.microsoftonline.cn`), lower case, no port, no trailing slash. A
version 1 issuer or another spelling is treated as a standard issuer.

With **Vault**, its JWT role must accept the v2.0 ID token: `bound_audiences` includes the client ID, and the mount's
`bound_issuer` / `oidc_discovery_url` is the v2.0 issuer above. See [Vault](../ssh-ca/vault.md).

## Command-line and agent sign-in

`shellsetu login` stays off until you register it. At Entra ID:

1. **Register a second application** (`shellsetu-cli`): platform **Mobile and desktop applications** with redirect
   `http://localhost` (Entra ignores the port of a loopback redirect; if it refuses `http://127.0.0.1:<port>/callback`,
   add `http://127.0.0.1/callback` in the manifest). Turn on **Allow public client flows** only for the device grant.
2. **On the relay's API registration**, **Expose an API**: set the application ID URI to the relay's origin
   (`https://ssh.example.com`, a verified domain of the tenant) and add a delegated scope `Ssh.Session`. Grant it to
   `shellsetu-cli`.
3. In that API registration's manifest, set `"requestedAccessTokenVersion": 2`.

```sh
OIDC_CLI_CLIENT_ID=<shellsetu-cli app ID>
OIDC_CLI_AUDIENCE=<the API application's ID (a GUID)>    # Entra ID only, and required here
# OIDC_CLI_SCOPES is not used at Entra ID: the client asks for openid offline_access https://ssh.example.com/Ssh.Session
# OIDC_CLI_DEVICE=on                                     # only if you allow shellsetu login --device
```

The relay then takes a CLI token whose `aud` is exactly `OIDC_CLI_AUDIENCE`, with `ver` `2.0`, `Ssh.Session` in `scp`,
and the CLI client as `azp`. A guest's CLI token (`acct` present and not `0`, or an `idp` from another tenant) is
refused. If you use Vault, add the CLI audience to its role's `bound_audiences`.

!!! warning "Not yet tried against Entra ID"
    The command-line steps above come from the code's rules and have not yet been run against a real tenant.

**Agent app** (optional): a third public client for `shellsetu login --agent`, set as `OIDC_AGENT_CLIENT_ID`. At
Entra ID its tokens must carry `acct` = `0`, and `acct` is an optional claim: add it to the relay API registration's
access tokens under *Token configuration* before agents sign in. Without it every agent token is refused. See
[AI agents](../../terminal-and-agents/ai-agents.md).

**`OIDC_MAX_AUTH_AGE`** needs `auth_time`: add that optional claim to the ID token (page) and to the access token
(command line).

## Check it works

- `curl -fsS https://ssh.example.com/api/v1/config` shows `"state":"on"` and Entra's authorization and token
  endpoints.
- Signing in sends you to `login.microsoftonline.com` and back; the sidebar shows your `preferred_username` (or the
  claim you chose).
- With the command line on: `shellsetu login --server https://ssh.example.com` asks you to trust the server, opens the
  browser, and `shellsetu ls` lists your servers.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Entra says a client secret is required on the token request | the redirect URI is under the **Web** platform; move it to **Single-page application** |
| 401 from the relay after sign-in | `OIDC_ISSUER` must be the v2.0 issuer exactly (`…/<tenant-id>/v2.0`), and the token's `aud` the client ID |
| Everyone is refused by the mesh with `IDENTITY_MISMATCH` | Entra has no `email_verified`; use `MESH_IDENTITY_CLAIM=upn` or `preferred_username` |
| `LOCAL_CA_REQUIRED_CLAIM=groups=…` refuses some people | the groups overage: use app roles (`roles=…`) |
| `shellsetu login` says the token is not bound to the origin | the API's application ID URI is not the origin, `requestedAccessTokenVersion` is not 2, or `Ssh.Session` is not granted to the CLI app |
| Every agent token is refused with 401 | add the `acct` optional claim to the access tokens |

## Limits

- `preferred_username` and `email` can be set by administrators; choose the claim to match who you trust to set it.
- Entra's v1 tokens (`appid`) are refused for the command line.
