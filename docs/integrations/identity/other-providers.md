# Other providers

ShellSetu speaks plain OpenID Connect, so the provider you already run probably works as it is. The page's sign-in
needs only what [OpenID Connect](oidc.md) lists: discovery, a public client with PKCE, a redirect URI and RS256
tokens. Where providers differ is the **command-line client**, which needs a token bound to the relay's origin, and
the **mesh check**, which needs a verified e-mail address.

## What the code knows about each

| Provider | Page sign-in | Command line (`OIDC_CLI_CLIENT_ID`) | Mesh identity (`MESH_IDENTITY_CLAIM`) |
| --- | --- | --- | --- |
| [Microsoft Entra ID](entra-id.md) | yes | the relay API's application ID URI = the origin, scope `Ssh.Session`, `OIDC_CLI_AUDIENCE` | `upn` or `preferred_username` |
| [Okta](okta.md) | yes | a custom authorization server whose audience is the origin | `email` (default) |
| [Keycloak](keycloak.md) | yes | an audience mapper writing the origin, and no other audience | `email` (default) |
| Issuers that implement RFC 8707 and RFC 9068 | yes | work as they are: `aud` = the resource, `client_id` or `azp` = the client | `email` if verified |
| Auth0 | yes | only with its resource-parameter compatibility profile, the API identifier being the origin | `email` (default) |
| Google | yes | **cannot** bind a token to the relay: the command line stays off | `email` (default) |
| Dex without resource support | yes | **cannot**: the command line stays off | not covered by the code's notes |
| Authentik | yes | not covered by the code's notes: works only if it issues a JWT access token whose `aud` is exactly the origin | `email` (default) |

"Yes" for the page means: nothing in the code is specific to that provider, and it works if it meets the
requirements on the [OpenID Connect](oidc.md) page. The repository has a worked example only for Entra ID.

## Requirements, once more

For the page:

- discovery at `<issuer>/.well-known/openid-configuration`, https;
- a public client with the authorization code flow and PKCE (S256), redirect URI `https://ssh.example.com/`, CORS
  for the page's origin at the token endpoint;
- RS256-signed tokens whose `aud` is `OIDC_AUDIENCE` (by default the client ID) and that carry `OIDC_USER_CLAIM`.

For the command line (optional):

- a second public client with a loopback redirect (`http://127.0.0.1/callback`, any port);
- a JWT access token whose `aud` is exactly the relay's origin, whose authorized party (`azp`, else `client_id`, else
  Okta's `cid`) is that client, and that carries the user claim.

For the mesh check (optional): a claim equal to the address the mesh holds for the person, and `email_verified: true`
when the claim is `email` (unless you set `MESH_REQUIRE_EMAIL_VERIFIED=false` knowingly).

## Check it works

Follow the check on the [OpenID Connect](oidc.md#check-it-works) page. For the command line, `shellsetu login` checks
every token before it keeps it and says so in a sentence when the token is not bound to the relay ("opaque or for
another audience").
