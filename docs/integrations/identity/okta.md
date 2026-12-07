# Okta

Your people already sign in with Okta. ShellSetu uses that sign-in as is: the page is an Okta single-page app
integration, and the relay verifies the ID token itself. Read [OpenID Connect](oidc.md) first for what every provider
needs; this page adds what is specific to Okta.

## What it gives you

- Sign-in with your Okta accounts and their sign-on policies.
- A verified name for the access service, the log and the CA.
- With a custom authorization server, the command-line client and an agent app.

## Prerequisites

- An Okta org and an administrator who can create app integrations and trusted origins.
- ShellSetu published at `https://ssh.example.com`.

## Setup in Okta

### The sign-in app (the page)

1. **Applications → Create App Integration → OIDC – OpenID Connect → Single-Page Application.**
2. Grant type: **Authorization Code** (Okta requires PKCE for single-page apps). Add **Refresh Token** if sign-ins
   should renew without leaving the page.
3. Sign-in redirect URI: `https://ssh.example.com/`. Sign-out redirect URI: `https://ssh.example.com/`.
4. Assign the people or groups who may sign in.
5. **Security → API → Trusted Origins → Add Origin**: `https://ssh.example.com`, type **CORS**. The browser calls
   Okta's token endpoint itself.

### Which issuer

Use the issuer exactly as Okta writes it in tokens:

- the org authorization server: `https://<your-org>.okta.com`;
- or a custom authorization server: `https://<your-org>.okta.com/oauth2/<server-id>` (for example `…/oauth2/default`).

The page presents the **ID token** by default (`OIDC_TOKEN_USE=id_token`), whose `aud` is the client ID, which is
what the relay requires by default.

### Claims and groups

- `preferred_username` (the default user claim) is the Okta username, sent with the `profile` scope. Make sure your
  people cannot change their own username.
- For `LOCAL_CA_REQUIRED_CLAIM=groups=ssh-users`, add a **groups claim** to the ID token (on the authorization server
  or in the app's *Sign On* settings, with a filter), so that `groups` is a top-level array.

## ShellSetu settings

```sh
OIDC_ISSUER=https://<your-org>.okta.com/oauth2/default
OIDC_CLIENT_ID=<client-id>
# defaults: OIDC_SCOPES="openid profile offline_access", OIDC_USER_CLAIM=preferred_username
```

## Command-line and agent sign-in

The command line needs tokens bound to the relay's origin. At Okta that is a **custom authorization server whose
audience is the origin**; Okta names the client in the token's `cid` claim, which the relay reads.

1. **Security → API → Authorization Servers → Add Authorization Server**, audience `https://ssh.example.com`.
2. Add an access policy and a rule that lets the CLI app use the authorization code (and, if you allow it, device)
   grant, with the scopes `openid` and `offline_access`.
3. **Applications → Create App Integration → OIDC → Native Application** (`shellsetu-cli`): authorization code with
   PKCE, sign-in redirect `http://127.0.0.1/callback`, refresh token, and the device authorization grant only if you
   turn it on.
4. Make sure the access token carries the user claim (`OIDC_USER_CLAIM`); add it as a claim on that authorization
   server if it does not.

```sh
OIDC_CLI_CLIENT_ID=<shellsetu-cli client ID>
# OIDC_CLI_SCOPES="openid offline_access"   (default)
# OIDC_CLI_DEVICE=on                         only to allow shellsetu login --device
```

The relay takes a CLI token whose `aud` is exactly `https://ssh.example.com` and whose `cid` is the CLI client. Both
the page's and the CLI's tokens must come from the issuer in `OIDC_ISSUER`, so use the custom authorization server's
issuer for both.

The agent app (`OIDC_AGENT_CLIENT_ID`) is a third native app on the same authorization server; see
[AI agents](../../terminal-and-agents/ai-agents.md).

## Check it works

- `curl -fsS https://ssh.example.com/api/v1/config` shows `"state":"on"` and your Okta endpoints.
- The page sends you to Okta and back, and shows your username.
- With the command line on, `shellsetu login --server https://ssh.example.com` then `shellsetu ls` work.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| The browser's token request fails with a CORS error | add `https://ssh.example.com` as a CORS trusted origin |
| 401 from the relay | `OIDC_ISSUER` is the org server but tokens come from a custom one (or the reverse): copy `iss` from a token |
| `LOCAL_CA_REQUIRED_CLAIM=groups=…` refuses everyone | no `groups` claim in the ID token; add one |
| `shellsetu login` says the token is not bound to the origin | the authorization server's audience is not exactly `https://ssh.example.com` |

## Limits

- The command line works only with a custom authorization server (the audience must be the relay's origin).
