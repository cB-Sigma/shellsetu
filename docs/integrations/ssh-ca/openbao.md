# OpenBao

You run [OpenBao](https://openbao.org), the open-source fork of Vault. ShellSetu uses it exactly as it uses Vault:
`CERT_ISSUER=openbao` selects the same driver, with the same `VAULT_*` settings. Only the name differs: the log says
`issuer=openbao`, and the page is told `"issuer":"openbao"`.

## What it gives you

Everything the [Vault](vault.md) page lists: a short-lived certificate per signed-in person, principals and lifetime
decided by your OpenBao role, the browser fallback while the relay cannot reach OpenBao, and the
[keychain](../keychain.md) in the same OpenBao.

## Prerequisites

As for Vault: [sign-in](../identity/oidc.md) on, OpenBao reachable over TLS, and CORS allowing the page's origin.

## Setup in OpenBao

Follow the [Vault setup](vault.md#setup-in-vault) with `bao` in place of `vault`:

```sh
bao secrets enable -path=ssh ssh
bao write ssh/config/ca generate_signing_key=true key_type=ssh-ed25519
bao write ssh/roles/shellsetu - <<'EOF'
{"key_type": "ca", "allow_user_certificates": true, "allowed_users": "deploy,ops", "default_user": "deploy",
 "allowed_extensions": "permit-pty", "default_extensions": {"permit-pty": ""}, "ttl": "30m", "max_ttl": "1h"}
EOF
bao policy write shellsetu-ssh - <<'EOF'
path "ssh/sign/shellsetu" { capabilities = ["update"] }
EOF
bao auth enable jwt
bao write auth/jwt/config oidc_discovery_url="https://idp.example.com/" bound_issuer="https://idp.example.com/"
bao write auth/jwt/role/shellsetu role_type=jwt user_claim=sub \
  bound_audiences=<OIDC_CLIENT_ID> token_policies=shellsetu-ssh token_ttl=5m
bao write sys/config/cors enabled=true allowed_origins=https://ssh.example.com
```

Every call the driver makes was checked against OpenBao 2.x's source: the JWT login (`POST /v1/auth/<mount>/login`
with `role` and `jwt`), the sign request (`POST /v1/<mount>/sign/<role>` with `public_key`, `cert_type`,
`valid_principals`), `POST /v1/auth/token/revoke-self`, the `X-Vault-Token` header, errors as `{"errors": [...]}`, and
`GET /v1/sys/health` (200 active, 429 standby, 501 not initialized, 503 sealed).

!!! tip "Next: make your servers accept these certificates"
    Each server needs one line, `TrustedUserCAKeys`, pointing at this CA's public key. No agent, no keys per person.
    [Prepare your servers](../../getting-started/prepare-your-servers.md) shows the steps and what a certificate
    looks like.

## ShellSetu settings

```sh
CERT_ISSUER=openbao
VAULT_ADDR=https://bao.example.com
VAULT_JWT_ROLE=shellsetu
VAULT_SSH_SIGN_PATH=ssh/sign/shellsetu
# optional: VAULT_JWT_MOUNT, VAULT_SSH_PRINCIPALS, VAULT_CA_CERT (OpenBao's TLS CA)
```

`openbao` is never inferred: without `CERT_ISSUER=openbao` the same settings are treated as Vault, which works but
logs and reports `vault`.

## Check it works

- The log says `certificate issuer reachable issuer=openbao`.
- `/api/v1/config` shows `"certificates":{"issuer":"openbao",…}`.
- Signing in gives a certificate; the log has `certificate issued … issuer=openbao`.

## Troubleshooting

The same as for [Vault](vault.md#troubleshooting). OpenBao has no performance or DR standbys, so Vault's 472 and 473
health answers never come.

## Limits

- The [keychain](../keychain.md) on OpenBao uses only APIs OpenBao kept from Vault 1.14, but it has not yet been run
  against an OpenBao server in this repository's tests.
