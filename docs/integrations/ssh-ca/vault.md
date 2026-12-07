# HashiCorp Vault

You probably already run Vault. Its SSH secrets engine is a certificate authority, and its JWT auth method can take
your identity provider's tokens. ShellSetu puts the two together: after sign-in, the relay logs in to Vault with the
person's token and has their key signed. The relay keeps no Vault token.

## What it gives you

- A short-lived SSH certificate for every signed-in person, signed by your Vault, for a key made in the tab.
- Principals, lifetime and extensions decided by your Vault role, not by ShellSetu.
- Vault's audit log records every signing, beside the relay's `certificate issued` line.
- The same Vault can hold each person's [keychain](../keychain.md).

## Prerequisites

- [Sign-in](../identity/oidc.md) is on (`OIDC_ISSUER`, `OIDC_CLIENT_ID`).
- A Vault the relay can reach over TLS, with a certificate the relay trusts (or `VAULT_CA_CERT`).
- Vault CORS allowing the page's origin: the page still talks to Vault for the keychain, and to sign while the relay
  cannot reach Vault.

## Setup in Vault

The commands below use a JWT auth mount at `jwt`, an SSH engine at `ssh` and a role named `shellsetu`. Change the
names to yours.

**1. The SSH secrets engine and its CA**

```sh
vault secrets enable -path=ssh ssh
vault write ssh/config/ca generate_signing_key=true key_type=ssh-ed25519
vault read -field=public_key ssh/config/ca > trusted_user_ca.pub     # for sshd: see "Setting up sshd"
```

**2. A signing role**: which accounts (principals) a certificate may name, for how long, and with which extensions.

```sh
vault write ssh/roles/shellsetu - <<'EOF'
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users": "deploy,ops",
  "default_user": "deploy",
  "allowed_extensions": "permit-pty",
  "default_extensions": {"permit-pty": ""},
  "ttl": "30m",
  "max_ttl": "1h"
}
EOF
```

Do **not** set `allow_user_key_ids` on a role a person can reach: it would let the requester choose the key ID that
sshd logs. ShellSetu never asks for one.

**3. A policy that may sign with that role**

```sh
vault policy write shellsetu-ssh - <<'EOF'
path "ssh/sign/shellsetu" {
  capabilities = ["update"]
}
EOF
```

**4. The JWT auth method, trusting your identity provider**

```sh
vault auth enable jwt
vault write auth/jwt/config \
  oidc_discovery_url="https://idp.example.com/" \
  bound_issuer="https://idp.example.com/"
```

Use the same issuer as `OIDC_ISSUER` (at Entra ID, the v2.0 issuer).

**5. The JWT role people log in with**

```sh
vault write auth/jwt/role/shellsetu \
  role_type=jwt \
  user_claim=sub \
  bound_audiences=<OIDC_CLIENT_ID> \
  token_policies=shellsetu-ssh \
  token_ttl=5m \
  token_bound_cidrs=10.42.0.0/16
```

- `bound_audiences` must include what the page presents: with `OIDC_TOKEN_USE=id_token` (the default) the client ID.
- `user_claim` names the Vault entity. Choose a claim that never changes for a person (a subject or object ID):
  the [keychain](../keychain.md) folder hangs on it.
- `token_bound_cidrs` restricts where the role can be used from. **Restrict it**: while the relay cannot reach Vault,
  the page logs in to Vault itself, and anyone holding the token can do the same. The relay's mesh check cannot cover
  that path. If you rely on the browser fallback, the bound must include your people's networks too.

**6. CORS for the page**

```sh
vault write sys/config/cors enabled=true allowed_origins=https://ssh.example.com
```

The page sends only `Content-Type` and `X-Vault-Token`, both among Vault's default allowed headers.

### For the command line

When the relay signs for `shellsetu ssh`, Vault is shown the **CLI token**. Add the CLI audience to the role, and
because Vault does not check the authorized party itself, bind it with `bound_claims` on the claim your issuer uses:

```sh
vault write auth/jwt/role/shellsetu \
  role_type=jwt user_claim=sub token_policies=shellsetu-ssh token_ttl=5m \
  bound_audiences="<OIDC_CLIENT_ID>,https://ssh.example.com" \
  bound_claims_type=string \
  bound_claims='{"azp":["<OIDC_CLIENT_ID>","<OIDC_CLI_CLIENT_ID>"]}'
```

At Entra ID the CLI audience is `OIDC_CLI_AUDIENCE`, and the page's tokens carry no `azp`: bind the page's audience in
a role of its own. Writing a role replaces it; write every field each time.

!!! tip "Next: make your servers accept these certificates"
    Each server needs one line, `TrustedUserCAKeys`, pointing at this CA's public key. No agent, no keys per person.
    [Prepare your servers](../../getting-started/prepare-your-servers.md) shows the steps and what a certificate
    looks like.

## ShellSetu settings

```sh
VAULT_ADDR=https://vault.example.com
VAULT_JWT_ROLE=shellsetu
VAULT_SSH_SIGN_PATH=ssh/sign/shellsetu
# optional:
VAULT_JWT_MOUNT=jwt                    # the default
VAULT_SSH_PRINCIPALS=deploy            # asked for as valid_principals; unset leaves them to the role
VAULT_CA_CERT=/etc/shellsetu/vault-ca.pem
```

| Setting | Default | What it does |
| --- | --- | --- |
| `VAULT_ADDR` | unset | **switches certificates on** (needs sign-in). A `VAULT_ADDR` set in the environment for another reason switches this on too |
| `VAULT_JWT_MOUNT` | `jwt` | the JWT auth method's mount path |
| `VAULT_JWT_ROLE` | unset | the JWT role to log in with. Required |
| `VAULT_SSH_SIGN_PATH` | unset | the SSH engine's sign path, e.g. `ssh/sign/shellsetu`. Required |
| `VAULT_SSH_PRINCIPALS` | unset | comma-separated principals to ask for |
| `VAULT_CA_CERT` | unset | PEM, inline or an absolute path: CA certificates the relay trusts for Vault's TLS, besides the system's |
| `CERT_ISSUER` | inferred as `vault` | set it when step-ca is configured too, or to `openbao` |

### Trusting Vault's CA

When Vault's TLS certificate comes from your own CA:

```sh
vault read -field=certificate <pki-mount>/cert/ca > vault-ca.pem
openssl x509 -in vault-ca.pem -noout -subject -fingerprint -sha256   # check it is the CA you expect
```

Set `VAULT_CA_CERT` to the file's contents (a value whose newlines were flattened to `\n` works too), or mount the
file and set its absolute path. Only the relay's calls to Vault trust it.

## The browser fallback

The page reads `certificates.signing` in `/api/v1/config`: `relay` once the relay's check of Vault has succeeded,
`browser` while it has not. With `browser` the page logs in to Vault and signs itself; with `relay`, if the relay
answers 503, the page signs that one certificate from the browser. A certificate the browser signed is not one the
relay vouches for (no `certificateVerified`).

## Check it works

1. The relay's log, shortly after start: `INFO certificate issuer reachable issuer=vault addr=https://vault.example.com`.
2. `curl -fsS https://ssh.example.com/api/v1/config` shows `"certificates":{"issuer":"vault","signing":"relay",…}`.
3. Sign in: the identity card shows the certificate, its principals and its expiry. The log has
   `certificate issued … issuer=vault`.
4. Vault's audit log has the JWT login, the `ssh/sign/shellsetu` request and `auth/token/revoke-self`.
5. Connect to a server that trusts the CA: sshd logs `Accepted publickey … (serial N)` with the same serial.

## Troubleshooting

The startup check's `cause` says what is wrong:

| `certificate issuer unreachable … cause=` | What to do |
| --- | --- |
| `this relay does not trust the issuer's TLS certificate; set VAULT_CA_CERT …` | set `VAULT_CA_CERT`, or add the CA to the image's trust store (`SSL_CERT_DIR` / `SSL_CERT_FILE`) |
| `VAULT_CA_CERT …` | the setting cannot be used; the sentence says why |
| `the issuer's host name does not resolve (DNS): …` | fix `VAULT_ADDR`, or the cluster's DNS |
| `connection refused: …` | the port, or the service |
| `timeout: no answer within 5s` | a firewall or network policy drops the traffic |
| `the issuer answered HTTP status 503` | Vault is sealed (503) or not initialized (501) |

While it lasts, the warning says `pages_sign=browser`: pages sign with Vault themselves.

| Symptom | Cause and fix |
| --- | --- |
| 403 `certificate_refused` with Vault's reason | the role refused: a principal not in `allowed_users`, a role or policy mismatch |
| The JWT login fails | `bound_audiences` does not include the client ID (or CLI audience), or `bound_issuer` differs from the token's `iss` |
| The browser fallback fails with a CORS error | `sys/config/cors` does not allow `https://ssh.example.com` |
| `a Vault token could not be revoked; it expires by itself` in the log | revoke-self failed; keep `token_ttl` short |

## Limits

- The relay signs only Ed25519 and ECDSA P-256 keys.
- The browser fallback cannot be covered by the relay's mesh check; restrict the role at Vault.
- The relay signs no certificate for AI agents in this version (403 `agent_certificates_off`).
