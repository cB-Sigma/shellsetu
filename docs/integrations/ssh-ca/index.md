# SSH certificate authority

You already have, or can switch on, an SSH certificate authority: Vault's or OpenBao's SSH secrets engine, or
step-ca. ShellSetu has it sign a short-lived certificate for a key made in the tab, right after sign-in. People import
nothing, you hand out nothing, and your servers only need to trust the CA.

If you have no CA yet, the relay can hold a CA key itself, on disk or in a cloud key service.

## How signing works

```mermaid
sequenceDiagram
  participant T as Browser tab
  participant R as Relay
  participant C as Vault / OpenBao / step-ca
  Note over T: makes an Ed25519 key in memory
  T->>R: POST /api/v1/certificates {publicKey} + Bearer token
  R->>R: verifies the token, checks the rate limit (and the mesh)
  R->>C: sign this public key, with the person's token
  C-->>R: user certificate
  R-->>T: certificate, serial, validBefore
  Note over R: logs "certificate issued" (never the token or the certificate)
```

1. The page makes a key and sends only its public half with the person's token. Only Ed25519 and ECDSA P-256 keys
   are signed.
2. The relay asks the issuer with the person's token:
    - **Vault / OpenBao**: a login to the JWT auth method, the sign request with `public_key`, `cert_type=user` and
      (when set) `VAULT_SSH_PRINCIPALS` as `valid_principals`; then the login's token is revoked, whatever happened.
    - **step-ca**: `POST /1.0/ssh/sign` with the person's ID token as the one-time token, `certType: user`, the
      configured principals and the signed-in person as `keyID`, over a connection that trusts only the pinned root.
    - **The relay's own CA**: no request at all; the relay signs with its key, by its own policy.
3. The relay answers the certificate, its serial and its expiry, and logs
   `certificate issued user=… serial=… valid_before=… client_kind=… issuer=…`.

The page renews the certificate, with a new key, a fifth of its lifetime before it expires (at least 30 seconds, at
most 5 minutes before).

## Choose an issuer

| Issuer | Settings | Who decides principals and lifetime | Browser fallback | Read |
| --- | --- | --- | --- | --- |
| HashiCorp Vault | `VAULT_ADDR`, `VAULT_JWT_ROLE`, `VAULT_SSH_SIGN_PATH` | the Vault role | yes, while the relay cannot reach Vault | [Vault](vault.md) |
| OpenBao | the same, plus `CERT_ISSUER=openbao` | the OpenBao role | yes | [OpenBao](openbao.md) |
| step-ca | `STEP_CA_URL`, `STEP_CA_ROOT_FINGERPRINT` | the provisioner | no: only the relay talks to step-ca | [step-ca](step-ca.md) |
| The relay's own CA | `CERT_ISSUER=local`, `LOCAL_CA_KEY_FILE`, principals | `LOCAL_CA_*` settings | no | [Built-in CA](built-in-ca.md) |
| A CA key in AWS KMS, Google Cloud KMS or Azure Key Vault | `CERT_ISSUER=local`, `LOCAL_CA_KEY=awskms:…` (or `gcpkms:`, `azurekv:`) | `LOCAL_CA_*` settings | no | [Cloud KMS](cloud-kms.md) (experimental) |

`CERT_ISSUER` is inferred when you leave it unset: `vault` when `VAULT_ADDR` is set, `step-ca` when `STEP_CA_URL` is set.
`openbao` and `local` are never inferred. With both Vault and step-ca configured you must set it. Setting
`CERT_ISSUER=step-ca` or `local` lets Vault stay configured for the [keychain](../keychain.md) only.

Then set up your servers: [Setting up sshd](sshd.md).

## What every issuer shares

- **Sign-in is required.** A certificate is issued for the signed-in person, and only through the relay's API.
- **A rate limit**: 10 signings per person per minute (429 `certificate_rate_limited`).
- **A startup check**: shortly after it starts, in the background, the relay checks the issuer once and logs
  `certificate issuer reachable` or `certificate issuer unreachable` with the cause; then every 5 minutes, logging only
  changes.
- **The serial is the thread.** The relay reports the serial and key fingerprint with each session (to the access
  service, the log, the webhook), and sshd logs the same at login. See [Logs and SIEM](../logs-siem.md).
- **The relay remembers what it issued**, in memory, while each certificate is valid, and marks a session that logs in
  with one of them `certificateVerified`. With several relay instances, each remembers only its own.

## Refusals

| Status and code | Meaning |
| --- | --- |
| 400 `request_invalid`, `request_too_large` | the body is not the expected JSON, or over 1 KiB |
| 400 `public_key_invalid`, `public_key_unsupported` | not one public key in authorized_keys form; or RSA, another curve, a certificate, a security key |
| 401 | no valid sign-in |
| 403 `certificate_refused` | the issuer (or the relay's own policy) refused; with the issuer's short reason |
| 403 `agent_certificates_off` | an agent asked; this version signs no certificate for agents |
| 404 `certificates_off` | no issuer is configured |
| 429 `certificate_rate_limited` | more than 10 signings per person per minute |
| 502 `issuer_bad_answer` | the issuer answered with something that is not a user certificate for that key |
| 503 `issuer_unavailable` / `misconfigured` | the issuer cannot be reached / the settings are broken |
