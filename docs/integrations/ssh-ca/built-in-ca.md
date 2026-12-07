# Built-in CA (`CERT_ISSUER=local`)

You have no Vault, OpenBao or step-ca, and a small team. The relay can hold an SSH CA key itself and sign. Everything
else is the same as with an external CA: sign-in is required, the same route, the same 10 signings per person per
minute, the same `certificate issued` line, and the same serial and fingerprint reported to the access service and
the webhook.

## What it gives you

- Certificates without another service to run.
- A policy you write in settings: principals, required claim, lifetime, extensions, source address.
- The CA public key served at `GET /api/v1/certificates/ca`, for your servers.

## Prerequisites

- [Sign-in](../identity/oidc.md) on.
- A place to keep the CA key that only the relay can read: a Kubernetes secret, or a [cloud key service](cloud-kms.md).

## Create the CA key

```sh
ssh-keygen -t ed25519 -f shellsetu_ca -C shellsetu-ca -N ''   # once, somewhere safe
kubectl create secret generic shellsetu-ca --from-file=ca_key=shellsetu_ca
```

Mount the secret with `defaultMode: 0400` (`0440` with an `fsGroup` works too; never readable by others):

```yaml
      volumes:
        - name: ca
          secret:
            secretName: shellsetu-ca
            defaultMode: 0400
      containers:
        - name: shellsetu
          volumeMounts:
            - {name: ca, mountPath: /etc/shellsetu, readOnly: true}
```

Ed25519 is preferred; ECDSA works; RSA must be at least 3072 bits; DSA is refused. An encrypted key needs
`LOCAL_CA_KEY_PASSPHRASE_FILE`.

## ShellSetu settings

```sh
CERT_ISSUER=local
LOCAL_CA_KEY_FILE=/etc/shellsetu/ca_key
LOCAL_CA_USER_PRINCIPAL=true
LOCAL_CA_USER_DOMAIN=example.com
OIDC_USER_CLAIM=email
LOCAL_CA_REQUIRED_CLAIM=groups=ssh-users
```

With these, a person signed in as `Ada@example.com` with a verified e-mail, in the `ssh-users` group, gets a
certificate for the principal `ada`.

| Setting | Default | What it does |
| --- | --- | --- |
| `CERT_ISSUER` | inferred | must be `local`; never inferred |
| `LOCAL_CA_KEY_FILE` | unset | absolute path to the CA's OpenSSH private key; read once at startup, kept in memory, never logged. Refused when others may read or write it, or its group may write it |
| `LOCAL_CA_KEY` | unset | instead of the file: `file:/absolute/path`, or a [cloud key](cloud-kms.md) (`awskms:`, `gcpkms:`, `azurekv:`). Exactly one of the two |
| `LOCAL_CA_KEY_PASSPHRASE_FILE` | unset | a file holding an encrypted key's passphrase; same permission rule |
| `LOCAL_CA_TTL` | `8h` | how long a certificate is valid, `5m` to `24h` |
| `LOCAL_CA_PRINCIPALS` | unset | principals every signed-in person gets. An administrative account here (`root`, `admin`) without `LOCAL_CA_REQUIRED_CLAIM` is warned about |
| `LOCAL_CA_REQUIRED_CLAIM` | unset | `claim=value`, e.g. `groups=ssh-admins`: a token without it gets no certificate. A **top-level** claim only, and one people cannot edit |
| `LOCAL_CA_USER_PRINCIPAL` | `false` | `true` also grants the person's own name (the part before `@`, lowercased) as a principal |
| `LOCAL_CA_USER_DOMAIN` | unset | required with `LOCAL_CA_USER_PRINCIPAL`: the sign-in name must be `<name>@<this domain>` |
| `LOCAL_CA_TRUST_USER_CLAIM` | `false` | `true` states that people cannot choose or change `OIDC_USER_CLAIM` (Entra ID's `upn`), so a claim other than a verified `email` may be the principal |
| `LOCAL_CA_USER_DENY` | unset | more names the person's own name never becomes, beside the built-in list (`root`, `admin`, `ubuntu`, `ec2-user` and other system and image accounts) |
| `LOCAL_CA_EXTENSIONS` | `permit-pty` | from `permit-pty`, `permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-user-rc` |
| `LOCAL_CA_SOURCE_ADDRESS` | unset | addresses or networks written into the `source-address` critical option, e.g. the relay's egress address |

At least one of `LOCAL_CA_PRINCIPALS` and `LOCAL_CA_USER_PRINCIPAL` is required: a certificate without principals
would be valid for every account.

## What each certificate is

- A user certificate for the public key the page made.
- Principals from the policy only. The page may ask for fewer, never more (403 `certificate_refused`).
- Valid from one minute before signing for `LOCAL_CA_TTL`, but **never past five minutes after the person's token
  expires**: a sign-in the issuer stops renewing ends its certificates within minutes.
- A random non-zero 64-bit serial.
- Key ID `shellsetu user=<sign-in name> serial=<serial>`, which sshd logs at every login.
- Extension `permit-pty` only, unless `LOCAL_CA_EXTENSIONS` adds others; no critical options unless
  `LOCAL_CA_SOURCE_ADDRESS` is set.

**Who gets a certificate is the relay's own policy.** With an access service configured, signing does not ask it. A
certificate works off the relay, with any SSH client, on every server that trusts the CA. Use
`LOCAL_CA_REQUIRED_CLAIM` to limit who can get one.

## Trust it on your servers

```sh
curl -fsS https://ssh.example.com/api/v1/certificates/ca | sudo tee /etc/ssh/trusted_user_ca.pub
ssh-keygen -lf /etc/ssh/trusted_user_ca.pub          # compare with ca_fingerprint in the relay's log
```

Then [prepare your servers](../../getting-started/prepare-your-servers.md).

## Check it works

- The log at startup: `certificates are signed by the relay's own CA … ca_fingerprint=SHA256:…`, then
  `certificate issuer reachable issuer=local addr=/etc/shellsetu/ca_key`.
- `curl https://ssh.example.com/api/v1/certificates/ca` answers one `authorized_keys` line whose fingerprint matches.
- Sign in: the identity card shows your principals; the log has `certificate issued … issuer=local`.

## Rotating the key

1. Add the new CA's public key to `TrustedUserCAKeys` beside the old one, on every server.
2. Switch the relay to the new key.
3. Remove the old key once its last certificates (at most `LOCAL_CA_TTL`) have expired.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| The relay refuses everything and the log names the key file | its mode lets others read it, it is encrypted without a passphrase file, or it is DSA or short RSA |
| 403 `certificate_refused` | the required claim is missing, the person's name is not in `LOCAL_CA_USER_DOMAIN`, is on the deny list, or `email_verified` is not the boolean `true` |
| `LOCAL_CA_REQUIRED_CLAIM=realm_access.roles=…` refuses everyone | dotted names are not paths; use a top-level claim |
| `LOCAL_CA_*` set and ignored with a warning | Vault, OpenBao or step-ca is configured too: set `CERT_ISSUER=local` |

## Limits

- **There is no revocation list.** Keep `LOCAL_CA_TTL` short.
- Whoever holds the key file can sign for any principal: keep it in the secret store only, readable by the relay
  alone. Or keep it in a [cloud key service](cloud-kms.md).
