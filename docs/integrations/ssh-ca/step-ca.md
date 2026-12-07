# step-ca

You run Smallstep's step-ca, with an SSH CA and an OIDC provisioner that trusts your identity provider. ShellSetu
presents the person's ID token to it as the one-time token, and step-ca signs the key made in the tab. Only the relay
talks to step-ca: the browser never does.

## What it gives you

- A short-lived SSH certificate per signed-in person, with principals and lifetime decided by your provisioner.
- The signed-in person as the certificate's `keyID`, which sshd logs at every login.
- A connection to step-ca that trusts only the root you pinned, as `step ca bootstrap` does.

## Prerequisites

- [Sign-in](../identity/oidc.md) on, with `OIDC_TOKEN_USE=id_token` (the default; step-ca needs the ID token).
- `offline_access` among `OIDC_SCOPES` (it is in the default): step-ca takes each ID token **once**, so the page needs a
  fresh one for every signing, from a silent renewal.
- step-ca with SSH enabled, reachable from the relay over https.

## Setup in step-ca

**1. An SSH CA.** If step-ca was set up without one, initialise it with SSH (`step ca init --ssh`) or add the SSH user
and host keys to its configuration.

**2. An OIDC provisioner for your identity provider**, whose client ID is the audience of the page's ID token (the
page's `OIDC_CLIENT_ID`):

```sh
step ca provisioner add shellsetu --type OIDC --ssh \
  --client-id <OIDC_CLIENT_ID> \
  --client-secret "" \
  --configuration-endpoint https://idp.example.com/.well-known/openid-configuration
```

Set the SSH user certificate durations on the provisioner to what you want (step's `--ssh-user-default-dur` and
`--ssh-user-max-dur` flags), and restart or reload step-ca. step-ca decides which principals an OIDC user gets;
`STEP_CA_PRINCIPALS` asks for specific ones.

**3. The root fingerprint**, to pin it in the relay:

```sh
step certificate fingerprint "$(step path)/certs/root_ca.crt"
```

**4. The SSH user CA key**, for your servers:

```sh
step ssh config --roots > trusted_user_ca.pub     # see "Prepare your servers"
```

For the command line, step-ca is shown the CLI's token too: it needs an OIDC provisioner that takes it (its client ID
being that token's audience).

!!! tip "Next: make your servers accept these certificates"
    Each server needs one line, `TrustedUserCAKeys`, pointing at this CA's public key. No agent, no keys per person.
    [Prepare your servers](../../getting-started/prepare-your-servers.md) shows the steps and what a certificate
    looks like.

## ShellSetu settings

```sh
STEP_CA_URL=https://ca.example.com
STEP_CA_ROOT_FINGERPRINT=<hex SHA-256 of the root certificate>
# optional:
STEP_CA_PROVISIONER=shellsetu      # for the log only; step-ca chooses the provisioner from the token
STEP_CA_PRINCIPALS=deploy          # unset leaves them to the provisioner
CERT_ISSUER=step-ca                # needed only when Vault is configured too
```

| Setting | Default | What it does |
| --- | --- | --- |
| `STEP_CA_URL` | unset | **switches step-ca on** (needs sign-in); https only |
| `STEP_CA_ROOT_FINGERPRINT` | unset | required: the relay fetches `/root/<fingerprint>` once, checks it, and trusts only that root for every request |
| `STEP_CA_PROVISIONER` | unset | the provisioner's name, for the log |
| `STEP_CA_PRINCIPALS` | unset | comma-separated principals to ask for |

The relay sends `POST /1.0/ssh/sign` with the public key, the ID token as `ott`, `certType: user`, the principals and
the signed-in person as `keyID`.

## Check it works

- The log, shortly after start: `certificate issuer reachable issuer=step-ca` (the root was fetched, matched the
  fingerprint, and `/health` answered), and `certificates come from step-ca`.
- Sign in: the identity card shows a certificate. Renew it from the card: it works again, with a new ID token.
- The log has `certificate issued … issuer=step-ca`.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `certificate issuer unreachable … cause="step-ca's root certificate does not match STEP_CA_ROOT_FINGERPRINT; …"` | set the fingerprint of step-ca's root (`step certificate fingerprint`) |
| `… cause="the issuer answered HTTP status …"` | step-ca is unhealthy |
| 403 `certificate_refused` with "token already used" | the same ID token was presented twice; the page renews before each signing, so check that `offline_access` is in `OIDC_SCOPES` and refresh tokens are allowed |
| The card says renewing the certificate needs a new sign-in | the silent renewal failed or returned a token whose nonce was already used |
| The card says step-ca can't be reached | there is no browser fallback with step-ca; until it is back there is no certificate |

## Limits

- No browser fallback: a browser cannot call step-ca (it sends no CORS headers).
- `OIDC_TOKEN_USE` must be `id_token`.
