# Prepare your servers

With certificates, your servers need one thing from ShellSetu: to trust your CA. There is no agent to install, no
key to copy per person, and no `authorized_keys` to keep up to date. This page is what you do **once per server**,
**once in total**, and **per person** (nothing, if you already have a directory).

## What the server receives

Every time someone connects, your CA signs a fresh **SSH user certificate** for a key made on the spot. It is a
small file that OpenSSH understands natively. `ssh-keygen -L -f <cert>` shows one like this:

```text
Type: ssh-ed25519-cert-v01@openssh.com user certificate
Public key: ED25519-CERT SHA256:4QeZsL4foBhUz8zu3X50D5ttH+xdn1qOjdNd8N9YOZ4
Signing CA: ED25519 SHA256:C9FrLUwvCcxfjMWqZBJshsIRHxKAv8hMPnPsFZ0rncU (using ssh-ed25519)
Key ID: "shellsetu-jwt-sub-ada"
Serial: 4242
Valid: from 2026-12-07T09:30:00 to 2026-12-07T10:00:00
Principals:
        ada
Critical Options: (none)
Extensions:
        permit-pty
```

What sshd does with each field:

| Field | What it means on the server |
| --- | --- |
| **Signing CA** | sshd accepts the certificate only if this CA's key is in `TrustedUserCAKeys`. That one line is the whole server-side setup. |
| **Principals** | the accounts it may log in as. Here only `ada`; asking to log in as `root` or `bob` is refused. |
| **Valid** | a short window, here 30 minutes, set by your CA. After that it is useless; nothing to revoke. |
| **Serial**, **Key ID** | written into sshd's own log at login, so one search ties the login to the person (see [Logs and SIEM](../integrations/logs-siem.md)). |
| **Extensions** | what the session may do, such as a terminal (`permit-pty`); your CA's role decides. |

The private key never leaves the browser tab or the CLI process, and no key is copied to the server.

## Once per server: trust the CA

Get the CA's public key from the issuer you chose:

=== "Vault"

    ```sh
    curl -fsS https://vault.example.com/v1/ssh/public_key | sudo tee /etc/ssh/trusted_user_ca.pub
    ```

    `ssh` is the SSH secrets engine's mount; the endpoint needs no token. Or
    `vault read -field=public_key ssh/config/ca`.

=== "OpenBao"

    ```sh
    curl -fsS https://bao.example.com/v1/ssh/public_key | sudo tee /etc/ssh/trusted_user_ca.pub
    ```

    The same API as Vault; `ssh` is the mount.

=== "step-ca"

    ```sh
    step ssh config --roots | sudo tee /etc/ssh/trusted_user_ca.pub
    ```

    That is step-ca's **SSH user** CA key, the one that signs user certificates.

=== "Built-in CA"

    ```sh
    curl -fsS https://ssh.example.com/api/v1/certificates/ca | sudo tee /etc/ssh/trusted_user_ca.pub
    ssh-keygen -lf /etc/ssh/trusted_user_ca.pub     # compare with ca_fingerprint in the relay's log
    ```

    The relay answers its CA public key at `GET /api/v1/certificates/ca` (with `CERT_ISSUER=local` only; no sign-in
    needed). The same route serves a CA key kept in a [cloud key service](../integrations/ssh-ca/cloud-kms.md).

Then add a drop-in and reload sshd:

```sh
sudo tee /etc/ssh/sshd_config.d/50-shellsetu.conf >/dev/null <<'EOF'
# ShellSetu: accept user certificates signed by this CA
TrustedUserCAKeys /etc/ssh/trusted_user_ca.pub
EOF
sudo sshd -t && sudo systemctl reload sshd     # the unit is "ssh" on Debian and Ubuntu
```

The drop-in directory is read when the main `sshd_config` has `Include /etc/ssh/sshd_config.d/*.conf`, as current
Debian, Ubuntu, Fedora and RHEL images do. If yours does not, put the line in `sshd_config` itself. `sshd -t` checks
the configuration before the reload, so a mistake does not lock you out.

!!! tip "Or let the setup scripts do it"
    - [`scripts/server-setup/setup.sh`](https://github.com/cB-Sigma/shellsetu/tree/main/scripts/server-setup), run as
      root on each server (or from Ansible): fetches the CA key from Vault, OpenBao, step-ca or the relay (HTTPS only,
      optionally pinned with `--fingerprint`), writes the drop-in, denies `root` and other system accounts by default,
      checks with `sshd -t` and `sshd -T`, and rolls everything back on any failure. `--dry-run` shows the plan.
    - [`scripts/vaultssh/setup.sh`](https://github.com/cB-Sigma/shellsetu/tree/main/scripts/vaultssh), run once against
      Vault or OpenBao: sets up per-person certificates (below), never overwrites configuration it did not make, and
      with `--source-address` binds every certificate to the relay
      (see [Make ShellSetu the only way in](#make-shellsetu-the-only-way-in)).

    Each script's README lists every option and its cautions.

## Once in total: which account a certificate opens

A certificate names **principals**: the accounts it may log in as. sshd lets a certificate log in as a user when the
user name is one of its principals (or, with `AuthorizedPrincipalsFile`, one of the names listed for that user). Who
gets which principals is decided once, at the CA, not per server and not per person:

| Issuer | Where principals come from |
| --- | --- |
| Vault, OpenBao | the SSH role: `allowed_users` and `default_user` (or `VAULT_SSH_PRINCIPALS`, which the relay asks for) |
| step-ca | the provisioner (or `STEP_CA_PRINCIPALS`) |
| Built-in CA | `LOCAL_CA_PRINCIPALS`, and with `LOCAL_CA_USER_PRINCIPAL=true` the person's own name |

### A certificate in each person's own name (Vault or OpenBao)

To give each person a principal of their own, from their sign-in, template the SSH role on the identity Vault built
from the JWT login. Carry a claim that holds the person's account name into the login's metadata, and use it as the
principal:

```sh
ACCESSOR=$(vault auth list -format=json | jq -r '."jwt/".accessor')

# the JWT role: keep every field you already have, and add the mapping
vault write auth/jwt/role/shellsetu \
  role_type=jwt user_claim=sub bound_audiences=<OIDC_CLIENT_ID> \
  token_policies=shellsetu-ssh token_ttl=5m \
  claim_mappings="<claim with the account name>=username"

# the SSH role: the person's own name, and nothing else
vault write ssh/roles/shellsetu - <<EOF
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users_template": true,
  "allowed_users": "{{identity.entity.aliases.$ACCESSOR.metadata.username}}",
  "default_user_template": true,
  "default_user": "{{identity.entity.aliases.$ACCESSOR.metadata.username}}",
  "allowed_extensions": "permit-pty",
  "default_extensions": {"permit-pty": ""},
  "ttl": "30m"
}
EOF
```

Leave `VAULT_SSH_PRINCIPALS` unset, so the role's default applies. The claim must be one people cannot change
themselves. With the built-in CA the same is `LOCAL_CA_USER_PRINCIPAL=true` with `LOCAL_CA_USER_DOMAIN`: see
[Built-in CA](../integrations/ssh-ca/built-in-ca.md).

## Per person: nothing but an account

There are no keys to distribute and no `authorized_keys` files. Each person needs only an account to log in to, and
there are three ways to provide one.

**1. A directory you already run.** Servers joined to LDAP through SSSD, FreeIPA or Active Directory already have an
account for everyone in it. Give each person a certificate in their own name (above), and there is nothing to do per
person.

**2. Shared role accounts, mapped per person.** Keep a few accounts (`deploy`, `ops`) and say who may use each with
`AuthorizedPrincipalsFile`:

```sh
sudo tee -a /etc/ssh/sshd_config.d/50-shellsetu.conf >/dev/null <<'EOF'
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
EOF
sudo mkdir -p /etc/ssh/auth_principals
printf 'ada\ngrace\n' | sudo tee /etc/ssh/auth_principals/deploy
sudo sshd -t && sudo systemctl reload sshd
```

A certificate with the principal `ada` may now log in as `deploy`. Sessions are still attributed to the person: sshd
logs the certificate's serial and key ID at login, and the relay's log, the access service and the webhook have the
same serial with the signed-in person (see [Logs and SIEM](../integrations/logs-siem.md)).

**3. Configuration management.** Create accounts with the tool that already manages your servers (Ansible, Puppet,
Chef, Salt, cloud-init), from the same list of people your identity provider has.

## Make ShellSetu the only way in

Your platform (Backstage, your access service) and your network (NetBird, Tailscale) decide every session that goes
**through ShellSetu**. They are not a lock on the server. A certificate, once signed, works with any SSH client on every
server that trusts the CA, until it expires, from any machine that can reach port 22. The key is made in the person's
own tab or CLI process, so a determined person can copy it out. Close that side door with either of these, and
preferably both:

**1. Only the relay reaches port 22.** People's devices never get a direct route to SSH.

=== "Firewall"

    ```sh
    # on each server (nftables shown; the same idea in iptables, security groups or your firewall)
    nft add rule inet filter input tcp dport 22 ip saddr != 10.42.0.7 drop    # 10.42.0.7: the relay's address
    ```

=== "NetBird"

    A policy that reaches your server groups on TCP 22 with **only the relay's group** as its source, and no policy
    giving people's groups port 22 on those servers.

=== "Tailscale"

    ```jsonc
    {"src": ["tag:shellsetu-relay"], "dst": ["tag:prod"], "ip": ["tcp:22"]}
    // and no grant giving people's devices tcp:22 on tag:prod
    ```

**2. Bind every certificate to the relay.** Put the relay's egress address in the certificate's `source-address`
critical option, so servers accept it only from there:

| Issuer | How |
| --- | --- |
| Vault, OpenBao | on the SSH role, `default_critical_options={"source-address":"<relay egress IP>"}`; **and** in the signing policy, `denied_parameters = { "critical_options" = [] }` (see below) |
| Built-in CA | `LOCAL_CA_SOURCE_ADDRESS=<relay egress IP>` |
| step-ca | a provisioner template that sets the `source-address` critical option |

!!! danger "Vault and OpenBao: deny `critical_options` in the policy"
    Vault does not merge the critical options a signing request names with the role's defaults: it **replaces**
    them. Setting `allowed_critical_options="source-address"` therefore lets anyone who can sign ask for a wider
    `source-address` (or none). Instead, deny the parameter in the policy that grants signing, so a request carrying
    `critical_options` at all is refused, and the role's default always applies:

    ```hcl
    path "ssh/sign/shellsetu" {
      capabilities      = ["update"]
      denied_parameters = { "critical_options" = [] }
    }
    ```

    ShellSetu never sends `critical_options`, so signing through it keeps working.

!!! warning "Keep a way back in"
    Before you shut port 22 to everything but the relay, keep a break-glass path you have tested: the cloud provider's
    serial console, an out-of-band network, or one administrators' address allowed alongside the relay.

With either in place, taking someone out of a team in your platform, or out of a group in your network, really ends
their access: new connections are refused, and the session they have open is cut at the next check. Keep certificate
lifetimes short as well, so anything that does leak expires soon.

## Offboarding

Disable the person in your identity provider. Then:

- **No new sign-in and no new certificate.** The page renews its certificate with a renewed token; once the provider
  stops renewing, no certificate follows.
- **Existing certificates expire on their own.** How soon is your CA's choice: the Vault role's `ttl` (30 minutes in
  the example above), the step-ca provisioner's duration, or `LOCAL_CA_TTL` for the built-in CA (default 8h, and never
  past five minutes after the person's token expires). There is no revocation list: keep lifetimes short.
- **Running sessions** outlive the token they were opened with. An [access service](../byo/access-service.md) or a
  [mesh check](../integrations/mesh/tailscale.md) ends them when access is withdrawn; otherwise they last until the
  person or the server ends them.
- **Accounts** in a directory are disabled there; local accounts with your configuration management.

## Check it works

1. On the server: `sudo sshd -T | grep -i trustedusercakeys` shows the file.
2. Sign in to ShellSetu and open the server: you get a shell without importing anything.
3. On the server, sshd's log has the login with the certificate:

    ```
    Accepted publickey for deploy from 10.42.0.7 port 51234 ssh2: ED25519-CERT SHA256:… ID … (serial 4242) CA ED25519 SHA256:…
    ```

    The serial is the one on the identity card and in the relay's `certificate issued` line.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| The card says the login was refused (`auth_failed`) | the certificate's principals do not include the user you log in as (the card's "Connect as…" sets the user; it is `root` until changed), or the user is not in its `AuthorizedPrincipalsFile` |
| sshd logs `Certificate invalid: name is not a listed principal` | as above |
| sshd logs that the CA is not trusted | `TrustedUserCAKeys` points at the wrong file, or the drop-in is not included |
| Works from the browser fallback but not through the relay (or the reverse) | both sign with the same Vault role; compare the principals on the identity card |
| An RSA certificate is refused on an old OpenSSH (7.2 to 7.7) | use Ed25519 or ECDSA; ShellSetu's own keys are Ed25519 |
