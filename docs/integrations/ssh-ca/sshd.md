# Setting up sshd

Your servers already run OpenSSH. The only change ShellSetu needs there is that sshd trusts your CA for user
certificates:

```sh
# /etc/ssh/sshd_config.d/50-shellsetu.conf
TrustedUserCAKeys /etc/ssh/trusted_user_ca.pub
```

[Prepare your servers](../../getting-started/prepare-your-servers.md) has the whole procedure: where each issuer's CA
public key comes from, the drop-in, principals and accounts (a directory, shared accounts with
`AuthorizedPrincipalsFile`, or configuration management), offboarding, and how to check it works.

## What sshd sees

- **The connection comes from the relay's address.** The relay dials the server; the browser never does. sshd logs
  the relay's address as `from`. The person is found through the certificate.
- **The certificate names the session.** sshd logs, at login:

    ```
    Accepted publickey for <user> from <relay address> port <port> ssh2: ED25519-CERT SHA256:<fingerprint> ID <key id> (serial <serial>) CA ED25519 SHA256:<CA fingerprint>
    ```

    The serial and fingerprint are the ones the relay reports with the session and the identity card shows. With the
    built-in CA the key ID is `shellsetu user=<sign-in name> serial=<serial>`; with Vault, OpenBao and step-ca the
    issuer chooses it (step-ca is sent the signed-in person as `keyID`).
- **Extensions.** A certificate needs `permit-pty` for an interactive shell. The built-in CA grants only `permit-pty`
  unless `LOCAL_CA_EXTENSIONS` adds others; with Vault and step-ca, the role or provisioner decides. A Files tab opens
  only the `sftp` subsystem.
- **Algorithms.** The SSH client offers `mlkem768x25519-sha256` (post-quantum) first and nothing built on SHA-1. A
  server that offers only SHA-1 key exchange is refused as outdated.

## sshd settings that matter

| sshd setting | Why |
| --- | --- |
| `TrustedUserCAKeys` | required: the CA that signs your people's certificates |
| `AuthorizedPrincipalsFile` | optional: which certificate principals may log in as which account |
| `ClientAliveInterval`, `ClientAliveCountMax` | while a browser tab is frozen in the background nothing can answer sshd's own keepalives; with `ClientAliveInterval 15` and `ClientAliveCountMax 3` a session ends after about 45 seconds frozen, and the tab reconnects when shown. Raise them, or leave `ClientAliveInterval` at its default (0), where sessions must outlast long freezes |
| `MaxStartups` | an sshd at its limit closes new connections before its identification line; the relay reports that as 4002 |
| `MaxSessions` | the terminal's autocomplete opens extra exec channels on the same connection; where they are refused, autocomplete turns itself off for that tab |
