# SSH servers: trust ShellSetu's certificates

`setup.sh` runs as root on each SSH server. It sets the server up to accept the short-lived certificates that
ShellSetu gets from Vault, OpenBao, step-ca or the relay's own CA, and it keeps those certificates out of `root` and
the system accounts. You can run it again and again. It runs every check before it changes anything, and if
anything fails after the first change, it puts everything back. That includes removing any accounts the run
created. `--dry-run` runs the same checks, shows every change as a diff, and changes nothing.

```sh
sudo sh setup.sh --vault https://vault.example.com --fingerprint SHA256:... --dry-run   # Vault/OpenBao: /v1/ssh/public_key
sudo sh setup.sh --vault https://vault.example.com --fingerprint SHA256:...
sudo sh setup.sh --relay https://ssh.example.com                    # CERT_ISSUER=local: GET /api/v1/certificates/ca
sudo sh setup.sh --step-ca https://ca.example.com --step-root root_ca.crt   # step-ca: GET /ssh/roots, its userKey
sudo sh setup.sh --file ./user_ca.pub
```

What it does:

1. **The CA key.** It fetches the key over https with curl. It does not follow redirects, and it refuses a URL
   containing `@`. It never uses wget, because busybox's wget does not verify TLS. `--ca-cert` names a private CA
   for TLS. The script accepts only exactly one `ssh-…` or `ecdsa-…` public-key line whose base64 holds a key of
   that same type, and that `ssh-keygen -l` reads. It refuses options such as `cert-authority,command=…`,
   certificates, private keys and mismatched types, and it never echoes key material. Pass the fingerprint you
   expect with `--fingerprint SHA256:…`. It writes the key to `/etc/ssh/shellsetu_user_ca.pub` with mode 0644. If
   a different key is already there, it is replaced only with `--replace-key`.
2. **The drop-ins.** It writes `/etc/ssh/sshd_config.d/50-shellsetu.conf` with
   `TrustedUserCAKeys /etc/ssh/shellsetu_user_ca.pub`. By default it also writes the deny block described below to
   `/etc/ssh/sshd_config.d/00-shellsetu-deny.conf`; `--allow-system-accounts` removes that file. `sshd_config` must
   read `sshd_config.d/*.conf` at top level, before any `Match` line and before any other `Include`. If it does not
   read it, the script changes nothing and tells you to run again with `--edit-main`, which adds the `Include` line
   at the top. If the `Include` comes after a `Match` line or another `Include`, the script refuses and says which
   line to move. `Include` needs OpenSSH 8.2. On an older sshd the
   script changes nothing and prints the lines to put in `sshd_config` itself. Do not add an `Include` there.
3. **Accounts.** With `--create-user ada,bob`, it creates the accounts that are missing (useradd, or adduser on
   Alpine) and gives each new account the password field `*`. It refuses:
   - system account names;
   - names below `UID_MIN`;
   - a name that already exists as a group.

   Without this option, each account must already exist, for example through LDAP/SSSD or configuration
   management.
4. **Checking and reloading.** It backs up every file it changes as `<file>.shellsetu-bak.<time>` and runs
   `sshd -t`. Then it checks with `sshd -T` that sshd really uses this CA file. With the deny block, it also checks
   that `root` gets the empty principals file and no principals command, for connections from a few different
   addresses and host names. A file read earlier can win over both. If any check fails, the run fails and
   everything is undone. The undo carries on past a step that fails, such as a `userdel` that is refused, and
   reports each failure. If all pass, it reloads `ssh.service` or `sshd.service` (systemd), OpenRC's `sshd`, or
   the pid in `/run/sshd.pid`. A failed reload also undoes the run. `--no-reload` skips the reload.
5. **Verify.** Connect through ShellSetu, then run `journalctl -u ssh -u sshd | grep 'Accepted publickey'`:
   `Accepted publickey for ada from … ED25519-CERT SHA256:… ID shellsetu-… (serial N) CA ED25519 SHA256:…`. N is
   the serial in the relay's `certificate issued … serial=N` line (docs/LOGS.md).

## Which certificate logs in as which account

- **By default**, sshd accepts a certificate only when one of its principals is the account name: a certificate for
  `ada` logs in as `ada` and as nothing else. This matches the per-person Vault role from
  `scripts/vaultssh/setup.sh`. It is only as safe as the claim that name comes from. That claim must be one people
  cannot edit and that never holds a comma: Vault turns `mallory,root` into the two principals `mallory` and `root`
  (`scripts/vaultssh/README.md`).
- **Root and the system accounts are kept out by default.** A `Match User …` block gives them an empty principals
  file and `AuthorizedPrincipalsCommand none`, so no certificate logs in as them, whatever its principals. This
  holds even when a principals command is configured elsewhere. Keys in `authorized_keys` still work. The block
  covers:
  - `root`;
  - every local account with a UID below `UID_MIN` (from `/etc/login.defs`, found with `getent passwd`);
  - a fixed list of system and image default accounts: Debian's `proxy`, `backup`, `_apt` and others, RHEL's
    `rpc`, `tss`, `sssd` and others, and `ubuntu`, `ec2-user` and so on.

  The list is built when the script runs, so run it again after adding system accounts. `getent passwd` lists
  every account, so with SSSD's `enumerate = true` against a large directory it can be slow.

  **Why it holds.** For a keyword set in `Match` blocks, sshd uses the first `Match` block that applies and sets it.
  The deny block is the first `Match` block sshd reads, because of where it sits:
  - its drop-in sorts first;
  - the drop-ins are included before any `Match` line in `sshd_config`;
  - a drop-in that sorts before it may have no `Match` or `Include` line, which the script checks.

  So a later block such as `Match Address *,!127.0.0.1` with `AuthorizedPrincipalsFile none` cannot undo it, wherever
  it is and however it is written. This holds only while the order stays that way. The script checks the order
  when it runs, but sshd does not. If a drop-in that sorts before `00-shellsetu-deny.conf` gains a `Match` block, or
  `sshd_config` is edited later, the guarantee is gone until the next run notices it and refuses. So run the script
  again whenever the SSH configuration changes, for example on every run of your configuration management. The test logs in for real as root from 127.0.0.2 to show this.

  **Defence in depth.** Before it changes anything, the script also refuses to go on if any `Match` block in
  `sshd_config` or the files it includes sets `AuthorizedPrincipalsFile`, `AuthorizedPrincipalsCommand`,
  `AuthorizedPrincipalsCommandUser` or `TrustedUserCAKeys`. This includes files that are included from inside a
  `Match` block. The scan reads keywords and `Include` arguments as sshd does: quotes removed, `Key=value` split,
  globs expanded without splitting names at spaces. After writing, `sshd -T` checks root from five
  address-and-host pairs, including 127.0.0.2 and an IPv6 address. No check can try every combination of address,
  host, local address and port; the first-match rule is what covers them all.

  For a refused root login, sshd logs `No user for AuthorizedPrincipalsCommand specified, skipping` next to
  `Certificate does not contain an authorized principal`. That line comes from `AuthorizedPrincipalsCommand none`
  in the deny block. It is expected, and the login fails closed.

  Vault templating cannot refuse such names, so this is the guard. `--allow-system-accounts` leaves the block out.
  Also set **`PermitRootLogin no`**. `prohibit-password` is not enough, because it still accepts a certificate for
  root.
- **`--principals-dir`** adds `AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u`. A certificate then logs in as
  an account only when one of its principals is listed, one per line, in `/etc/ssh/auth_principals/<account>`. The
  file must be owned by root and not writable by others. An account with no file gets no certificate login. Use
  this for email principals (`ada@example.com` listed in `auth_principals/ada`), or for shared accounts such as
  `deploy` that list several people. With `--create-user`, each new account's file lists its own name.

## Make ShellSetu the only way in

Backstage (or another access service) and the mesh decide who reaches which server only for connections through
ShellSetu's relay. With plain `ssh`, a certificate taken out of the browser tab works from anywhere that reaches
port 22, until it expires, even after the person's access was removed. So on each server, do one or both:

- **Let only the relay reach port 22.** Use a host firewall (`ufw allow from 203.0.113.7 to any port 22 proto tcp`,
  then `ufw deny 22/tcp`). Or use a NetBird policy from the relay's group to the servers on TCP 22, with the default
  "All" policy removed. Or use a Tailscale grant from `tag:shellsetu-relay` to the servers on `tcp:22` and none to
  people.
- **Accept only certificates bound to the relay**: `scripts/vaultssh/setup.sh --source-address <relay egress>`, or
  `LOCAL_CA_SOURCE_ADDRESS` for the relay's own CA. sshd then refuses such a certificate from any other address.
  This script needs nothing extra for it: sshd enforces the `source-address` critical option by itself.

## Command audit

`--audit` does not install anything, because this repository ships no auditd rules. It prints where the docs
describe the setup: docs/GUIDE.md, "What the server's audit log sees", and the relay's `certificate issued` and
`relay opened` lines in docs/LOGS.md, which carry the serial that sshd logs.

## Ansible

```yaml
- name: Trust ShellSetu's user CA
  ansible.builtin.script:
    cmd: files/shellsetu/setup.sh --vault https://vault.example.com --fingerprint SHA256:...
  become: true
  register: shellsetu_ssh
  changed_when: "'nothing changed' not in shellsetu_ssh.stdout"
```

`ansible.builtin.script` copies the script from the controller and runs it on each host. In this example the
script is kept as `files/shellsetu/setup.sh` next to the playbook. To preview, add `--dry-run` to `cmd`. Ansible's
own `--check` skips the task without running it.

## The test

`setup_test.go` runs the script against a configuration directory of its own (`--etc`), using the real
`sshd -t`/`-T`. It checks:

- the files it writes, and that a dry run changes nothing;
- that `root`, `daemon`, `ubuntu` and `systemd-timesync` get the empty principals file, and that
  `--allow-system-accounts` leaves it out;
- that a second run changes nothing;
- that a different key needs `--replace-key`;
- that root gets `AuthorizedPrincipalsCommand none` even with a principals command in a later file;
- that an earlier `Match Address` block setting a principals file is refused before any change;
- that a configuration read before the deny block is refused before any change: a `Match` line before the
  `Include`, another `Include` before it, or a drop-in that sorts first and has a `Match` block;
- for the review's four bypasses (a quoted `Include` glob, an `Include` inside a `Match` block, quoted keywords, a
  space in a drop-in's name), that each is refused before any change. Each is also added after a successful run,
  and then a real login as root from 127.0.0.2 with a root certificate is refused, while the same login works
  without the deny block. The login part runs only as root;
- the rollback after `sshd -t` fails, after `TrustedUserCAKeys` is shadowed, and after an earlier root principals
  file wins;
- that the rollback goes on past a failing `userdel` (using stand-in commands);
- the missing-`Include` case;
- every refused key form (two keys, a certificate, a certificate's blob or another type's blob under `ssh-ed25519`,
  a `cert-authority,command=` line, a private key), with no key material in the error;
- the refused names, fingerprint, URLs and mount.

It reloads nothing and creates no account, and it skips without `sshd` or `ssh-keygen`:
`go test -count=1 -v ./scripts/server-setup/`.
