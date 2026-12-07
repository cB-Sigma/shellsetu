# Vault or OpenBao: one certificate per person

`setup.sh` prepares Vault (or OpenBao) so that the certificate ShellSetu gets for a signed-in person has **only that
person's own name** as its principal. Ada gets `ada` and Bob gets `bob`. Ada cannot get `bob`, `root` or any other
name, even if she asks for it, **as long as the claim the name comes from can never hold a comma**. Vault splits the
name at commas: a person named `mallory,root` gets both `mallory` and `root`, and `mallory, alice` gets `alice` and
`mallory`. See "Choosing the claim" below. ShellSetu needs no change for this. Vault's identity templating picks the name from a
claim in the person's sign-in token, and `VAULT_SSH_PRINCIPALS` stays **unset**: the relay and the page then ask for
the role's default, which is the person's own name.

```sh
export VAULT_ADDR=https://vault.example.com VAULT_TOKEN=...     # an operator token (BAO_ADDR/BAO_TOKEN for bao)
scripts/vaultssh/setup.sh --issuer https://login.example.com/realms/staff --audience shellsetu-page --dry-run
scripts/vaultssh/setup.sh --issuer https://login.example.com/realms/staff --audience shellsetu-page
```

The script uses only the `vault` or `bao` command line (the first one on `PATH`, or `--cli`). You can run it again
and again. It reads what is there and checks all of it before it writes anything. Anything it cannot read stops the
run: "permission denied" is never taken to mean "not there".

- It enables the SSH secrets engine and the JWT auth method only when they are missing, and it never replaces an
  existing SSH CA key.
- **The JWT auth configuration.** Vault replaces this whole configuration on every write. If the mount is set up for
  something else, the script refuses to touch it unless you pass `--replace-config`. "Something else" means another
  issuer or discovery URL, `jwks_url`, `jwt_validation_pubkeys`, JWKS pairs, an OIDC client, or a provider
  configuration, such as a CI system's keys. With `--replace-config`, every other role on that mount would trust the
  new issuer from then on. The script lists those roles and goes on only when you name all of them, and no others,
  with `--replace-config-roles a,b` (in any order). A mount that already trusts the issuer is left alone. Otherwise the
  script writes the configuration again with the fields it does not own kept: `default_role`,
  `jwt_supported_algs`, `namespace_in_state`, and the discovery CA. A JWT mount of ShellSetu's own avoids all of
  this (`--jwt-mount`).
- **Roles and policies it did not write.** The script refuses to overwrite them unless you pass `--adopt-existing`:
  - an SSH role is its own when its `key_id_format` is `shellsetu-{{token_display_name}}`;
  - a policy is its own when its first line is `# ShellSetu:`;
  - a JWT role is its own when it maps a claim to `ssh_user`.

  `--group keychain` would collide with the keychain's own policy, `shellsetu-keychain`, and is refused for that
  reason.
- **Vault's own policies.** `default` and `root` are never written: they are refused as `--policy` and as a
  `--group-role` name, with or without `--adopt-existing`.
- **The policies on an existing JWT role.** The script refuses any policy other than its own that you have not
  named with `--keep-policies`, whether the role was adopted or written by this script and then changed. The
  rewritten role may let in other people than before, and they must not inherit an administrator's policy, say.
  The script prints the role's old `token_policies` and `bound_claims` first. An existing ShellSetu JWT role that
  `scripts/vaultkeychain` extended is taken over with
  `--adopt-existing --keep-policies shellsetu-keychain`. Later runs need only `--keep-policies shellsetu-keychain`.
- **Other roles on the SSH mount.** If the mount has other roles, the script refuses unless you pass
  `--shared-mount`. Every role on a mount signs with the same CA key, so a server that trusts it also accepts those
  roles' certificates. Give ShellSetu a mount of its own, for example `--ssh-mount ssh-shellsetu`.
- **What the JWT role keeps and resets.** The role is written in full. It keeps:
  - the policies named with `--keep-policies`, such as the keychain's;
  - its other `claim_mappings` (a claim already mapped to another key is refused);
  - its `user_claim`, because changing it would give everyone a new Vault identity and lose their keychain folder;
  - its `token_bound_cidrs`, which docs/GUIDE.md recommends for the browser fallback. It prints the
    networks it keeps, and `--token-bound-cidrs` sets them.

  It sets explicitly every field that would widen who may log in or what a token can do: `bound_subject` empty,
  `token_no_default_policy` false, and `token_period`, `token_num_uses` and `token_explicit_max_ttl` at 0.
- **`--dry-run` makes the same reads and prints the same commands as a real run**, without running any of them.
  Without a usable token, it shows the plan for an empty Vault instead.

At the end the script prints the relay's `VAULT_*` settings, the CA public key, and the
`scripts/server-setup/setup.sh` command that puts the key on each server.

## What it writes

The SSH role uses templates (`<accessor>` is the JWT mount's accessor, `vault read -field=accessor sys/auth/jwt`):

```json
{
  "key_type": "ca", "allow_user_certificates": true,
  "allowed_users_template": true, "default_user_template": true,
  "allowed_users": "{{identity.entity.aliases.<accessor>.metadata.ssh_user}}",
  "default_user":  "{{identity.entity.aliases.<accessor>.metadata.ssh_user}}",
  "allow_empty_principals": false, "ttl": "30m", "max_ttl": "1h",
  "default_extensions": {"permit-pty": "", "permit-port-forwarding": ""},
  "default_critical_options": {"source-address": "203.0.113.7/32"},
  "allowed_critical_options": "unknown-option-refused-by-sshd@shellsetu.invalid"
}
```

`default_critical_options` is written only with `--source-address`; without it, the map is empty.

The JWT role copies the chosen claim into the alias metadata. It also refuses, at login, any token that does not
carry that claim:

```json
{
  "role_type": "jwt", "user_claim": "sub", "bound_audiences": ["shellsetu-page"],
  "bound_claims_type": "glob", "bound_claims": {"preferred_username": ["*"]},
  "claim_mappings": {"preferred_username": "ssh_user"},
  "token_policies": ["shellsetu"], "token_ttl": "15m"
}
```

The policy allows `update` on `ssh/sign/shellsetu`, with `denied_parameters = { "critical_options" = [] }`, and
`update` on `auth/token/revoke-self`. ShellSetu revokes its login's token after every signing. Without the default
policy or this line, Vault refuses that revocation (403).

## Make ShellSetu the only way in

Backstage (or another access service) and the mesh (NetBird, Tailscale) decide who reaches which server **only
for connections that go through ShellSetu's relay**. A certificate is a file. Someone can take it out of the
browser tab, or sign one with Vault directly using their own sign-in token, and use it with plain `ssh` from
anywhere that reaches port 22. They can keep doing so until the certificate expires, even after their access was
removed in Backstage or the mesh. Close that path with either of these, or both:

- **Let only the relay reach port 22.** Examples:
  - a host firewall: `ufw allow from 203.0.113.7 to any port 22 proto tcp`, then `ufw deny 22/tcp`;
  - a NetBird access-control policy from the relay's group to the servers' group on TCP 22, with the default
    "All" policy removed;
  - a Tailscale grant `{"src": ["tag:shellsetu-relay"], "dst": ["tag:ssh-servers"], "ip": ["tcp:22"]}` and no
    other grant that opens `tcp:22` to people.
- **Bind the certificates to the relay** with `--source-address 203.0.113.7/32`, the relay's egress addresses
  (IPv4 or IPv6, with or without a prefix length, comma-separated). sshd refuses every certificate whose list it
  cannot read ("Certificate source-address contents invalid"), so the script accepts only what OpenSSH accepts. It
  refuses an empty prefix and a network with host bits set, naming the network meant (`10.42.0.1/16`: "did you mean
  10.42.0.0/16?"). Where `ssh-keygen` is installed, it also proves the list by signing a throwaway key with it. It
  warns about any /0 or /1. Every certificate then carries the
  `source-address` critical option, and sshd accepts it only from those addresses. A certificate taken out of the
  tab is refused from anywhere else: "Authentication tried for root with valid certificate but not from a
  permitted source address". The relay's own CA does the same with `LOCAL_CA_SOURCE_ADDRESS`.

  The option cannot be dropped or widened. Vault 2.2.2 does not merge the critical options a signing request names
  with the role's defaults: it replaces them. With `allowed_critical_options="source-address"`, a request for
  `{"source-address": "0.0.0.0/0"}` would therefore get exactly that. The script prevents this in two ways:
  - the policy denies the `critical_options` parameter outright, so such a request gets "permission denied", even
    with an empty map;
  - the role allows only an option name that no sshd knows. Even a token the policy does not cover gets "not on
    allowed list" for `source-address`. A certificate carrying the unknown option itself is refused by sshd
    ("critical option … is not supported").

  ShellSetu itself never sends critical options. Re-runs keep the addresses when you pass them again. Leaving
  `--source-address` out on a role that has them is refused, so that nothing is removed by accident;
  `--clear-source-address` removes them.

The test checks all of this against the real Vault and, when run as root, a real sshd: the certificate logs in
from 127.0.0.1 and is refused from 127.0.0.2.

## Choosing the claim: read this before you run it

- **The claim must be one people cannot edit.** Whatever it holds becomes an account name on every server that
  trusts the CA. Use `preferred_username` only where people cannot change their own user name. Keycloak with
  editable user names or self-registration does not meet this, and neither does Entra's `preferred_username`. A
  claim that an administrator controls (`upn`, or a custom attribute) is better.
- **The claim must never hold a comma.** Vault splits the rendered template at commas, so a name `ada,root` gives
  a certificate for **both** `ada` and `root`, and the test below asserts it. Vault cannot refuse it, so the issuer has
  to make such a name impossible. Wildcards are safe: Vault refuses `*` in a template result.
- **Vault cannot refuse `root` or other system names here.** `allowed_users` templating cannot deny anything, the
  SSH role has no deny list (`denied_users` does not exist in Vault 2.2.2 or OpenBao), and the JWT role's glob
  `bound_claims` support only `*`, which cannot express "not root". Keep system accounts out on the servers
  instead. By default, `scripts/server-setup/setup.sh` gives `root`, every account with a UID below `UID_MIN` and the
  usual image default accounts an empty principals file, so no certificate logs in as them. Also set `PermitRootLogin no` where you can.
  A naming rule that system names cannot match is a possible extra check on the Vault side, but it only adds to
  the server-side check and never replaces it.
- **`--claim email --email-domain example.com`** accepts only `*@example.com` and puts the **whole address** in the
  certificate. Vault templating has no string functions, so it cannot cut off the local part. The servers then map
  addresses to accounts with `AuthorizedPrincipalsFile` (`server-setup.sh --principals-dir`), and an address
  containing `@` can never match a system account by itself. Vault cannot check `email_verified` in the same role:
  `bound_claims_type` applies to every bound claim, and glob matching compares only strings, while
  `email_verified` is a boolean. So the address must also come from the issuer's administrators, not from the
  person.
- **A token without the claim is refused at login** (`claim "preferred_username" is missing`), and ShellSetu
  reports it as a refusal. Without the `bound_claims` check, the login would succeed and the signing would then
  fail with an HTTP 500. The relay treats a 500 as "Vault unavailable", not as a refusal.
- **Give the policy only to JWT logins.** A token with no identity entity, such as the root token or a token-role
  token, gets the template text itself as its principal.
- `--authorized-parties` also binds `azp`. GUIDE.md ("Vault and step-ca are shown this token") explains why the
  command-line client's audience needs this.

## Extra principals for a group

ShellSetu logs in with one `VAULT_JWT_ROLE` and signs on one `VAULT_SSH_SIGN_PATH`. One role pair cannot give
`deploy` only to members of a group, because of how Vault behaves:

- **The group template is all or nothing.** A template that names an identity group, for example
  `{{identity.groups.names.ssh-deploy.metadata.principal}}`, renders only for members. For everyone else the whole
  sign request fails ("no groups were provided"), so non-members get no certificate at all.
- **The role's lists are the same for everyone.** Allowed users and default users apply to every person who signs
  on the role, and ShellSetu asks for the same `valid_principals` (if any) for every person.

`--group deployers --group-principals deploy` therefore writes a **second** pair, `shellsetu-deployers`. Its JWT
role requires `"groups": ["deployers"]` in the token, and its SSH role gives `<own name>,deploy` by default. Members
of the group get both principals there, and everyone else is refused at login. Today you can use the pair through
a second relay, configured with `VAULT_JWT_ROLE=shellsetu-deployers` and
`VAULT_SSH_SIGN_PATH=ssh/sign/shellsetu-deployers`. ShellSetu cannot pick between the two pairs per person
without a code change.

## OpenBao

Run with `--cli bao`, or have only `bao` on `PATH`. The script then prints `CERT_ISSUER=openbao` among the settings.
OpenBao has the same identity templating and SSH role fields.

## The test

`setup_test.go` starts a dev server (`vault server -dev` on a free loopback port, with `HOME` in a temporary
directory). It runs the script twice against ShellSetu's development OIDC issuer (`internal/devauth`) and then
signs through the relay's own Vault driver (`internal/certs`). It checks that each person gets only their own name.
It checks that asking for someone else's name, `root` or `deploy` is refused. It checks that a token without the
claim, for another audience or from another key is refused. It checks that the group pair adds `deploy` for
members only, and that every Vault token is revoked. It checks that the keychain's policy and the role's other
claim mapping stay, and that fields which widen tokens are reset. It checks that a JWT configuration made for
something else is refused (also in a dry run) and kept unchanged, and that a configuration for the same issuer keeps
its other fields. It checks the refusals for a shared SSH mount, for the keychain's policy, for a token that may write but not
read the JWT configuration, and for `--replace-config` without naming the mount's other roles. Finally it checks
that adopting an administrators' role with an admin policy is refused and leaves it unchanged, so `bob` still
cannot log in with it. Without `vault`
or `bao` on `PATH`, only the dry-run test runs and the others skip:

```sh
PATH=/opt/vault/bin:$PATH go test -count=1 -v ./scripts/vaultssh/
VAULTSSH_TEST_CLI=/usr/local/bin/bao go test -count=1 -v ./scripts/vaultssh/
```
