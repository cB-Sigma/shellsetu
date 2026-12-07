# Keychain (Vault or OpenBao KV version 2)

You already run Vault (or OpenBao) with a KV version 2 secrets engine. The keychain lets each signed-in person keep the
keys and passwords they log in to servers with in **their own folder** there, so they do not import a key or type a
password every time. The browser talks to Vault directly; the relay never sees a key or a password.

The keychain is optional, personal (no sharing, no groups), and only for servers people log in to with their own
keys or passwords. With certificates from sign-in, many people never need it.

## What it gives you

- **Keys** (an OpenSSH private key, with its certificate, kept exactly as imported, so an encrypted key stays
  encrypted) and **identities** (a label, a user name, and a password or a saved key).
- "Connect as…" lists the identities; a server connected with one logs straight in at the next click.
- "Provide from Keychain" at a password prompt in the terminal (`sudo`, `su`): Ctrl+Shift+L (⌘⇧L).
- Saved connections and chosen ports follow the person between browsers and devices.

## Prerequisites

- [Sign-in](identity/oidc.md) and [Vault certificates](ssh-ca/vault.md) (or OpenBao) configured: the keychain uses
  the same Vault address, JWT mount and role, and CORS.
- A JWT role whose `user_claim` never changes for a person (a subject or object ID): the folder hangs on the Vault
  entity that claim names.

## Setup in Vault

Three things: a KV version 2 mount, a policy that gives each person their own folder, and that policy on the JWT role.

### With the repository's command

`scripts/vaultkeychain` does all three with **your** Vault token, shows its plan, and changes nothing without
`-apply`:

```sh
export VAULT_ADDR=https://vault.example.com
export VAULT_TOKEN=...                 # your own session, e.g. from `vault login`
export VAULT_JWT_ROLE=shellsetu        # the role ShellSetu logs people in with

go run ./scripts/vaultkeychain                 # shows the plan
go run ./scripts/vaultkeychain -apply          # makes the changes
go run ./scripts/vaultkeychain -create-mount   # plan that also enables KV v2 at the mount, if there is none
```

It never changes an existing mount, and it reads the JWT role, adds the policy to `token_policies`, writes every
other field back as it was read, and checks that nothing else changed.

### With the Vault CLI

```sh
# 1. The mount (skip if a KV version 2 engine is already there)
vault secrets list -detailed | grep '^secret/'          # type kv, options map[version:2]
vault secrets enable -path=secret -version=2 kv

# 2. The policy
vault policy write shellsetu-keychain - <<'EOF'
path "secret/data/shellsetu/{{identity.entity.id}}/*" {
  capabilities = ["create", "read", "update", "delete"]
}
path "secret/metadata/shellsetu/{{identity.entity.id}}/*" {
  capabilities = ["list", "read", "delete"]
}
EOF

# 3. The role. Writing a role replaces it: read it, change the one list, write all of it back
vault read -format=json auth/jwt/role/shellsetu | jq '.data' > role.json
jq '.token_policies += ["shellsetu-keychain"] | .token_policies |= unique' role.json > role-new.json
diff <(jq -S . role.json) <(jq -S . role-new.json)      # only token_policies differs
vault write auth/jwt/role/shellsetu @role-new.json
```

If the role sets `token_no_default_policy`, add `sys/capabilities-self` and `auth/token/revoke-self` with the
`update` capability to the policy. With another mount or prefix, change `secret` and `shellsetu` in both paths.

With OpenBao, the same with `bao`. The keychain uses only APIs OpenBao kept from Vault 1.14; it has not yet been run
against an OpenBao server here.

## ShellSetu settings

There is no switch: the three steps above turn it on. The page asks Vault (`sys/capabilities-self`) whether the
signed-in person may use their folder, and shows no keychain at all when the answer is no.

| Setting | Default | What it does |
| --- | --- | --- |
| `KEYCHAIN_DRIVER` | `auto` | `auto` is Vault wherever Vault is configured, else the browser's own encrypted keychain. Also `vault`, `local`, `aws` and `gcp` (both experimental) and `off` |
| `VAULT_KEYCHAIN_MOUNT` | `secret` | the KV version 2 mount |
| `VAULT_KEYCHAIN_PREFIX` | `shellsetu` | the folder holding one folder per person: `<mount>/data/<prefix>/<entity ID>/` |
| `KEYCHAIN_AUTOLOCK_MIN` | `15` | for the browser keychain only: minutes it stays unlocked without use |

## What is stored where

| Path (KV version 2 `data`) | Content |
| --- | --- |
| `<mount>/data/<prefix>/<entity ID>/index` | labels, types, fingerprints, user names: nothing secret |
| `<mount>/data/<prefix>/<entity ID>/keys/<id>` | a private key and its certificate |
| `<mount>/data/<prefix>/<entity ID>/identities/<id>` | a password |
| `<mount>/data/<prefix>/<entity ID>/connections` | saved connections and chosen ports: nothing secret |
| `<mount>/data/<prefix>/<entity ID>/hosts` | personal connections, where they are on: nothing secret |

Every operation is a fresh Vault login with the person's token, revoked when it ends. A secret fetched for a
connection lives for that connection attempt only. Nothing secret goes into browser storage, an address or a log.

!!! warning "Vault administrators can read everything"
    The keychain is not encrypted with anything only the person knows. Anyone whose Vault policies can read
    `<mount>/data/<prefix>/*`, and anyone with a root token, can read every stored password and every private key
    that has no passphrase. Another signed-in person cannot: the policy path is built from the entity of whoever
    presents the token. The interface says who can read what is saved.

## Check it works

1. Sign in. The sidebar's foot now has **Keychain**.
2. Connect to a server with a password, and tick "Save as an identity in my keychain".
3. `vault kv list secret/shellsetu/` (as an administrator) shows one folder per person who saved something.
4. Reload the page and click the server: it logs straight in.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| No Keychain button | Vault answered "deny" for the person's folder (the policy is not on the JWT role, or the mount or prefix differs), or Vault cannot be reached. The page shows no error by design |
| No keychain for anyone, with a startup warning | a `VAULT_KEYCHAIN_*` value is invalid |
| A person's keychain is suddenly empty | their entity changed: `user_claim` is something that can change, or they logged in through another mount. Merge the entities (`identity/entity/merge`) |
| A saved connection says the identity is gone | it was deleted, or the driver changed (the Vault and browser keychains are separate) |

## Limits

- 100 keys, 200 identities, 16 KB per key or certificate, 1024 characters per password.
- Deleting a Vault entity does not delete its folder.
- To remove the feature: take the policy off the role, delete the policy, then delete the data under
  `<mount>/metadata/<prefix>/`.

The full description, including the browser keychain and the experimental AWS and GCP keychains, is in
[KEYCHAIN.md](../KEYCHAIN.md).
