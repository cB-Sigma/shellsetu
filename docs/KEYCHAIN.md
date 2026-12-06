# Keychain

The keychain lets a signed-in person keep the things they log in to servers with, so they do not have to import a
key or type a password each time:

- **Keys**: a private key in OpenSSH format, with its user certificate when it has one, and a label. The key is
  stored exactly as it was imported: a key protected by a passphrase stays encrypted, and the passphrase is asked for
  every time the key is used. A passphrase is never stored.
- **Identities**: a label, a user name, and either a password or a reference to one saved key. An identity can be
  used on any number of servers.

Where it is kept depends on `KEYCHAIN_DRIVER` (below): in the person's own folder in a HashiCorp Vault (or OpenBao)
KV version 2 secrets engine, encrypted in the browser itself under a passphrase only the person knows, or in one
secret of the person's own in the organisation's AWS Secrets Manager or GCP Secret Manager. It is
personal: there is no sharing and there are no groups. The browser talks to Vault directly, as it already does to
have a certificate signed; the ShellSetu service (the relay) never sees a key or a password, and what it sends to the
access service does not change.

## Which keychain: `KEYCHAIN_DRIVER`

| `KEYCHAIN_DRIVER` | The keychain |
| --- | --- |
| `auto` (default, also when unset) | **Vault** wherever Vault is configured: exactly as `vault`, so someone Vault says no to has **no** keychain, never a browser one, and neither has anyone when a `VAULT_KEYCHAIN_*` value is invalid (warned about at startup). Any of these set counts as Vault being meant, whoever signs the certificates: `VAULT_ADDR`, `VAULT_JWT_MOUNT`, `VAULT_JWT_ROLE`, `VAULT_SSH_SIGN_PATH`, `VAULT_SSH_PRINCIPALS`, `VAULT_KEYCHAIN_MOUNT`, `VAULT_KEYCHAIN_PREFIX`, `VAULT_CA_CERT`, and the Vault client's own `VAULT_TOKEN`, `VAULT_NAMESPACE` and `VAULT_CACERT`; so does `CERT_ISSUER=vault`. Set without a working Vault (no `VAULT_ADDR`), they give **no** keychain and a startup warning naming each one that is set; broken sign-in settings give none too. The **browser keychain** only where none of them is set: without sign-in (the standalone trial), or with sign-in and step-ca without Vault. Where a `KEYCHAIN_AWS_*` or `KEYCHAIN_GCP_*` setting is set instead, **no** keychain, with a startup warning naming it: `auto` never chooses a cloud keychain, and whoever set them did not mean browsers |
| `vault` | Vault, or none (the behaviour before drivers existed) |
| `local` | the browser keychain, even where Vault is configured; Vault is never asked (with Vault configured, said at startup: `INFO keychains are kept in browsers although Vault is configured (KEYCHAIN_DRIVER=local)`, [LOGS.md](LOGS.md)) |
| `aws` | **Experimental.** One secret per person in **AWS Secrets Manager**, reached from the page with the person's ID token ([below](#aws-secrets-manager-aws)); needs sign-in and the `KEYCHAIN_AWS_*` settings. Never chosen by `auto`. Not yet tested against real AWS: see "Required before relying on it" |
| `gcp` | **Experimental.** One secret per person in **GCP Secret Manager**, reached from the page with the person's ID token through Workforce Identity Federation ([below](#gcp-secret-manager-gcp)); needs sign-in, the `KEYCHAIN_GCP_*` settings and an administrator who has set each person up. Never chosen by `auto`. Not yet tested against real Google Cloud: see "GCP: required before relying on it" |
| `off` | no keychain anywhere on the page |

Anything else is warned about at startup and read as `off`, and so are `aws` and `gcp` with a setting missing or
invalid: a keychain is never put somewhere nobody chose, so there is no falling back to the browser or to Vault. The
relay decides `auto` itself, at startup, and tells the page the result in `GET /api/v1/config` (`keychain: {driver,
autoLockMinutes, aws?, gcp?}`, the driver `vault`, `local`, `aws`, `gcp` or `off`, never `auto`); `vault` without a
usable Vault keychain is told as `off`, and `aws` and `gcp` are passed on as written (`auto` never chooses them). The
page cannot choose another one, and nothing it reads from storage changes the choice. As a second guard, a page told
`auto` (by an older relay) never picks the browser keychain when the server's settings mention Vault at all, and a
page told `aws` or `gcp` without its settings has no keychain. Integrations only narrow: a Vault that is configured,
even wrongly, never widens the page to a keychain in the browser. Changing the driver copies nothing: a Vault keychain
and a browser keychain are separate, and saved connections that name an identity of the other one say that the
identity is gone.

`KEYCHAIN_AUTOLOCK_MIN` (1 to 480, default 15) is how long an unlocked browser keychain stays open without being used.

With no settings at all (a new deployment without sign-in) the browser keychain is there to be set up from the
sidebar's Keychain button, and nothing on the page mentions Vault.

## Where the Vault keychain shows

The Vault keychain exists only when both are true:

1. Vault is configured for the service (`VAULT_ADDR` and the settings that go with it; see GUIDE.md).
2. Vault says that the signed-in person may use their folder.

The page finds out the second by itself. After sign-in it logs in to Vault with the person's sign-in token and asks
`sys/capabilities-self` what that login may do on two paths in the person's folder. Asking changes nothing and is
answered for any path, so a Vault that was never set up for the keychain answers "deny" and the page shows no
keychain at all: no button, no menu entry, no error. The same happens when Vault cannot be reached. There is no
switch to turn the feature on in the service; the three set-up steps below are what turns it on.

When there is a keychain:

- The sidebar's foot, Settings and the command palette open the **Keychain** panel: it lists keys (label, type,
  fingerprint; never the key's text) and identities (label, user name, how it logs in, and which of the saved
  connections in this browser use it), and adds, renames and deletes. Deleting a key that identities use names them
  and asks first.
- **"Connect as…"** lists the identities beside the three ways to log in. Choosing one connects with its user name
  and its password or key.
- A typed password can be saved from "Connect as…" ("Save as an identity in my keychain", with a label), and a key
  from the import dialog ("Save this key in my keychain"). Neither box is ticked by default.
- A connection that worked with an identity is remembered for that server like any other, so the next plain click
  logs straight in. The browser stores only the identity's ID and label (in `localStorage`, with the saved
  connection). If the identity is gone, or Vault cannot be read, the tab says so and offers the other ways to log in.
- **"Provide from Keychain"** at a password prompt in a terminal (`sudo`, `su`, `ssh`, a passphrase question): a bar
  near the cursor, or Ctrl+Shift+L (⌘⇧L) at any time, opens a picker of the identities that have a password, those a
  saved connection to that server uses first. The chosen password is fetched at that moment (one login, its token
  revoked), typed into the terminal without Enter, and let go. Keys are not listed there: a key's passphrase is
  rarely asked for in a shell. See GUIDE.md, "Terminal suggestions".

## What is stored where

In Vault, with `<mount>` = `VAULT_KEYCHAIN_MOUNT` (default `secret`), `<prefix>` = `VAULT_KEYCHAIN_PREFIX` (default
`shellsetu`) and `<entity ID>` the person's Vault identity entity ID (`auth.entity_id` in the answer to the JWT login):

| Path (KV version 2 `data`) | Content |
| --- | --- |
| `<mount>/data/<prefix>/<entity ID>/index` | `{"v":1,"keys":[{"id","label","type","fingerprint","certificate":bool,"encrypted":bool}],"identities":[{"id","label","user","kind":"password"} or {"id","label","user","kind":"key","key":"<key id>"}]}` |
| `<mount>/data/<prefix>/<entity ID>/keys/<id>` | `{"v":1,"privateKey":"<OpenSSH private key text>","certificate":"<certificate line>"}` (`certificate` only when there is one) |
| `<mount>/data/<prefix>/<entity ID>/identities/<id>` | `{"v":1,"password":"<password>"}`; only for an identity that logs in with a password |

Where the service has personal connections (`SSH_ALLOWED_NETWORKS`; GUIDE.md, "Personal connections"), one more
document is kept beside the index, for a person who has a keychain:

| Path (KV version 2 `data`) | Content |
| --- | --- |
| `<mount>/data/<prefix>/<entity ID>/hosts` | `{"v":1,"hosts":[{"address":"<IP address>","name":"<label>","user":"<user name>","login":"certificate"\|"key"\|"password","identity":{"id","label"},"at":<epoch ms>}]}`; `user`, `login` and `identity` only when set |

It holds **nothing secret**: the servers a person added by address, each with a name and, optionally, the user
name, the name of a login method and a reference to an identity. At most 200 entries; an address and a name appear
once. It is a document of its own, not a field of the index, so a page of before this feature (another tab still
open during a deploy) never drops it when it writes the index, and the other way round. It follows the keychain's
rules: every read and write is one visit to Vault with a login of its own that is revoked after; a write is
check-and-set against the version that was read and starts again from what is there when another tab or device
wrote in between (five tries); what Vault answers is checked field by field and unknown fields are dropped. The
policy below already covers the path. Without a keychain the same list is kept in the browser's localStorage, and
when a person who has such entries gets a keychain the page asks once whether to move them; it never moves them
unasked. Deleting the document (`vault kv metadata delete <mount>/<prefix>/<entity ID>/hosts`) forgets the list and
breaks nothing.

A person with a keychain also has their saved connections (GUIDE.md, "Logging in to a server", "Saved connections")
and the ports they chose for listed servers kept beside the index, so that they follow them between devices:

| Path (KV version 2 `data`) | Content |
| --- | --- |
| `<mount>/data/<prefix>/<entity ID>/connections` | `{"v":1,"connections":[{"id":"<server ID>","name":"<its name>","user":"<user name>","login":"certificate"\|"key"\|"password","identity":{"id","label"},"at":<epoch ms>}],"ports":[{"id":"<server ID>","port":<1-65535>,"at":<epoch ms>}]}`; `login` and `identity` only when set |

It holds **nothing secret**, exactly the fields the browser keeps without a keychain (at most 5 user names per server
and 200 entries; 200 ports). It is kept as `hosts` is: a document of its own, every read and write one visit with a
login of its own revoked after, check-and-set with five tries, and what Vault answers checked field by field. The
browser's copy is its outbox: a change is written there first and cleared once Vault has stored it, merged with what
Vault holds (for a server and user name, or a server's port, the newest `at` wins); the first time, that moves what
the browser had saved before. While Vault cannot be reached the page uses what it read last and the browser's copy,
and tries again in 30 seconds and at the next change; what is forgotten meanwhile is noted in the browser (server
IDs, user names and times) and forgotten in Vault then. Only Vault's keychain keeps it: with the browser's own, AWS or
GCP keychain (which keep no `hosts` document either) the saved connections stay in the browser. Deleting the document
forgets them and breaks nothing.

The matching `<mount>/metadata/...` paths are used to list the two folders and to delete an entry with all its
versions. IDs are 20 random characters of `a-z0-9`.

The **index** holds nothing secret. Listing reads the index and nothing else, so a key's text or a password crosses
the network only when it is saved and when a connection uses it. An identity that logs in with a key has no entry
under `identities/`: its line in the index names the key.

How the page handles it:

- **A fresh Vault login for every operation** (listing, reading for a connection, saving, renaming, deleting), with
  the person's sign-in token, and the Vault token is revoked (`auth/token/revoke-self`) when the operation ends,
  whether it worked or not. No Vault token is kept.
- **A secret fetched for a connection lives for that connection attempt only**, like a typed password. A reconnect
  fetches it again.
- **Nothing secret in the browser's storage, in an address or in a log.** `localStorage` holds, per saved connection
  that uses an identity, `{"id":"<identity id>","label":"<label>"}`.
- **Two tabs do not overwrite each other.** The index is written with KV version 2 check-and-set (`cas` = the
  version that was read) and read again when another tab wrote first. A secret is only ever written with `cas=0`
  (only if nothing is there) under a new ID. A save writes the secret first and its index line second; a delete
  removes the index line first and the secret second. What an interrupted save or delete can leave behind is
  therefore a secret without a line, never a line without a secret; the panel finds those and offers to remove them.
- **What Vault answers is not trusted.** Only the known fields are read, each checked for type and size.
- **Limits:** 100 keys, 200 identities, 16 KB for a key's text and for a certificate, 1024 characters for a
  password, 64 for a label.
- **AI suggestions never see a keychain value, and cannot check for one.** A line the keychain typed a password onto
  is never sent (GUIDE.md, "AI suggestions"). But the page keeps no password after it is typed, so it cannot compare
  terminal text with the keychain's values: a password that a program prints back is taken out of an AI request only
  if it looks like a secret to the redaction patterns. That limit is deliberate; select only what you need explained.

## The browser keychain (`local`)

The same keys and identities, with the same limits and checks, kept in this browser's IndexedDB, encrypted.

**Setting it up.** The Keychain panel says what it cannot do (below), asks for a passphrase twice (at least 10
characters), and then asks for a backup. The page asks the browser to keep the site's storage (`navigator.storage.persist()`).
The passphrase fields ask browsers and password-manager extensions not to save or fill them (`autocomplete="off"`
and the extensions' own ignore attributes); not every browser obeys. **Do not keep the keychain's passphrase in the
browser's own password manager**, least of all on a shared browser profile: whoever uses the profile next would have
it filled in for them.

**Where it cannot work**, the panel says so instead of offering it:

- **Plain http.** The browser keychain needs WebCrypto, which browsers give only to a secure context: HTTPS, or
  `localhost`. A page opened as `http://<LAN address>` shows "The browser keychain needs this page to be opened over
  HTTPS (or on localhost)".
- **No IndexedDB** (turned off, blocked by a policy, or refused in some private windows): the panel says this
  browser does not let the page store data.
- **Private windows** where IndexedDB works (Chrome, Firefox, Safari) keep it only until the window is closed; the
  panel says so among its limits. The page cannot reliably tell a private window apart, so it does not try.

**Cryptography** (`web/src/keychain/drivers/local/crypto.ts`):

- A random 256-bit **data key** encrypts every record with AES-GCM and a fresh random 96-bit IV per write.
- The data key is stored only **wrapped** (AES-GCM) by a key derived from the passphrase with **Argon2id** (RFC 9106,
  64 MiB, 3 passes, 1 lane, a random 16-byte salt). Argon2id runs in the page's own SSH client (Go WebAssembly,
  `webssh.argon2id`, `internal/sshclient/keychainkdf`): no JavaScript cryptography library and no change to the
  Content-Security-Policy. Unlocking takes about a second, during which the page is busy.
- Neither key is extractable from WebCrypto once made; the derived key's bytes are overwritten as soon as WebCrypto
  holds them. JavaScript cannot wipe memory, so what was decrypted lives until it is garbage-collected.
- Every ciphertext is **bound by its additional data** to whose keychain it is and what it is: the wrapped data key to
  the KDF parameters and salt, each record to its kind and ID (`v1|<scope>|<kind>|<id>`). A record moved to another
  entry, another person's database or under other parameters does not decrypt.
- The stored KDF parameters are **bounded** (memory 19 to 128 MiB, 2 to 6 passes, the salt 16 bytes, the wrapped
  key 48 bytes) before anything is derived, in the page and again in Go: a tampered header can neither freeze the
  page for long (at most about four times a normal unlock) nor weaken the derivation. A header out of bounds is
  refused; one changed within bounds does not open. Argon2id's memory stays reserved by the page's WebAssembly after
  the first unlock (64 MiB with the page's own settings).
- A wrong passphrase and a tampered header look the same (AES-GCM fails): the keychain stays locked, nothing is read.

**Storage.** One IndexedDB database per person: `shellsetu-keychain-local` without sign-in, otherwise
`shellsetu-keychain-<SHA-256 of the signed-in address>`. Store `meta` holds the header (format, KDF parameters,
salt, wrapped data key) and a revision; store `records` holds `index`, `keys/<id>` and `identities/<id>`, each
`{iv, ct}` with the same JSON inside as the Vault paths above. The index is encrypted too: labels and user names are
not readable from the disk. Every write is one transaction that checks the revision and raises it, so two tabs never
overwrite each other (a write that meets another tab's is done again on top of it, five tries). Nothing of the
keychain is in `localStorage`, `sessionStorage`, an address or a log, and nothing of it is sent anywhere.

**Deleted or replaced in another tab.** A tab keeps the header it unlocked (or made). Every read, write and export
checks that the stored header is still that one, byte for byte, and the write's own transaction checks it again; the
salt and the wrapped key are random for every keychain made, so a keychain deleted and set up again is never taken
for the old one, though its revision counts from 0 again. When it is not the same, the tab locks and the operation
fails with "Your keychain in this browser was deleted or replaced…": nothing is written into a keychain that is gone,
and nothing is mixed into a new one. A deletion also tells the person's other tabs, which lock and offer the setup.
An export writes the header that was unlocked, so a backup always opens with the passphrase that unlocked it.

**Locking.** Unlocked, the data key lives in that tab's memory only. It is dropped, and everything read from the
keychain is cleared from the page:

- after `KEYCHAIN_AUTOLOCK_MIN` minutes without use of the keychain **in that tab**: each tab counts for itself, and
  an idle tab never locks one that is in use. Use is what the person does: a connection they open, any change or read
  they start, and typing in the keychain's forms (the panel, "Connect as…", the key import). What happens by itself
  does not count: an automatic reconnect of a dropped session, and reading the keychain again after another tab
  changed it, never keep it unlocked, and a reconnect that comes after the time is up finds it locked and asks for
  the passphrase. The time is also checked against the wall clock whenever the page
  is shown or focused again and at every use, so a computer that slept, or a background tab whose timers the browser
  held back, locks as soon as it is looked at once the time is up;
- with **Lock now** (the panel, or "Lock keychain" in the command palette), which locks every tab of the person;
- at sign-out, and when the page is left (`pagehide`).

Tabs tell each other only "lock" and "changed" (a `BroadcastChannel` per keychain); each tab unlocks for itself and
the key is never passed between tabs. An operation that was under way when the keychain locked fails instead of
returning what it read.

**Using it while locked.** A connection that logs in with an identity asks for the keychain's passphrase in the
tab's own question first ("Unlock your keychain"), then connects. "Provide from Keychain" shows a passphrase field
before its list: what is typed goes to that field, never to the terminal, and every check of choosing (the same
prompt, row and column, nothing typed since, no full-screen program, not at a shell's line) runs afterwards exactly
as before, so a terminal that changed during the unlock is refused. Ctrl+Shift+L belongs to the keychain once it
has been set up (locked or not); before that it goes to the shell. A keychain not set up offers nothing at prompts.

**Backup.** **Export backup** saves `shellsetu-keychain-<date>.shellsetu-keychain`: JSON with the header and every
record as stored, all ciphertext, which opens with the keychain's passphrase at the time of export. **Import backup**
asks for the file and that file's passphrase, checks the file as strictly as the database (at most 8 MiB, at most one
record per allowed entry, record names, sizes, the KDF parameters in bounds before anything is derived), decrypts it
in memory, keeps only entries that pass the same checks as everything else (a record that does not decrypt is left
out and counted), and adds them under fresh IDs where an ID is taken (an identity follows its key) with " (2)" added
to a label that is taken. An import that would exceed the limits adds nothing.

**What it cannot do**, said in the panel before it is made:

- **No recovery.** Without the passphrase nothing in it can be opened, by the person or anyone. "Forgot the
  passphrase?" deletes it; a backup can be imported into a new one with the backup's passphrase.
- **One browser.** Another browser or device has its own; nothing is synced.
- **Eviction.** Clearing the site's data deletes it; Safari deletes a site's storage after 7 days without a visit. A
  private window keeps it only until the window is closed.
- **A hostile page reads it.** See below.

Also true, and said here rather than in the panel:

- **Without sign-in it is shared.** Everyone who uses the browser profile has the same keychain (`local`): they need
  its passphrase to open it, but anyone can delete it with "Forgot the passphrase?".
- **Old copies come back whole.** Each record is bound to its keychain, kind and ID, not to a version. Someone who
  copies the browser profile's IndexedDB and later puts the copy back restores the keychain as it was, deleted
  entries and old passwords included, and the page cannot tell. A password that leaked should be changed on the
  server, not only deleted from the keychain.
- **Someone else's keychain can be put in first.** Someone who can write to the browser profile and knows a person's
  address can create a keychain under that person's database name before they do. The person then sees a locked
  keychain their passphrase does not open: a keychain that never opened may not be yours ("Forgot the passphrase?"
  deletes it). Nothing of the person's is exposed: their secrets are never sealed under a key someone else knows.
- **What is not encrypted.** The database name is an unsalted SHA-256 of the lower-cased address, so anyone with the
  profile who guesses an address can confirm that that person has a keychain there. The record names show how many
  keys there are and how many identities have a password, and the revision how many writes there have been. A
  backup file holds the scope (`local` or that SHA-256) and the export time in clear. Labels, user
  names, hosts, keys and passwords are encrypted.

### Threat model, honestly

The page (HTML, JavaScript, WebAssembly) is served by the relay. Whoever controls the relay, or gets script into the
page (an XSS, a compromised dependency, a browser extension with access to the page), **can read every secret** the
moment the person unlocks, or simply phish the passphrase, and send it out over the relay's own WebSocket, which the
Content-Security-Policy (`connect-src 'self'`) allows. The Content-Security-Policy and the picker's checks narrow
XSS; nothing in the page defends against a hostile relay.

| | Vault / OpenBao | Browser keychain | AWS Secrets Manager | GCP Secret Manager |
| --- | --- | --- | --- | --- |
| Hostile relay or XSS | reads everything any time the person is signed in (it has the sign-in token and can log in to Vault itself) | reads everything once the person unlocks (or is tricked into it) | reads everything any time the person is signed in (it has the ID token and can exchange it at STS itself) | reads and overwrites everything, and every version not yet pruned, any time the person is signed in (it has the ID token and can exchange it at Google's STS itself) |
| Operators of the store | Vault administrators read everything | nobody but whoever holds the device | AWS administrators with `GetSecretValue` (and `kms:Decrypt` on the key) read everything | anyone with `secretmanager.versions.access` on the secret, project, folder or organisation reads everything, old versions included |
| Anyone else holding the person's sign-in token | Vault's JWT login takes it: whoever has it (step-ca or Vault operators it is sent to, a proxy or log that records bearer tokens) reads everything until it expires | nothing: the passphrase is needed | the same: whoever has the ID token (the relay, step-ca or Vault JWT login operators it is sent to, a proxy or log that records bearer tokens) can exchange it at STS until it expires, and keeps the credentials 15 minutes more | the same, through Google's STS: the access token lasts up to the pool's session duration |
| Stolen disk or browser profile | nothing stored locally | ciphertext; offline guessing against Argon2id, so the passphrase's strength matters (10 characters is the minimum, not a good passphrase) | nothing secret: the number and AWS version ID of the last save (localStorage) | nothing secret: the number, version number and save ID of the last save (localStorage) |
| Audit and revocation | Vault's audit log; an administrator can cut access | none | CloudTrail; an administrator can cut access (the role, its policy, the OIDC provider) | Cloud Audit Logs (Data Access logs must be turned on); an administrator removes the binding (the script, when the person leaves the list), or disables the newest version |
| Loss | survives the loss of a device | lost with the site's data unless backed up | survives the loss of a device; AWS keeps the previous version | survives the loss of a device; old versions until they are pruned |

The sign-in token is the key to the Vault, AWS and GCP keychains for as long as it is valid. With any of them, **keep
the ID token's lifetime short** at the issuer (5 to 15 minutes; with a refresh token the page renews it before it
expires, so people do not notice), send it to no service that does not need it, and make sure no proxy or log in
front of the relay, step-ca or Vault records `Authorization` headers.

Not built yet: unlocking with a passkey (WebAuthn PRF) and changing the passphrase (export, then import into a new
keychain, does it today).

## AWS Secrets Manager (`aws`)

The same keys and identities, with the same limits and checks, kept as **one secret per person** in the
organisation's AWS account. The page talks to AWS itself; the relay never calls AWS, never sees an AWS credential and
never carries a request to AWS. It is for organisations that already run AWS and want the keychain to follow people
between devices without running Vault. It is chosen only with `KEYCHAIN_DRIVER=aws`; `auto` never picks it.

> **Experimental.** This driver has been tested only against a stand-in for STS and Secrets Manager (the unit tests'
> and the end-to-end suite's), never against AWS itself. The relay logs a warning saying so at every start
> ([LOGS.md](LOGS.md)). Do the checks in [Required before relying on it](#required-before-relying-on-it) with
> two test people before anyone keeps a key there. The page itself does not say "experimental": people see the same
> wording as for any other keychain, including that AWS administrators can read it.

### Settings

| Variable | Default | |
| --- | --- | --- |
| `KEYCHAIN_AWS_REGION` | none (required) | e.g. `eu-central-1`. The page calls `https://sts.<region>.amazonaws.com` and `https://secretsmanager.<region>.amazonaws.com`, and only these two origins are added to the Content-Security-Policy's `connect-src` (and only with this driver: the policy is unchanged otherwise). Commercial and GovCloud regions; China is not supported |
| `KEYCHAIN_AWS_ROLE_ARN` | none (required) | the role the ID token is exchanged for |
| `KEYCHAIN_AWS_SECRET_PREFIX` | `shellsetu/kc/` | the start of each secret's name; letters, digits and `/_+=.@-` only, so nothing in it is an IAM wildcard or variable |
| `KEYCHAIN_AWS_KMS_KEY_ID` | none | optional: the KMS key a new secret is created with (key ID, `alias/…`, or ARN); unset, the account's `aws/secretsmanager` key |

The driver also needs sign-in (`OIDC_ISSUER`…) with `OIDC_TOKEN_USE=id_token` (the default). Anything missing or
invalid is warned about at startup and the page has **no keychain at all**. With valid settings the relay logs
`keychains are kept in AWS Secrets Manager` once ([LOGS.md](LOGS.md)).

### What is stored where

The secret `<prefix><sub>/keychain`, where `<sub>` is the `sub` claim of the person's ID token, holds the whole
keychain as JSON (`SecretString`):

```json
{"v":1,"seq":7,"history":[[6,"<version ID>"],[7,"<version ID>"]],
 "index":{"v":1,"keys":[{"id","label","type","fingerprint","certificate":bool,"encrypted":bool}],"identities":[…]},
 "keys":{"<id>":{"v":1,"privateKey":"…","certificate":"…"}},
 "identities":{"<id>":{"v":1,"password":"…"}}}
```

The index and each entry are exactly the Vault keychain's (above), checked the same way when read. `seq` counts the
saves: each stores one more than the version it was made from, and `history` the last 16 saves (about 1 KiB of the
64); see "Two tabs, two devices" below. The fixed `/keychain` ending means no person's secret name can be the start
of another person's: a subject never contains `/`. A subject that is empty, longer than 255 characters or has a
character outside `A-Z a-z 0-9 _ + = . @ -` is refused by the page (Entra, Keycloak, Okta and Google subjects all
fit).

**Limits.** Secrets Manager keeps at most **64 KiB** in one secret. A change that would make the keychain larger is
refused before anything is sent ("This does not fit … it would be N KiB"); that is about 15 RSA-4096 keys, or many
more Ed25519 keys and passwords. The other limits (100 keys, 200 identities, …) are as above.

**About 100 saves a day.** Every save (adding, renaming or deleting one entry) is a new version of the secret. AWS
keeps at most about 100 versions of a secret and removes none that is less than 24 hours old, so **after about 100
saves within 24 hours, saving is refused for up to 24 hours** (`LimitExceededException`; the page says exactly that,
and the keychain can still be read and used). Saves are not batched. Ordinary use is a few saves a day; importing many
identities one by one is what comes near it.

**Cost** (AWS list prices at the time of writing): USD 0.40 per secret per month plus USD 0.05 per 10,000 calls; 300
people with a keychain cost about USD 120 a month. A secret is made at a person's first save, not at sign-in.

### How the page reaches it

1. **Credentials.** The page POSTs `AssumeRoleWithWebIdentity` to the region's STS endpoint (a form POST, unsigned,
   with the ID token in the body, never in an address) with `DurationSeconds=900`, the shortest AWS allows, and
   `RoleSessionName=shellsetu-<sub>` (a SHA-256 of the subject when it is too long). The credentials are held in that
   tab's memory only: never in storage, an address or a log, never sent to the relay. They are reused until a minute
   before they expire, and dropped at sign-out, when another person signs in, when the page is left (`pagehide`),
   after `KEYCHAIN_AUTOLOCK_MIN` minutes without the person using the keychain in that tab (by the wall clock too, as
   the browser keychain's auto-lock; the keychain stays shown, since there is no passphrase) and when the keychain is
   closed; the next action exchanges the token again. As with the browser keychain, an automatic reconnect and reading
   the keychain again after another tab changed it are not use: they never put the deadline off, and after it they
   exchange the token afresh and forget those credentials as soon as they are done. A request that AWS answers with an expired
   or unknown credential, or a signature it does not accept, is tried once more with new ones.
2. **Which token.** The **ID token**: its `aud` is the page's client ID, which is what an IAM OIDC provider checks.
   Entra ID v2.0 ID tokens also carry the client ID as `aud` (their access tokens are for an API and are not used
   here). That is why the driver needs `OIDC_TOKEN_USE=id_token`; the page asks for no new scope and sign-in is the
   same as for every other driver.
3. **Calls.** Secrets Manager is called with Signature Version 4 ([aws4fetch](https://github.com/mhart/aws4fetch),
   7 KB, on WebCrypto; no AWS SDK), on the person's secret by name, with three operations only: `GetSecretValue`,
   `CreateSecret` (the first save) and `PutSecretValue`. Never `ListSecrets` or `BatchGetSecretValue` (they need a
   policy on every secret in the account), never `DeleteSecret`. Every request is sent without cookies or referrer.
4. **What it shows.** After sign-in the page reads the secret: a secret not made yet is an empty keychain; any
   refusal (no role, a trust or permissions policy that says no, no network) means no keychain is shown, as with
   Vault. AWS's own messages are never shown: the page says what happened in its own words, by the error's type.
   Throttling and AWS's own failures are retried three times with backoff.
5. **Clock.** AWS refuses a signature more than five minutes off its own clock. The page does not trust the device's
   clock: STS's credentials expire exactly 900 seconds after AWS made them, so their `Expiration` less 900 seconds is
   AWS's time at the exchange, and every request is signed for AWS's time reckoned from there (as is the minute
   before expiry at which credentials are renewed), so a device whose clock is off still reaches AWS.
6. **One person per operation.** An operation (a read, a save) is for the person signed in when it started. Before
   every request to STS or Secrets Manager the page checks that the ID token is still that person's and the keychain
   was not closed meanwhile (sign-out, another person signing in), and checks again just before writing; otherwise it
   stops, sending nothing. So one person's keychain is never written into another person's secret, even when people
   change in the middle of a save.

**Two tabs, two devices.** Secrets Manager has no check-and-set (a write replaces the value), and its reads are
[eventually consistent](https://docs.aws.amazon.com/secretsmanager/latest/userguide/troubleshoot.html#troubleshoot_general_eventual-consistency):
a read just after a write can still answer the version before it, and a change applied to that would drop what the
write added. So every save:

1. takes a lock that the person's tabs in this browser share (the Web Locks API; in a browser without it, the tab's
   own queue only);
2. inside it, **reads the secret again until AWS shows at least the last save this browser made**. That save's `seq`
   and version ID (its `ClientRequestToken`, which AWS uses as the version's ID) are kept in `localStorage`, so every
   tab of the person's, and the page after a reload, waits for it too. A read with a lower `seq` is behind; the page
   reads again after 0.25, 0.5, 1, 2 and 4 seconds. **If AWS does not catch up, nothing is written** and the person
   is told to try again in a moment. A read for the panel waits the same way, but shows what it has at the end;
3. applies its one change (add, rename, delete) to what it read, and writes the result with `seq` one higher and a new
   `ClientRequestToken`, so a retried request makes one version. A first save (`CreateSecret`) that is told the
   secret exists although the read did not show it reads again, as above, and writes on top of it; one that was
   retried and finds its own version there is done.

**What is guaranteed:** within one browser that lets the page use Web Locks and `localStorage` (every browser the
page supports, unless it blocks the site's data), no save is ever applied to a version older than the last save of
any of the person's tabs, so tabs never undo each other's changes, whatever AWS's reads answer; the other tabs are
told to read again. A browser that refuses Web Locks saves nothing and says why ("Allow this site's data…"); one
that refuses only `localStorage` still waits for each tab's own saves, but not for another tab's, and one without
the Web Locks API at all (none the page supports) keeps only each tab's own saves in order.

**What is not:** different devices share no versions. A save on one device made while AWS does not yet show another
device's save (for as long as AWS takes to show a save, which AWS does not bound) replaces that save: one of the two
changes is lost. Nothing is ever half-written, and AWS keeps the replaced version for at least 24 hours (as
`AWSPREVIOUS`, or as a version without a label), from which an administrator can restore it.

**What is noticed.** Each version lists the last 16 saves that led to it (`history`: their `seq` and version ID; a
save's version ID is its `ClientRequestToken`, known before it is sent). The device whose last save was replaced
finds out at its next save: AWS's version does not list that save although its history reaches back that far, or has
that save's `seq` with another version ID. It then saves nothing and tells the person that their last save was
replaced by another save, to look at the keychain and save again what is missing; the save after that goes ahead.
This holds however many times the other device saved in between, up to 16. It is not noticed when the other device
saved more than 16 times since, when the version AWS has lists no history (written before histories were kept, or by
hand), or on a device whose replaced save was not its last one. An administrator who puts a previous version back
replaces the saves made since in the same way: each device whose last save is no longer there refuses one save with
the same message, which names that case too (after the 5 minutes below, for a version older than that save).

The last save is waited for during 5 minutes at most: past that, a version that is still behind it was put back on
purpose (an administrator restored an older version), and the person is told once, as above, that their last save
was replaced; a secret that was deleted is simply empty. A remembered save dated in the future (the device's clock
was ahead) is not waited for.

### Setting AWS up

Three things, by an AWS administrator. In what follows `<issuer>` is `OIDC_ISSUER` without `https://` (for Entra ID:
`login.microsoftonline.com/<tenant ID>/v2.0`), `<client>` is `OIDC_CLIENT_ID`, `<acct>` the account ID and `<region>`
`KEYCHAIN_AWS_REGION`.

1. **An IAM OIDC identity provider** for the issuer, with `<client>` as its audience (client ID):

   ```bash
   aws iam create-open-id-connect-provider --url "https://<issuer>" --client-id-list "<client>"
   ```

   One provider per issuer and account; if one exists already, add `<client>` to its audiences.

2. **A role** whose trust policy lets that provider's tokens for this client, and only tokens with a subject that
   cannot act as an IAM wildcard, assume it (`MaxSessionDuration` may stay at its default; the page asks for 15
   minutes):

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": { "Federated": "arn:aws:iam::<acct>:oidc-provider/<issuer>" },
       "Action": "sts:AssumeRoleWithWebIdentity",
       "Condition": {
         "StringEquals": {
           "<issuer>:aud": "<client>",
           "sts:RoleSessionName": "shellsetu-${<issuer>:sub}"
         },
         "Null": { "<issuer>:sub": "false" },
         "StringNotLike": { "<issuer>:sub": ["*${*}*", "*${?}*", "*/*"] }
       }
     }]
   }
   ```

   **Why `StringNotLike`.** The permissions policy below builds each person's resource from `${<issuer>:sub}`. The
   page refuses a subject with `*`, `?` or `/`, but that is no protection: anyone can call STS and Secrets Manager
   directly with their own ID token. A subject `*` would make the resource match **every** person's secret, so the
   trust policy itself refuses such tokens. In IAM, `${*}` and `${?}` stand for a literal `*` and `?` (so
   `*${*}*` is "contains a `*`"), and `*/*` is "contains a `/`". Issuers whose subjects are opaque identifiers that
   people cannot choose (Entra ID, Google, Okta, Keycloak's user IDs) never issue such a subject, and the condition
   costs them nothing; it matters where people can pick their subject (a username).

   **`sts:RoleSessionName`** pins the role session to the subject, so CloudTrail shows whose session each call was.
   The page names the session `shellsetu-<sub>`, or a hash of the subject when that would be longer than 64
   characters; with the pin, people whose subject is longer than 54 characters are refused (it fails closed). Leave
   the line out for an issuer with such subjects.

   IAM sees only a few of the token's claims, so to let only some people use the keychain, limit who can sign in to
   the page's client at the issuer (for Entra ID: "Assignment required" on the enterprise application).

   **Google as the issuer.** AWS says not to create an IAM OIDC provider for Google: skip step 1 and use Google's own
   principal, whose condition keys differ (`accounts.google.com:aud` is the token's `azp`, and
   `accounts.google.com:oaud` its `aud`; for the page's client both are `<client>`):

   ```json
   {
     "Effect": "Allow",
     "Principal": { "Federated": "accounts.google.com" },
     "Action": "sts:AssumeRoleWithWebIdentity",
     "Condition": {
       "StringEquals": {
         "accounts.google.com:aud": "<client>",
         "accounts.google.com:oaud": "<client>",
         "sts:RoleSessionName": "shellsetu-${accounts.google.com:sub}"
       },
       "Null": { "accounts.google.com:sub": "false" },
       "StringNotLike": { "accounts.google.com:sub": ["*${*}*", "*${?}*", "*/*"] }
     }
   }
   ```

   and `${accounts.google.com:sub}` in the permissions policy below. Google's subjects are numbers.

   **GovCloud.** In AWS GovCloud (US) every ARN starts `arn:aws-us-gov:` instead of `arn:aws:` (the role, the OIDC
   provider, the secrets, the KMS key): change them all in these policies. `KEYCHAIN_AWS_ROLE_ARN` and
   `KEYCHAIN_AWS_KMS_KEY_ID` accept both.

3. **A permissions policy** on that role (and nothing else on it) that reaches each person's own secret only:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Sid": "ReadAndUpdateOwnKeychain",
         "Effect": "Allow",
         "Action": ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"],
         "Resource": [
           "arn:aws:secretsmanager:<region>:<acct>:secret:shellsetu/kc/${<issuer>:sub}/keychain-??????",
           "arn:aws:secretsmanager:<region>:<acct>:secret:shellsetu/kc/${<issuer>:sub}/keychain"
         ]
       },
       {
         "Sid": "CreateOwnKeychain",
         "Effect": "Allow",
         "Action": "secretsmanager:CreateSecret",
         "Resource": [
           "arn:aws:secretsmanager:<region>:<acct>:secret:shellsetu/kc/${<issuer>:sub}/keychain-??????",
           "arn:aws:secretsmanager:<region>:<acct>:secret:shellsetu/kc/${<issuer>:sub}/keychain"
         ],
         "Condition": { "StringEquals": { "secretsmanager:Name": "shellsetu/kc/${<issuer>:sub}/keychain" } }
       }
     ]
   }
   ```

   With another `KEYCHAIN_AWS_SECRET_PREFIX`, change `shellsetu/kc/` everywhere. `??????` matches the six random
   characters AWS appends to a secret's ARN; the second resource, the name without them, covers a request about a
   secret that does not exist yet (see below). The trust policy's `StringNotLike` (step 2) keeps any subject with
   `*`, `?` or `/` from getting credentials at all, so `${…:sub}` never widens the resource, and the fixed `/keychain`
   ending keeps one person's resource from matching another person's secret.

   Optionally, pin the KMS key a secret may be created with by adding to `CreateOwnKeychain`'s condition
   `"secretsmanager:KmsKeyId": "<KEYCHAIN_AWS_KMS_KEY_ID, exactly as set>"`.

   With `KEYCHAIN_AWS_KMS_KEY_ID`, the role also needs `kms:GenerateDataKey` and `kms:Decrypt` on that key, limited
   to Secrets Manager:

   ```json
   {
     "Effect": "Allow",
     "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
     "Resource": "arn:aws:kms:<region>:<acct>:key/<key id>",
     "Condition": { "StringEquals": { "kms:ViaService": "secretsmanager.<region>.amazonaws.com" } }
   }
   ```

   and the key's own policy must allow the role. A key of your own is also how to narrow who else can read the
   keychains: an administrator who may call `GetSecretValue` but not `kms:Decrypt` on that key cannot.

With Terraform, the same JSON goes into `aws_iam_openid_connect_provider`, `aws_iam_role` and `aws_iam_role_policy`;
write `$${<issuer>:sub}` (and `$${*}`, `$${?}`) so that Terraform leaves the IAM variables alone. Secrets Manager and
STS have no CORS settings of their own; that they answer a browser on the page's origin is expected but not yet
confirmed (below).

### Required before relying on it

The driver is **experimental**: it is tested against a stand-in for STS and Secrets Manager, never against AWS (there
was no AWS account to test with). These parts of the IAM set-up follow AWS's documentation but have **not been
confirmed**:

- **The variable's spelling for an issuer with a path.** AWS documents `${<provider>:sub}` with the provider's URL
  without `https://`; for an issuer with a path (Entra ID: `${login.microsoftonline.com/<tenant ID>/v2.0:sub}`) that
  spelling is assumed, not tested. If it is wrong, the policy matches nothing and nobody gets a keychain (it fails
  closed, never open).
- **`CreateSecret` against a resource built with a variable,** and whether `GetSecretValue` for a secret that does
  not exist yet answers `ResourceNotFoundException` (the page then shows an empty keychain) or `AccessDeniedException`
  (the page then shows none to people who have no secret yet). The resource without `-??????` is there for this case.
- **CORS from a real browser.** Requests from `curl` with an `Origin` header got `Access-Control-Allow-Origin: *`
  from both endpoints; a browser has not been tried. If they do not answer a browser, nothing reaches AWS and nobody
  gets a keychain.
- **The trust policy's conditions:** `StringNotLike` with `${*}` and `${?}` on `<issuer>:sub`, and
  `sts:RoleSessionName` against `shellsetu-${<issuer>:sub}`, follow AWS's documentation and are untested. If either
  is wrong, the exchange is refused (it fails closed).
- **`LimitExceededException`** as AWS's answer once a secret has about 100 versions younger than 24 hours, and how
  quickly a read shows a save (the page waits up to about 8 seconds).

So the AWS keychain is not to be relied on, and nobody's keys are to be kept in it, until an AWS administrator has
done these checks once, with two test people (A and B) who can sign in, and all passed:

1. As A, open the Keychain (the sidebar's Keychain button must be there), save an identity, reload, and use it.
2. In the AWS console, check that the secret `shellsetu/kc/<A's sub>/keychain` exists, and CloudTrail shows A's
   `AssumeRoleWithWebIdentity` and the `CreateSecret`.
3. As B, check that the keychain is empty, save something, and check that A still sees only A's entries.
4. Exchange an ID token of A's yourself (`aws sts assume-role-with-web-identity --role-arn <role>
   --role-session-name test --web-identity-token <token>`), and with those credentials try `aws secretsmanager
   get-secret-value --secret-id shellsetu/kc/<B's sub>/keychain` and `aws secretsmanager list-secrets`: both must be
   refused. If people can choose their subject at your issuer, also make a test person whose subject is `*` (or
   contains `*`, `?` or `/`): exchanging their token must be refused (`AccessDenied`). Discard the credentials
   afterwards.
5. As A, save a second identity (`PutSecretValue`): CloudTrail shows it, and both identities are there after a
   reload.
6. As A, open the Keychain in two tabs, save one identity in each as quickly as you can, then reload: both are there.
7. As A, leave the page open for 20 minutes (past the 15-minute credentials), then save: it works (the page
   exchanged the token again; CloudTrail shows a second `AssumeRoleWithWebIdentity`).
8. With `KEYCHAIN_AWS_KMS_KEY_ID`: CloudTrail shows `GenerateDataKey` and `Decrypt` on that key by the role, through
   Secrets Manager, and the secret's encryption key in the console is that key.

### How it is tested, and why the test endpoint cannot be used in production

The end-to-end suite's relay tells the page a `testEndpoint` (`keychain.aws.testEndpoint` in `GET /api/v1/config`):
the address of its fake AWS on the loopback interface, used in place of the region's two endpoints. A production
relay cannot be made to send anyone's ID token or AWS credentials there, or anywhere else:

- No setting sets it. `internal/config` reads no endpoint for the AWS keychain and `cmd/server` never fills the field
  (`TestAWSKeychainHasNoEndpointSetting` sets `KEYCHAIN_AWS_ENDPOINT`, `AWS_ENDPOINT_URL` and the like, and the page
  is told AWS's endpoints only); only `scripts/e2e/server`, which is not in the image, sets it.
- The relay passes it on only when the endpoint is exactly `http://127.0.0.1:<port>` or `http://[::1]:<port>` **and**
  the relay itself is served on a loopback address (`PUBLIC_HOST`). Otherwise the page is told no keychain at all
  (`off`), never AWS's endpoints in its place; the Content-Security-Policy names the endpoint only in that case
  (`internal/http/keychain_endpoint.go`).
- The page uses it only when it is such a loopback origin **and** the page itself was opened on `127.0.0.1` or
  `[::1]`; otherwise it sends nothing and shows no keychain (`web/src/keychain/drivers/aws/endpoints.ts`).

So a test endpoint can only ever point from a loopback page to a loopback address on the same machine.

**What the stand-ins do not test.** Both fakes (`web/src/keychain/drivers/aws/fakeAws.ts` for the unit tests,
`internal/devauth/aws.go` for the end-to-end suite) check Signature Version 4, the clock and who signed, but their
"IAM" is an exact comparison of the secret's name with `<prefix><sub>/keychain`: they do not evaluate the trust and
permissions policies above, their variables, wildcards or conditions. That is what the administrator checks are for.
The unit tests' fake can answer reads with the version before the last, as AWS's eventually consistent reads can, and
the tests show that no save is lost to it.

### What AWS administrators can see

**Everything.** The keychain is not encrypted with anything only the person knows. Anyone in the account whose IAM
policies allow `secretsmanager:GetSecretValue` on these secrets (and `kms:Decrypt` on their key) can read every stored
password and private key, change and delete them; CloudTrail records each call with the secret's name (which holds
the person's `sub`), never the value. The panel and every save say so: "AWS administrators of your organisation can
read it there". Another signed-in person cannot reach a secret that is not theirs: the policy is built from the `sub`
of whoever presents the token. The relay has no access at all.

### Removing it

Set `KEYCHAIN_DRIVER` to something else (nothing is copied between drivers). Then remove the role's permissions
policy (from the next exchange nobody reaches a secret), the role and, if nothing else uses it, the OIDC provider.
Delete the secrets with your own credentials when they are no longer wanted: they are all named `<prefix>…`.

## GCP Secret Manager (`gcp`)

The same keys and identities, with the same limits and checks, kept as **one secret per person** in a Google Cloud
project: the index and every key and password, as one JSON document, the same document as the AWS keychain's. The
page talks to Google itself; the relay never calls Google, never sees a Google credential and never carries a request
to Google. It is chosen only with `KEYCHAIN_DRIVER=gcp`; `auto` never picks it.

> **Experimental.** This driver has been tested only against a stand-in for Google's STS and Secret Manager (the unit
> tests' and the end-to-end suite's), never against Google Cloud itself. The relay logs a warning saying so at every
> start ([LOGS.md](LOGS.md)). Do the checks in [GCP: required before relying on it](#gcp-required-before-relying-on-it)
> with two test people before anyone keeps a key there. The page itself does not say "experimental": people see the
> same wording as for any other keychain, including that Google Cloud administrators can read it.

### GCP settings

| Variable | Default | |
| --- | --- | --- |
| `KEYCHAIN_GCP_PROJECT` | none (required) | the project ID that holds the secrets |
| `KEYCHAIN_GCP_QUOTA_PROJECT` | `KEYCHAIN_GCP_PROJECT` | the project the page's calls are billed to, an ID or a number (STS `options.userProject`, and `x-goog-user-project` on every Secret Manager call) |
| `KEYCHAIN_GCP_WORKFORCE_POOL` | none (required) | the workforce identity pool's ID |
| `KEYCHAIN_GCP_WORKFORCE_PROVIDER` | none (required) | the pool's OIDC provider for this relay's issuer |
| `KEYCHAIN_GCP_LOCATION` | `global` | a region (e.g. `europe-west3`) for regional secrets: the page then calls `https://secretmanager.<region>.rep.googleapis.com` instead of `https://secretmanager.googleapis.com` |
| `KEYCHAIN_GCP_SECRET_PREFIX` | `shellsetu-kc-` | the start of every keychain secret's ID (letters, digits, `_` and `-`, at most 64, starting with a letter); the same as the script's `-secret-prefix` |
| `KEYCHAIN_GCP_SUBJECT_CLAIM` | `sub` | the ID token claim that names the person, the one the provider maps to `google.subject`; **`oid` at Entra ID** |

The driver also needs sign-in (`OIDC_ISSUER`…) with `OIDC_TOKEN_USE=id_token` (the default). Anything missing or
invalid is warned about at startup and the page has **no keychain at all**, never the browser's or Vault's.
`KEYCHAIN_GCP_*` set while `KEYCHAIN_DRIVER` is `auto` (or unset) turns the keychain **off**, with a warning naming
the settings, unless Vault is configured (then Vault is used and they are ignored); with `local`, `vault`, `aws` or
`off` they are warned about and ignored. None of these is secret: the
page is told all of them in `GET /api/v1/config` (`keychain.gcp`). With valid settings the relay logs `keychains are
kept in GCP Secret Manager` and the experimental warning once ([LOGS.md](LOGS.md)).

The Content-Security-Policy's `connect-src` gets exactly `https://sts.googleapis.com` and
`https://secretmanager.googleapis.com` (or the region's endpoint), only with this driver, and never
`*.googleapis.com`.

### How the page reaches Google

1. It takes the person's **ID token** (its `aud` is the page's client ID, `OIDC_CLIENT_ID`).
2. It exchanges it at `https://sts.googleapis.com/v1/token`, an unauthenticated form POST (RFC 8693 token exchange,
   `subject_token_type` `id_token`, `audience`
   `//iam.googleapis.com/locations/global/workforcePools/<pool>/providers/<provider>`, `options.userProject` the quota
   project), for a short-lived Google access token. The pool's provider checks the token's issuer, signature and
   `aud`; the person becomes `principal://iam.googleapis.com/locations/global/workforcePools/<pool>/subject/<subject>`.
   The access token stays in the tab's memory, never anywhere else, and is dropped a minute before it expires, on
   any 401, after `KEYCHAIN_AUTOLOCK_MIN` minutes without use, at sign-out, when the page is left, and when another
   person signs in.
3. With it (`Authorization: Bearer`, `x-goog-user-project`), it reads its secret
   `projects/<project>/[locations/<location>/]secrets/<prefix><hex SHA-256 of the subject>` with
   `versions/<n|latest>:access`, and saves by adding a version (`:addVersion`, with the payload's CRC32C) holding the
   whole keychain.

Nothing else is called. The page cannot list secrets, create them or change who may read them; an administrator
does that with `scripts/gcpkeychain`, once per person. Nothing is signed with the device's clock (the access token is
a bearer token), so a wrong clock only changes when the token is exchanged again.

Every request checks first that the ID token is still that of the person the operation started for and that the
keychain was not closed meanwhile, so a sign-out and another person's sign-in in the same tab never send one
person's token, or write one person's keychain, under the other's.

### Reads, saves, and what is guaranteed

Google documents that reading a version just added is strongly consistent, but that this "doesn't apply when you
access a secret version using aliases or `latest`"
([Secret Manager consistency](https://cloud.google.com/secret-manager/docs/reference/consistency)). So:

- **A read** asks for `latest`, or starts from the version this browser last wrote in this secret when that is newer
  and still there, then reads the versions after it **by number** until one is not there (404). What it ends with is
  the newest version, however far `latest` lags. At most 32 steps; more than that is reported as a keychain being
  changed elsewhere. What a browser remembers names the secret it was written in: memory of another secret (other
  settings) counts for nothing, and a remembered version the secret does not have (it was deleted and made again)
  is passed over for `latest`, so a read never takes a secret that has versions for an empty keychain. A `latest`
  that lags onto a disabled version is walked past too.
- **A save** reads as above, applies the change and adds a version. `addVersion` has no condition: Secret Manager's
  etags ([Using etags](https://cloud.google.com/secret-manager/docs/etags)) apply to updating a secret's metadata
  and to a version's state, not to adding a version. Updating the secret (`secrets.patch`) to use its etag as a lock
  would need `secretmanager.secrets.update`, which no predefined per-secret role a person could be given carries
  without also letting them change the secret's labels, expiry, rotation and aliases, and the patch and the
  `addVersion` would still be two calls, not one. So the page detects instead: Google numbers versions 1, 2, 3…,
  and when the version it added is not the one after the version it read, another tab or device saved in between.
  The page then reads the newest version before its own, applies its change again on top of it and adds that
  (up to 5 times), unless that version already holds one of its own saves. Tabs of one browser also take turns (a
  Web Lock).
- **A failed `addVersion` is not sent again** unless Google refused it before doing anything (429,
  `RESOURCE_EXHAUSTED`): adding a version is not idempotent, and a 5xx, a timeout or a lost answer may come after the
  version was added. The page then reads the newest version. When it is this save's own, the save goes on as if
  answered (a version in between is repaired as above). When a later version lists this save, the page finds its own
  by number: a version in between (another device's, built on the same version as this one) was left out by the
  later ones, so its changes are carried onto the newest, entry by entry, where the later versions left the entry as
  it was, and added, with its save in the history so that device finds it kept. An entry it removed goes, its summary and
  its secret as far as it had them (an identity that logs in with a key has no secret of its own), unless a later
  version changed its secret; a rename alone does not keep it. Where the two together make an index the page could not
  have saved itself (more entries than the limits, or a label twice), nothing is carried or cut to fit: that device's
  save stays replaced, and its device is told so, as below. Versions hold only what a keychain is, not how it got
  there: where this save renamed an entry and a later version renamed it back, the other device's rename of it is
  carried, as if the later versions had never touched it. Otherwise the person is told that Google is busy, and
  nothing was added.
- **What can still happen.** Between a save that landed on top of another device's and its repair, a reader can see
  a version without the other device's change; if the page is closed in that moment, the newest version stays
  without it (the change is in the version before, which an administrator can restore). A page that is about to save
  and finds its own last save missing from the newest version reads again once after a moment (the other device may
  be repairing); still missing, it says so, **once** (the save history the document carries, `cloud/standing.ts`, the
  same as the AWS keychain's), and that save is not made. From then on that version and every later one stand until
  this browser saves again, so a repair landing afterwards is not reported again; the next save is made on the
  keychain as it then is. A version an administrator disabled or destroyed as the newest is never written over: the
  page says so and stops.
- **The save history is a concurrency aid, not tamper detection.** It lets a page notice that another device's save
  took the place of its own. Anyone who can add versions (the person, a page running in their name, an
  administrator) can write any document, history included, or add an older version again: a version added that way
  is read as the keychain, and the page can tell a rollback from a concurrent save only as well as that history lets
  it.

### Why every person needs a binding of their own

Google Cloud's allow policies have **no principal variables**: there is no rule meaning "each person may read the
secret named after them", as Vault's `{{identity.entity.id}}` or AWS's `${…:sub}` allow. So every person gets their
own secret, `<prefix><hex SHA-256 of the subject>` (the hash keeps subjects out of secret names and makes every ID the
same length), and on that secret only `roles/secretmanager.secretAccessor` (read any version) and
`roles/secretmanager.secretVersionAdder` (add a version), for exactly their own principal.

- **Someone who is not set up has no keychain.** Google answers 403 for a secret they are not granted, existing or
  not, and the page offers none, as with Vault when the policy says no. It never falls back to the browser keychain.
- **Someone who leaves keeps their access until the script runs again, and for a while after.** Removing a binding
  takes effect within about 7 minutes as IAM changes propagate ([Access change
  propagation](https://cloud.google.com/iam/docs/access-change-propagation): typically about 2, sometimes 7 or more); an access
  token already issued works until it expires; and an ID token the issuer already gave them can be exchanged for a
  new one until its own `exp`. Disabling the account at the issuer stops new ID tokens. Run the script from the same
  job that removes accounts, or at least daily, and keep the ID token's and the pool session's lifetimes short.
- **Someone just added may see no keychain for a few minutes**, for the same propagation: the page shows none while
  Google still answers 403, and the keychain is there on a later visit.
- **A subject must never change or be reused.** A changed subject is a new, empty keychain; a reused one hands the old
  keychain to the new person. Use an immutable ID: at Entra ID the object ID (`oid`), at Keycloak and Okta the user ID
  (`sub`). Never an e-mail address.
- **Which subjects are accepted.** The page and the script take a subject of 1 to 127 characters (Google's limit for
  `google.subject`) of letters, digits and `. _ @ | + = : -` only, and refuse anything else (the page then offers no
  keychain; the script refuses the list). Nothing that could widen a binding gets through: a `principal://` identifier
  has no wildcards (only `principalSet://` ends in `/*`), and `/`, `*`, `%` and spaces, which could change how an
  identifier is read, are refused. The page's subject only chooses which secret ID it asks for: Google decides access
  from its own `google.subject`, so a page that computed another ID is answered 403. Use one provider per pool: two
  providers that map the same subject reach the same keychain.
- **Limit the pool to the people who get a keychain.** `-grant-usage` grants the quota project's usage role to the
  whole pool, and anyone the provider lets in can exchange a token (and is then answered 403 on every secret but
  their own). Give the provider an `--attribute-condition` that admits only them (a group claim, or the tenant and an
  app role), and use the pool for nothing else.

### Setting Google Cloud up

Once, by an organisation administrator (the provider flags below are **not confirmed**; see the list further down):

```bash
# A pool used only by ShellSetu, with the shortest session
gcloud iam workforce-pools create shellsetu-people --organization=<org ID> --location=global \
  --session-duration=900s --display-name="ShellSetu keychain"

# Its OIDC provider: the relay's issuer and the page's client ID (the ID token's aud).
# Entra ID: issuer https://login.microsoftonline.com/<tenant>/v2.0, subject from oid, the tenant pinned.
gcloud iam workforce-pools providers create-oidc entra --workforce-pool=shellsetu-people --location=global \
  --issuer-uri="https://login.microsoftonline.com/<tenant>/v2.0" --client-id="<OIDC_CLIENT_ID>" \
  --attribute-mapping="google.subject=assertion.oid,google.display_name=assertion.preferred_username" \
  --attribute-condition="assertion.tid == '<tenant>'" \
  --web-sso-response-type=id-token --web-sso-assertion-claims-behavior=only-id-token-claims
# Keycloak / Okta: their issuer, google.subject=assertion.sub, and KEYCHAIN_GCP_SUBJECT_CLAIM=sub.

gcloud services enable secretmanager.googleapis.com sts.googleapis.com --project=<project>
# When KEYCHAIN_GCP_QUOTA_PROJECT is another project, the page's calls are billed to it: enable both there too.
gcloud services enable secretmanager.googleapis.com sts.googleapis.com --project=<quota project>
```

Then, by a project administrator (`roles/secretmanager.admin` on the project), from a list of people:

```text
# people.txt: <subject> <e-mail address>; the subject is the claim the provider maps to google.subject
6f1c2a9e-0b7d-4e55-9a10-2c3d4e5f6a7b  alice@example.org
0e9d8c7b-6a5f-4e3d-2c1b-0a9f8e7d6c5b  bob@example.org
```

```bash
export GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)"   # your own; never printed
export KEYCHAIN_GCP_PROJECT=example-project KEYCHAIN_GCP_WORKFORCE_POOL=shellsetu-people
# optional: KEYCHAIN_GCP_LOCATION, KEYCHAIN_GCP_SECRET_PREFIX, KEYCHAIN_GCP_QUOTA_PROJECT

go run ./scripts/gcpkeychain -deployment prod -people people.txt -grant-usage           # shows the plan
go run ./scripts/gcpkeychain -deployment prod -people people.txt -grant-usage -apply    # makes the changes
go run ./scripts/gcpkeychain -deployment prod -people people.txt -prune 3 -apply        # daily: also destroys old versions
```

What it does, and nothing more:

- **Each deployment's secrets are its own.** Every secret the command makes is labelled `managed-by=shellsetu-keychain`
  and `shellsetu-deployment=<name>`, the required `-deployment` (e.g. `prod`, `staging`). A run changes only secrets
  labelled with its own deployment, so a staging and a production deployment can share a project, and even a pool.
  There is no default: two deployments run under the same name would take each other's grants away, so give each its
  own and always run it with that one. A managed secret with **no** `shellsetu-deployment` label (made by hand, or by an earlier
  version of the command) stops the run before anything is changed, naming it: label it with its deployment's name
  (`gcloud secrets update <id> --update-labels=shellsetu-deployment=<name>`, with `--location` for a regional one).
- For each person in the list: creates their secret if there is none (labelled as above, annotated with the subject
  and the address) with an empty keychain as its first version, and sets the two keychain
  roles on that secret to **exactly** that person; a member someone added by hand is removed, and so is any other
  role granted on it to a principal of the pool, with or without a condition (the command never grants one under a
  condition). **A person's secret that grants anything to anyone outside the pool stops the run**, naming the secret
  and the grants, and the person is not given it (checked again on a new secret right before granting it): whoever may create secrets in the project could have made it
  before the command did, with its labels, and kept a role on it to read the person's keychain. Administer the
  secrets with roles on the project, never on a person's secret, and keep the right to create secrets
  (`secretmanager.secrets.create`) and to set their labels in that project to the operators: the command cannot see
  project-level grants, and a role there reaches every person's secret.
- For each managed secret whose person is not in the list: removes every member of the keychain roles and every grant
  to a principal of the pool; the secret and its data are kept for the administrators (`-delete-departed` deletes it
  instead).
- **Changing the prefix or the location needs a run of the command** with the new `-secret-prefix` or `-location`
  (the same as the relay's) and the same `-deployment`: it lists the deployment's secrets globally and in every
  region, under any prefix, and takes every grant to the pool away from those the relay no longer reads, as for a
  person who left. A person's secret ID is exactly the prefix and 64 hex digits, so a longer prefix that starts with
  this one (`shellsetu-kc-staging-` beside `shellsetu-kc-`) is another prefix, never this one's. Their data is kept,
  even with `-delete-departed` (that is where a person's keychain still is, should the setting be changed back), and
  the people start with an empty keychain under the new name: copy a version across by hand if they need theirs.
  The removals count towards `-max-removals`.
- It refuses to take more than `-max-removals` (default 5) people's access away in one run, a list with a line it
  cannot read or that names nobody, and a secret of that name it did not make.
- `-grant-usage` grants `roles/serviceusage.serviceUsageConsumer` on the quota project to the whole pool
  (`principalSet://…/workforcePools/<pool>/*`), which the exchange's `userProject` needs. It needs
  `resourcemanager.projects.setIamPolicy` on the quota project (e.g. `roles/resourcemanager.projectIamAdmin`), besides
  `roles/secretmanager.admin` on the secrets' project.
- `-roles` may name only `roles/secretmanager.secretAccessor`, `roles/secretmanager.secretVersionAdder`,
  `roles/secretmanager.secretVersionManager` (which also lets the person disable and destroy their own versions) or a
  custom role of the secrets' project (`projects/<project>/roles/<id>`) or of an organisation
  (`organizations/<number>/roles/<id>`); never `roles/owner` or `roles/secretmanager.admin`. The command reads a
  custom role first (`iam.roles.get`, e.g. `roles/iam.roleViewer`) and refuses it when it is deleted or holds anything
  but `secretmanager.versions.access` and `secretmanager.versions.add` (all the page does); the role is read again on
  every run, so widening it later is refused too.
  On every managed secret the command removes everyone but the person from those roles, and every grant to a
  principal of the pool that is not the person's current `-roles` (one of an earlier `-roles`, or added by hand), so
  changing `-roles` leaves nothing behind. `-prune N` destroys all but
  the newest N versions (N ≥ 2) of each managed secret.
- It never reads a secret's value and never prints the token; without `-apply` it changes nothing, and run twice it
  finds nothing to do.

### Versions, quotas and cost

- **Every save adds a version**, and old versions **still hold what was deleted** from the keychain: the person can
  read them, and so can anyone with read access to the secret. Run the script with `-prune 3 -apply` daily (keep at
  least 2: a save in progress reads the version before its own). A version destroy TTL on the secrets makes a prune
  undoable for a while.
- **Size:** a version holds at most **64 KiB**. A change that would make the keychain larger is refused in the page,
  with a message saying so, and nothing is sent; 64 KiB is roughly 15 RSA-4096 keys.
- **Quotas** ([Secret Manager quotas](https://cloud.google.com/secret-manager/quotas)): per project and minute, 90,000
  access requests (every read is one or more), 600 read and 600 write requests; per global secret, `AddSecretVersion`
  at 2 per second and 120 per minute (soft-enforced). One person's saves do not come near these; a page reads 2 or 3
  versions per read (the last answering 404). Google documents no maximum number of versions per secret; pruning keeps
  the number small anyway.
- **Cost:** Secret Manager bills each version that is not destroyed and every 10,000 access operations; see Google's
  pricing page. Whether disabled versions are billed is not confirmed.

### GCP: required before relying on it

The driver is **experimental**: it is tested against a stand-in for STS and Secret Manager, never against Google
Cloud. These parts follow Google's documentation, or were only probed without credentials, and have **not been
confirmed**:

- **CORS from a real browser with a real token.** Unauthenticated preflights (with `authorization`, `content-type`
  and `x-goog-user-project`) to `sts.googleapis.com/v1/token`, `secretmanager.googleapis.com` (`:access`,
  `:addVersion`) and a regional endpoint answered 200 with the origin reflected and the three headers allowed, and
  their 400 and 401 answers carried `Access-Control-Allow-Origin`; Google documents nothing about CORS for these APIs.
  If a browser is refused, nothing reaches Google and nobody gets a keychain.
- **That a version read by number is current at once, for every client, and that a 404 for the number after the
  newest means there is none.** The consistency page speaks of reading a version just added; the walk relies on it
  for versions other devices added.
- **That version numbers have no gaps** under concurrent `addVersion`. The docs say only that they are incremented. A
  gap would make a save look concurrent when it was not; the page then reads the versions in between (none is found)
  and keeps its save, so this costs requests, not data.
- **Status codes:** 403 for a secret one is not granted (existing or not), 404 for `latest` of a secret with no
  version and for a version number not reached yet, `FAILED_PRECONDITION` for a disabled or destroyed version.
- **That `:access` answers `name` with the version's number** (the page accepts the project's ID or number in it) and
  `payload.dataCrc32c` (the page checks it when it is there, and accepts an answer without it).
- **Whether `x-goog-user-project` is needed** besides STS's `userProject`, and whether the pool needs anything besides
  `serviceUsageConsumer` on the quota project.
- **Which characters IAM accepts in a `principal://…/subject/<subject>` identifier** beyond letters, digits and
  `._-`, and whether `expires_in` is capped by the pool's session duration or the ID token's `exp`.
- **The provider's set-up:** whether `create-oidc` insists on the `--web-sso-*` flags for a provider used only for
  STS, and whether Entra's v2 ID token carries `oid` with the page's scopes.
- **Who else can read:** which basic roles (Owner, Editor) carry `secretmanager.versions.access`; and labels, list
  filters and per-secret IAM on **regional** secrets.

So the GCP keychain is not to be relied on, and nobody's keys are to be kept in it, until a Google Cloud administrator
has done these checks once, with two test people (A and B) who can sign in and whom the script has set up, and all
passed:

1. As A, open the Keychain (the sidebar's Keychain button must be there), save an identity, reload, and use it.
2. In the console, check that A's secret has a second version, and (with Data Access audit logs on for Secret
   Manager) that the logs show A's workforce principal accessing it and adding the version.
3. As B, check that the keychain is empty, save something, and check that A still sees only A's entries.
4. Exchange an ID token of A's yourself at STS (as the page does), and with that access token try to access B's
   secret (`curl -H "Authorization: Bearer …" -H "x-goog-user-project: <quota project>"
   https://secretmanager.googleapis.com/v1/projects/<project>/secrets/<B's secret ID>/versions/latest:access`), list
   the project's secrets and add a version to B's: all must be refused (403). Discard the token afterwards.
5. Sign in as C, whom the script has not set up: there is no keychain, and nothing in the page breaks.
6. As A, open the Keychain in two browsers, save one identity in each as quickly as you can, then reload: both are
   there.
7. As A, leave the page open past the access token's lifetime, then save: it works (a second exchange).
8. With `KEYCHAIN_GCP_LOCATION`: the secrets are regional, the page calls the region's endpoint only, and the checks
   above pass there too.
9. Remove A from the list and run the script with `-apply`: A's keychain is gone from the page once A's access token
   has expired, and A's secret is still there for the administrators.

### How it is tested

The end-to-end suite's relay tells the page a `testEndpoint` (`keychain.gcp.testEndpoint`): the address of its fake
Google on the loopback interface, used in place of Google's endpoints (`/sts/v1/token` and `/secretmanager/v1` under
it). As with the AWS keychain, no setting sets it (`cmd/server` never fills it), the relay passes it on only when it is
exactly `http://127.0.0.1:<port>` or `http://[::1]:<port>` and the relay itself is on loopback (otherwise the keychain
is `off`, never Google's endpoints in its place), and the page uses it only when it was itself opened on loopback
(`web/src/keychain/drivers/cloud/endpoints.ts`).

The stand-ins (`web/src/keychain/drivers/gcp/fakeGcp.ts` for the unit tests, `internal/devauth/gcp.go` for the
end-to-end suite) check the exchange's form, the token, the quota project and the CRC32C, and grant a secret to
exactly the subjects the "administrator" granted; they do not evaluate IAM policies, roles or conditions. They can
make `latest` lag behind the newest version, and the end-to-end one can hold a save until another device's lands.

### What Google Cloud administrators can see

**Everything.** The keychain is not encrypted with anything only the person knows. Anyone allowed
`secretmanager.versions.access` on the secret, the project, its folder or the organisation (`roles/secretmanager.admin`,
a project-wide `secretAccessor`, possibly basic roles) can read every keychain, including every version not yet
destroyed, and change or delete them. Turn on Data Access audit logs for Secret Manager to record who reads. The panel
and every save say so: "Google Cloud administrators of your organisation can read it there". Another signed-in person
cannot reach a secret that is not theirs. The relay has no access at all.

### Removing the GCP keychain

1. Set `KEYCHAIN_DRIVER` to something else (nothing is copied between drivers). From the next page load nobody sees
   the GCP keychain.
2. Delete the data when it is no longer wanted (the script refuses a list that names nobody, on purpose):
   `gcloud secrets list --filter="labels.managed-by=shellsetu-keychain" --format="value(name)" | xargs -n1 gcloud
   secrets delete --quiet` (for regional secrets, add `--location=<region>` to both commands).
3. Delete the provider and the pool, and the pool's `serviceUsageConsumer` binding on the quota project.

## What Vault administrators can see

**Everything.** The keychain is not encrypted with anything only the person knows. Anyone whose Vault policies let
them read `<mount>/data/<prefix>/*`, and anyone with a root token, can read every stored password and every stored
private key, change them and delete them. A private key that has a passphrase is stored still encrypted with that
passphrase, which is not stored; a key without one, and every password, is readable as it is. Vault's audit log, if
enabled, records each read and write with the path (which contains the entity ID) but not the secret values in
clear (Vault hashes them in audit entries).

What administrators and other people **cannot** do through the policy below: another signed-in person cannot reach
a folder that is not theirs, because the policy path is built from the entity ID of whoever presents the token.
The ShellSetu service itself has no access: it holds no Vault token and is never sent a secret.

People who should not have their passwords readable by Vault administrators should not save them; the interface
says who can read what is saved at the moment of saving.

## Setting Vault up

Three things are needed. Use the command, the CLI or Terraform; they do the same.

1. A **KV version 2** secrets engine at `<mount>`.
2. A **policy** that gives each person their own folder.
3. That policy among the **token policies of the JWT role** people log in with (`VAULT_JWT_ROLE`).

Vault's CORS settings need nothing new if certificates already work: the keychain uses the same origin, the methods
`GET`, `POST` and `DELETE`, and the headers `X-Vault-Token` and `Content-Type`. The service's Content-Security-Policy
already names Vault's origin and is not changed by the keychain.

### With the command

`scripts/vaultkeychain` uses Vault's HTTP API with **your** Vault token (it does not log in and never prints a
token). It prints what it would change and changes nothing without `-apply`; run twice, the second run finds nothing
to do.

```bash
export VAULT_ADDR=https://vault.example
export VAULT_TOKEN=...                 # your own session, e.g. from `vault login`; `vault print token` shows it
export VAULT_JWT_ROLE=example-role     # the role ShellSetu logs people in with
# optional: VAULT_JWT_MOUNT (jwt), VAULT_KEYCHAIN_MOUNT (secret), VAULT_KEYCHAIN_PREFIX (shellsetu),
#           VAULT_NAMESPACE, VAULT_CACERT

go run ./scripts/vaultkeychain                 # shows the plan
go run ./scripts/vaultkeychain -apply          # makes the changes
go run ./scripts/vaultkeychain -create-mount   # plan that also enables KV v2 at the mount, if there is none
```

Flags: `-addr`, `-token` (prefer the variable), `-namespace`, `-ca-cert`, `-jwt-mount`, `-jwt-role`,
`-keychain-mount`, `-keychain-prefix`, `-policy` (default `shellsetu-keychain`), `-create-mount`, `-apply`.

What it does and does not do:

- The mount: it checks that it exists and is KV version 2. A mount of another kind is an error; **an existing mount
  is never changed**. A missing one is enabled only with `-create-mount`.
- The policy: written if missing; if a policy of that name exists with other content, the plan shows both before it
  is replaced.
- The role: **writing a JWT role in Vault replaces the whole role**, so the command reads the role, adds the policy
  to `token_policies` (and to the older `policies` list when the role still has one) and writes every other field
  back exactly as it was read. It then reads the role again; if any other field came back different, it writes the
  role back as it was and reports which fields differed.

### With the Vault CLI

```bash
# 1. The mount (skip if a KV version 2 engine is already there)
vault secrets list -detailed | grep '^secret/'          # type kv, options map[version:2]
vault secrets enable -path=secret -version=2 kv

# 2. The policy
vault policy write shellsetu-keychain shellsetu-keychain.hcl

# 3. The role. Do NOT `vault write auth/jwt/role/<role> token_policies=...` on its own: writing a role replaces
#    it, and every field you leave out is reset. Read it, change the one list, write all of it back:
vault read -format=json auth/jwt/role/example-role | jq '.data' > role.json
jq '.token_policies += ["shellsetu-keychain"] | .token_policies |= unique' role.json > role-new.json
diff <(jq -S . role.json) <(jq -S . role-new.json)      # only token_policies differs
vault write auth/jwt/role/example-role @role-new.json
vault read -format=json auth/jwt/role/example-role | jq '.data' | diff <(jq -S . role-new.json) <(jq -S . -)
```

### The policy (HCL), for the CLI or Terraform

```hcl
# shellsetu-keychain.hcl
# Each signed-in person reaches their own folder, and nobody else's. With another mount or prefix, change
# "secret" and "shellsetu" in both paths.
path "secret/data/shellsetu/{{identity.entity.id}}/*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "secret/metadata/shellsetu/{{identity.entity.id}}/*" {
  capabilities = ["list", "read", "delete"]
}
```

With Terraform, the same text is the `policy` of a `vault_policy` resource (escape the braces as Terraform requires:
`{{identity.entity.id}}` is Vault's template, not Terraform's), and the policy's name is added to the
`token_policies` of the `vault_jwt_auth_backend_role` that already describes the role. Terraform manages the whole
role, so nothing is dropped.

The page also uses two paths every Vault token may use under Vault's `default` policy: `sys/capabilities-self` and
`auth/token/revoke-self`. If the JWT role sets `token_no_default_policy`, add both to the policy with the
`update` capability:

```hcl
path "sys/capabilities-self"   { capabilities = ["update"] }
path "auth/token/revoke-self"  { capabilities = ["update"] }
```

### The policy relies on a stable Vault entity per person

`{{identity.entity.id}}` is the ID of the Vault identity entity the login belongs to. Vault creates an entity the
first time someone logs in through an auth mount and finds it again through the entity alias, whose name is the
value of the role's `user_claim`. The folder is therefore tied to *that claim's value on that auth mount*:

- Choose a `user_claim` that never changes for a person (a subject or object ID). If it is something that can change
  (an e-mail address that changes with a name), the person gets a new entity after the change and an empty keychain;
  the old folder is still in Vault under the old entity ID, and an administrator can merge the entities
  (`identity/entity/merge`) or move the data.
- Logging in through another auth mount (or a re-created one) gives another entity unless the aliases are attached
  to the same entity.
- Deleting an entity does not delete its folder. The folder then belongs to nobody the policy can name.
- A login that has no entity gets no keychain: the page shows none.

## Removing the feature

1. Take the policy off the role (read the role, remove `shellsetu-keychain` from `token_policies`, write the whole
   role back, as above). From the next sign-in nobody sees a keychain; saved connections that named an identity say
   that the keychain cannot be read and offer the other ways to log in.
2. Delete the policy: `vault policy delete shellsetu-keychain`.
3. Delete the data when it is no longer wanted. All of it is under one folder:
   `vault kv metadata delete` for each entry below `<mount>/metadata/<prefix>/`, or, when the mount holds nothing
   else, `vault secrets disable <mount>` (which destroys everything in that mount).

`VAULT_KEYCHAIN_MOUNT` and `VAULT_KEYCHAIN_PREFIX` need no change while Vault stays configured: they switch nothing
on. Should Vault itself be removed later, remove them too: left behind without Vault, they (like any other `VAULT_*`
setting above) make `auto` give no keychain, with a startup warning, instead of the browser's.

## OpenBao

The Vault driver uses only `auth/jwt/login`, `sys/capabilities-self`, KV version 2 `data/*` (with `options.cas`) and
`metadata/*` (LIST, DELETE), `auth/token/revoke-self`, the `X-Vault-Token` header and CORS from `sys/config/cors`.
OpenBao kept these APIs from Vault 1.14, and the page sends no namespace header, so the same setup should work with
OpenBao; it has not yet been run against an OpenBao server here. To check one: run `scripts/vaultkeychain` against it
and the `keychain` end-to-end group with its fake replaced.

## For developers

- Server settings: `internal/config` (`Vault.KeychainMount`, `Vault.KeychainPrefix`), handed to the page in
  `certificates.keychainMount` / `keychainPrefix` of `GET /api/v1/config`. An invalid value is warned about and
  leaves the page without a keychain; it never breaks sign-in.
- Driver choice: `internal/config/keychain.go` (`KEYCHAIN_DRIVER`, `KEYCHAIN_AUTOLOCK_MIN`; `resolvedDriver` decides
  `auto` and passes `aws` and `gcp` on unchanged), `internal/config/keychain_aws.go` (`KEYCHAIN_AWS_*`) and
  `keychain_gcp.go`, told to the page as
  `keychain` in `GET /api/v1/config` (`internal/http/access.go` decides an `auto` it was given without settings, from
  the access settings); read in `web/src/config.ts`, applied in `web/src/keychain/store.ts` (`vaultConfigured` is the
  page's own guard). The AWS and GCP endpoints in the Content-Security-Policy: `internal/http`
  (`KeychainSettings.connectSources`).
- AWS: `web/src/keychain/drivers/aws/` (`aws.ts` the driver, credentials and the write lock; `sts.ts` the exchange;
  `secrets.ts` the signed calls; `fakeAws.ts` the stand-in for STS and Secrets Manager the unit tests use).
- What the AWS and GCP keychains share: `web/src/keychain/drivers/cloud/` (`driver.ts` the operations, the person
  check before every request, retries and the write lock; `document.ts` the secret's JSON, its save history and its
  64 KiB limit; `standing.ts` whether this browser's last save still stands; `written.ts` the memory of that save;
  `lock.ts`, `request.ts` and `endpoints.ts` the Web Lock, the fetch and the loopback-only test endpoint).
- GCP: `internal/config/keychain_gcp.go` (`KEYCHAIN_GCP_*`) and `web/src/keychain/drivers/gcp/` (`gcp.ts` the driver,
  the walk by version number and the repair of concurrent saves; `sts.ts` the token exchange; `secrets.ts` access and
  addVersion; `crc32c.ts`; `endpoints.ts`; `fakeGcp.ts` the stand-in the unit tests use); `scripts/gcpkeychain` sets
  people up. Tests never contact Google: `drivers/gcp/gcp.test.ts` and `store.gcp.test.ts` against `fakeGcp.ts`, and the
  `gcpkeychain` end-to-end group against `internal/devauth/gcp.go` (`scripts/e2e/server -signed-in <CA key>
  -keychain-gcp`): set-up, save, a read past a lagging `latest`, two devices saving at once, a person not set up, a
  second person whose token is refused the first person's secret, the 64 KiB refusal, and another person signing in
  on the same page.
- Page: `web/src/keychain/` (`driver.ts` the interface every driver implements, `entries.ts` what saving, renaming,
  deleting and reading mean for every driver, `model.ts` shapes and validation, `store.ts` the page's state;
  `drivers/vault.ts` over `keychain.ts` (the operations) and `vault.ts` (the requests); `drivers/local/` the browser
  keychain: `crypto.ts`, `idb.ts`, `local.ts`, `backup.ts`, `autolock.ts`), `web/src/components/dialogs/KeychainDialog.tsx`
  and `LocalKeychain.tsx`, and the session's `fromKeychain` in `web/src/ssh/base.ts`.
- Argon2id: `internal/sshclient/keychainkdf` (bounds, test vectors), exported to the page by `cmd/sshwasm` as
  `webssh.argon2id`.
- Tests: one suite runs against every driver (`web/src/keychain/driver.contract.test.ts`), the AWS driver against
  `fakeAws.ts`; the AWS driver's credentials, signing, limits, retries and races have their own
  (`drivers/aws/aws.test.ts`, `store.aws.test.ts`), and no test calls AWS; the browser keychain's
  cryptography, backup, locking and the driver choice have their own (`drivers/local/*.test.ts`,
  `store.local.test.ts`); the `localkeychain` end-to-end group covers it in Chromium. The `awskeychain` end-to-end
  group runs the AWS driver in Chromium under the relay's real Content-Security-Policy against
  `internal/devauth/aws.go`, a fake STS and Secrets Manager that verifies each request's Signature Version 4 in full
  and the session token, exchanges only the fake issuer's ID tokens, and lets a person reach only the secret named by
  their token's `sub` (`scripts/e2e/server -signed-in <CA key> -keychain-aws`): set-up, save, reading back in a second
  browser as the same person, a second person who sees an empty keychain and whose credentials are refused the first
  person's secret, sign-out dropping the credentials, and the 64 KiB refusal.
- Personal connections: `web/src/personal/` (`model.ts` the shape and its checks, `storage.ts` the two places the
  list is kept, behind one interface, `store.ts` the page's state and the offer to move).
- Tests never contact a real Vault: `internal/devauth` (`vault_kv.go`) stands in for KV version 2,
  `sys/capabilities-self` and `auth/token/revoke-self`, one folder per entity, and counts the tokens alive; the
  `keychain` group of the end-to-end suite runs against it (`scripts/e2e/server -signed-in <CA key> -keychain`).
