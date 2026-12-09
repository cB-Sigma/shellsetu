# ShellSetu guide

The full reference: features, the relay's rules, every setting, deployment and development. The
[README](https://github.com/cb-sigma/shellsetu/blob/main/README.md) is the short introduction.

An SSH terminal and SFTP file browser that runs in a browser tab, like a desktop SSH client: pick a server, get a
shell, browse and transfer its files.

*Setu* means bridge in Hindi and Sanskrit: ShellSetu bridges a browser tab, a terminal
([the command-line client](#shellsetu-command-line-client-and-mcp-server)) or an AI agent (its MCP server) to your
servers.

One repository, one image, one process. A Go server serves a React app and relays bytes; the SSH client itself is Go
compiled to WebAssembly and runs **in the page**:

```
browser tab                                    this service                     your server
┌───────────────────────────────┐   WebSocket  ┌──────────────────┐    TCP      ┌──────────┐
│ React UI ── ssh.wasm (SSH +   │ ───────────► │ relay: copies     │ ──────────► │ sshd :22 │
│ SFTP client, holds your key)  │  encrypted   │ bytes, named      │  encrypted  └──────────┘
└───────────────────────────────┘  SSH bytes   │ servers only      │  SSH bytes
                                               └──────────────────┘
```

The SSH session is encrypted end to end between the tab and the server. The relay sees only ciphertext: it never has
a key, a keystroke, terminal output or a file.

## What it does

- **Tabs of two kinds**: a host opens as a terminal tab (click its name) or as a Files tab (the folder button beside
  it, "Open files on …" in the command palette, or the shortcut below). Both live in the same tab strip, each with
  its own connection; a host can have several of each at once, and tabs come back after a reload as what they were.
- **Terminal** (xterm.js): several sessions per host, duplicate session, 256 colours and true colour, find in
  scrollback, clickable links, copy/paste, save scrollback as text, flow control so a runaway `cat` cannot freeze the
  tab, GPU rendering where there is a GPU. A paste with line breaks is shown and asked about first (a setting, on by
  default); a paste with Esc or another control character always is.
- **Three ways to log in to a server**, chosen per connection: the certificate from sign-in (where the service signs
  them; the default there), a key of your own, or a password, with whatever else the server asks for (a one-time
  code) shown as a question. See [Logging in to a server](#logging-in-to-a-server).
- **Connection state you can see**: connect steps, host key questions (first use, and a blocking warning when a key
  changed), latency in the status bar, certificate countdown, automatic reconnect with backoff when the path drops
  (and a divider in the terminal when it is back), plain sentences for every failure. The status bar also marks each
  session **Post-quantum** (its key exchange is the hybrid `mlkem768x25519-sha256`) or **Classical**; its tooltip
  names the key exchange, host key algorithm and ciphers the handshake agreed on.
- **Files (SFTP, in a tab of their own)**: browse, sort, hidden files, typed paths with `~`, preview text and images,
  edit and save small text files, upload files and folders (button or drag and drop), download through the browser's
  download manager without holding the file in memory, progress with speed and time left, cancel and retry, rename,
  delete, new folder, permissions (chmod), copy path, open terminal here. A Files tab's connection signs in like any
  other and then opens SFTP only: no shell or pty is started on the server (`shell: false` in the contract).
  - Beside the list stand the places: Home, `/`, and every folder directly under `/` (links to folders too; dot-names
    with hidden files). A click goes there, through the same history as any other move, and the place the folder
    shown belongs to is marked: the deepest place that contains it, Home before a top-level folder of the same depth.
    `/` is listed for them once per connection, beside the first listing, and again by Refresh; a server that will
    not list `/` gets Home and `/` alone. One Tab stop, arrow keys within, Enter opens. Where the tab is narrower
    than 900 px the list keeps the width and the places come up from a button at the start of the path bar.
  - The editor saves a file in place as UTF-8 with LF line endings, so it only opens files that come back byte for
    byte: up to 1 MiB, valid UTF-8, no byte-order mark, no carriage returns. Anything else is shown read-only with the
    reason and a "Download to edit" button.
  - "Open terminal here" opens a terminal tab on the same host and types `cd -- '<path>'` into its new shell. For a
    path with a control character no tab is opened and nothing is typed (no quoting makes it safe as keystrokes); the
    page says so. Snippets follow the same rule.
- **Personal connections** (off unless `SSH_ALLOWED_NETWORKS` is set): "New connection" opens a server that is not
  in the list, by its IP address, and keeps it under "Personal" in the sidebar. See
  [Personal connections](#personal-connections).
- **AI suggestions** (off unless `AI_PROVIDER` is set, and then off for each person until they turn them on): explain
  a selection, or describe what you want and get up to three commands, from an AI service the operator chose. A
  command is typed at the prompt only when the person chooses it, and never run. See [AI suggestions](#ai-suggestions).
- **From a terminal, and for AI agents**: `shellsetu login`, `shellsetu ls`, `shellsetu ssh <server>` and an MCP server
  (`shellsetu mcp`), through the same relay, sign-in and records; see
  [Command-line client and MCP server](#shellsetu-command-line-client-and-mcp-server).
- **Around it**: command palette, snippets (saved one-line commands), settings (theme, text size, cursor,
  scrollback, clipboard and paste behaviour, bell), a keyboard shortcuts sheet, an About dialog with the versions.

### Two ways to run it

- **The trial: no settings.** Anyone who can reach the page can use the relay to reach the SSH port of the servers in
  `SSH_TARGETS`; without a key or password the server accepts, SSH refuses them. People import a private key and
  certificate they already have, or log in with a password. The relay logs each session (target, duration, byte counts), not a person, because it knows
  none. Deploy it where only the intended people can reach it.
- **With sign-in** (see [Sign-in, certificates and the access service](#sign-in-certificates-and-the-access-service)):
  people sign in at an OpenID Connect issuer (Entra ID), the page gets them an SSH certificate (signed by Vault or
  step-ca, through the relay) without any import step, and the relay carries a session only for a verified sign-in, to the servers an access service
  allows that person, and reports every session to it. Each of the three parts is switched on
  by its own settings; none is built in.

Not included either way: split panes, downloading a folder as one archive, port forwarding, jump hosts.

## Logging in to a server

Every connection (a terminal tab and a Files tab alike) logs in as a user name with one of these, chosen for that
connection. The relay has no part in it: the login happens inside the encrypted SSH connection between the tab and
the server. The one thing a login method changes outside it: with sign-in, a login with an OpenSSH certificate tells
the relay that certificate's serial and key fingerprint with the ticket request, which the relay reports to the
access service or writes in its own log ([With sign-in](#with-sign-in), "Which certificate a session logged in
with"); a password or a key without a certificate tells it nothing.

| Login | Offered | What it uses | What stays in the tab |
| --- | --- | --- | --- |
| **Certificate from sign-in** | only where the service signs certificates (Vault, OpenBao, step-ca or the relay's own CA); the default there | the key made in the tab and the certificate signed for it | the key and certificate, in memory until sign-out or reload |
| **My key** | always; the default where the service signs no certificates | a private key you import, with its certificate and passphrase when it has them | the key, certificate and passphrase, in memory until removed or reload |
| **Password** | always | a password you type, and the answers to whatever the server itself asks (a PAM password prompt, a one-time code) | the password and answers, only until that one login is over |

- **The user name** is `root` until changed. It is set for any login in "Connect as…" (the **…** button beside a
  host) and on the card of a connection that did not come up.
- **Choosing.** A click on a host, its Files button, the command palette and a link (`/?open=...`) use what last
  worked on that server (see "Saved connections" below) and, with nothing saved, the default: with Vault the
  certificate from sign-in, with nothing more to click; without it the imported key. "Connect as…" has the choice
  (a radio group: Tab to it, arrow keys to move) for a new terminal or Files tab, and starts with what a click
  would use. Where a key is asked for and there is none, the import dialog offers "Log in with a password instead"
  for the connection it was opened for. When a server refuses a login, the tab's card offers the other ways and
  Retry uses the one chosen; a tab opened from another (duplicate, "Open terminal here", the files of a terminal's
  host) logs in the way that one does.
- **Saved connections.** When a connection comes up, the page remembers for that server the user name and the
  *name* of the login that worked ("password", never the password). The next click on the server, its Files button
  or a link to it connects as that user with that login, without opening the menu: a server that refuses the
  certificate from sign-in and takes a password asks for the password straight away the next time (and every time:
  nothing secret is stored), and a remembered "My key" opens the import dialog when no key is imported in the tab.
  A remembered login that is refused later does not trap anyone: the card offers the other ways as always, and the
  one that gets in replaces what was remembered. A server keeps up to 5 user names; "Connect as…" lists them, the
  most recently used first (that one is what a click uses, and the menu says so in words), each with one click to
  connect, one to open its files and one to forget it. Settings has "Clear saved connections" for all of them.
  A reconnect of an open tab does not count as a new use. With a Vault keychain they are kept in it, so they follow
  the person between devices ("What the browser does remember", below).
- **A password** can be typed in "Connect as…", or left out and asked for while connecting ("Password for
  root@host"). It is tried once. If the server asks for it through its own questions instead (keyboard-interactive,
  as PAM does) and that round is a single hidden question, the typed password answers it without a second prompt;
  it is used for nothing after that, so a following question (a one-time code) is always shown. Every question the
  server asks is shown in the server's own words, as text, with a hidden field where the server asks for one, and
  the connect timeout stands still while it is open. Closing it stops the login.
- **What is kept.** A password or an answer is held by the field it is typed into and handed to the SSH client for
  that one connection attempt; the client sends it inside the SSH connection and lets go of it when the handshake is
  over. It is never sent to this service, logged, put into an error, the address or any browser storage. **A
  reconnect asks again**: nothing is retained for it, so a password tab whose connection dropped reconnects by
  itself as far as the login and then shows the question, and a tab restored after a reload says the password has
  to be typed again. What is remembered is only that the tab logs in with a password. (A browser's own password
  manager may offer to save what is typed into a password field; the fields ask it not to.)
- **A refused key stays a refusal.** A key or certificate login is given no way to ask questions, so a server that
  refuses it is reported as before and never turns into a password prompt; a server that wants a key *and* a
  one-time code is therefore not supported by the key logins.
- **With Vault, a key of your own** ("My key") is kept beside the certificate from sign-in, which stays the identity
  the sidebar shows; "Connect as…" shows the imported key there, with Replace and Forget. Signing out forgets both.
- **Keychain in the browser.** Where Vault is not configured (the default without any settings, `KEYCHAIN_DRIVER`),
  the same keychain can be kept encrypted in the browser instead: set up from the sidebar's Keychain button with a
  passphrase, stored in IndexedDB as AES-GCM ciphertext under a data key wrapped with Argon2id (run in the page's own
  WebAssembly), unlocked per tab and locked again after `KEYCHAIN_AUTOLOCK_MIN` minutes without use in that tab, at sign-out, when
  the page is left or with "Lock now" in any tab; exported and imported as an encrypted backup. It is one browser's only, has no
  recovery without the passphrase, and is deleted with the site's data (Safari: after 7 days without a visit). A page
  served by a hostile relay, or with injected script, can read it once it is unlocked: see docs/KEYCHAIN.md,
  "Threat model".
- **Keychain in AWS Secrets Manager (experimental).** With `KEYCHAIN_DRIVER=aws` (never chosen by `auto`) and
  sign-in, each person's keychain is one secret in the organisation's AWS account, reached from the page itself: the
  person's ID token is exchanged at STS for 15-minute credentials of one role, held in the tab's memory only and
  dropped after the auto-lock's minutes without use, and an IAM policy keyed on the token's `sub` lets each person
  reach their own secret only. AWS administrators can read it. **Experimental:** it has been tested only against a
  stand-in for AWS, never against AWS itself, and the relay says so in a warning at every start. The checks in
  docs/KEYCHAIN.md, "AWS Secrets Manager", "Required before relying on it", must be done by an AWS administrator
  before anyone's keys are kept there.
- **Keychain in GCP Secret Manager (experimental).** With `KEYCHAIN_DRIVER=gcp` (never chosen by `auto`) and
  sign-in, each person's keychain is one secret in a Google Cloud project, reached from the page itself: the person's
  ID token is exchanged at Google's STS through a workforce identity pool for a short-lived access token, held in the
  tab's memory only, and an administrator's script (`scripts/gcpkeychain`) gives each person a secret of their own and
  a binding on it for them alone. Google Cloud administrators can read it. **Experimental:** it has been tested only
  against a stand-in for Google, never against Google Cloud itself, and the relay says so in a warning at every
  start. The checks in docs/KEYCHAIN.md, "GCP Secret Manager", "GCP: required before relying on it", must be done by
  a Google Cloud administrator before anyone's keys are kept there.
- **Keychain.** Where Vault is set up for it ([docs/KEYCHAIN.md](KEYCHAIN.md)), a signed-in person can keep
  keys and identities (a user name with a password or a saved key) in their own folder in Vault's KV store, and
  log in with them: "Connect as…" lists the identities beside the three logins, a typed password or an imported key
  can be saved from where it is typed (a box that is not ticked by default), and a server that was connected to
  with an identity logs straight in at the next click. The browser stores only the identity's ID and label; what it
  logs in with is fetched from Vault for each connection attempt, with a Vault login of its own that is revoked
  straight after, and is kept no longer than a typed password. An identity that is gone, or a Vault that cannot be
  read, is said in words on the tab's card, which offers the other logins. The page shows nothing of the keychain
  unless Vault says the person may use their folder. This is the one place a password or private key leaves the
  tab other than inside an SSH connection: to the person's own Vault folder, only when they ask, never to this
  service. Whoever administers that Vault can read what is stored there.
- **Errors**: `password_refused` (a wrong password or answer, or a user who may not log in that way),
  `password_unavailable` (the server offers this user no password login and no questions),
  `auth_cancelled` (a question was closed unanswered), beside `auth_failed` for a refused key or certificate.

## Personal connections

The relay reaches named servers only, unless an administrator sets `SSH_ALLOWED_NETWORKS`. With it set, a person can
also connect to an address that is **not** in their host list, if it lies inside the networks the setting names.

- **Off unless set.** Unset or empty, nothing here exists: the page shows no "New connection", and the relay treats
  an address as an unknown server. That is the default with and without sign-in.
- **The setting** is a comma-separated list of networks in CIDR form, IPv4 and IPv6
  (`SSH_ALLOWED_NETWORKS=10.20.0.0/16,2001:db8:5::/48`); a bare address means that one address. To allow every
  address, say so: `0.0.0.0/0,::/0` (each covers one family). A value with an entry that cannot be read (a host
  name, a range, address bits beyond the prefix as in `10.20.3.4/16`, more than 64 entries) is warned about and
  leaves personal connections **off**: a typing mistake never widens what is allowed. A `/0` network on a service
  without sign-in is accepted and warned about at startup.
- **Addresses only, any port, SSH only.** A personal connection names an IP address, never a host name: a name would
  have to be resolved by the relay, and whoever controls a name controls what it resolves to at that moment. The
  relay reads the address itself (`net/netip`), judges an IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) as the IPv4
  address it is, and dials exactly the address it judged. The person may give a port (port 22 when they give none):
  the target is `addr:<IP>`, `addr:<IPv4>:<port>` or `addr:[<IPv6>]:<port>`, in one written form only (port 22 is
  written by leaving it out, no leading zero, 1 to 65535, IPv6 in brackets when it has a port). The networks and the
  never-dialled addresses below are judged on the address alone, whatever the port. **Any port is allowed because the
  relay carries nothing but SSH** ([The relay carries only SSH](#the-relay-carries-only-ssh)): a port where something
  else listens (a database, a web server) is refused after it has been sent one SSH identification line and nothing
  else, and nothing it answers reaches the browser, so the relay is no tunnel to other services.
- **Never dialled**, whatever the networks say: loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, which
  is where cloud metadata services live, and `fe80::/10`), multicast and broadcast, the unspecified address, an
  address with a zone, and the addresses of the relay's own network interfaces.
- **A listed server stays a listed server.** An address and port that are the `host` and port of one of the person's
  listed servers are refused on this path (409, naming the listed server) and the page opens the listed server
  instead, saying so. **Only a server the person's host list shows is named**: with a [mesh access
  check](#mesh-access-check-netbird) the list is the one after the mesh has narrowed it, exactly as the host list. A
  listed server the mesh hides from them is, to them, an address like any other they may not reach: refused with the
  very answer such an address gets (403 `access_refused`, reason `NOT_REACHABLE`: the mesh is asked about it as about
  any address, and its refusal is the answer), never 409, so the answer says neither that it is listed nor what it is
  called. The relay reads the list and asks the mesh in the same way whatever address is typed, so the time an answer
  takes does not tell them apart either. The relay's log says `relay refused` `reason=listed_hidden`. The same address on **another** port is another server and is not refused: by design, a listed
  server's address on a port other than its own is reachable as a personal connection wherever the networks allow
  that address (and only SSH is carried there, as everywhere). With
  an access service the relay reads the person's servers to know this, exactly as for the host list; if the access
  service cannot be asked, or does not know the person or device, no personal connection is opened.
- **A rate limit.** One person (by their stable ID at the issuer) may ask for 30 personal connections a minute,
  refused ones included: with sign-in each ticket counts (the page asks for one to check a new address, and one per
  connection). Without sign-in each WebSocket counts, never the page's probes, per client network: an IPv4 address,
  or an IPv6 /64, which one host can rotate addresses within. Reconnecting backs off (1, 2, 4, 8, then every 15
  seconds), so a tab that keeps trying costs at most 8 a minute. Past the limit the relay answers 429
  `personal_limit` with `Retry-After` and logs `relay refused` `reason=personal_limit`. It bounds how fast anyone can
  try addresses and ports through the relay. Listed servers are not counted, except when they are opened on a
  [port of the person's choosing](#a-listed-server-on-a-port-of-your-choosing): each such ticket (without sign-in,
  each such WebSocket) counts toward the same 30 a minute, so nobody can sweep a listed server's ports. **Behind a proxy**, the client address
  must be the real client's: list the proxy in `TRUSTED_PROXIES`, or every person behind it is one client to the
  limit (and a trial deployment behind a NAT shares one budget). The limit remembers at most 16384 people and
  networks; when full it forgets the quiet ones and then the one idle longest, so nobody can crowd others out.
- **In the page**: "New connection" (the **+** beside "Hosts", and the command palette) asks for the address, the
  port (22 unless changed; `192.0.2.10:2222` typed in the address field works too), an optional name, and the same user and login as "Connect as…", with the identities of the keychain where there is
  one. The relay is asked before anything is saved; what it refuses is said under the address. The connection then
  stands under **Personal** in the sidebar and behaves like any server: click, Files, "Connect as…" (which also
  renames and removes it), saved-connection memory, tabs that come back after a reload.
- **Where the list is kept.** For someone with a [keychain](KEYCHAIN.md): in their own folder in Vault, so it
  follows them between devices. Otherwise in this browser's localStorage, per signed-in person
  (`shellsetu.personal.v1`, with sign-in `shellsetu.personal.v1:<the signed-in person>`). An entry is the address (with
  its port when that is not 22, `192.0.2.10:2222`; an entry saved before ports is port 22), a name
  and, optionally, a user name, the *name* of a login method and a reference to an identity of the keychain; never a
  password or a key. At most 200 entries. When a person who has entries in the browser gets a keychain, the page
  asks once whether to move them; nothing moves without a yes, and after a no the sidebar keeps a line that offers it.
- **Links** (`/?open=...`) select among the *listed* servers only. A link cannot open an address, a personal
  connection or its name.

**What this means for security.** A personal connection is decided by the relay alone, from the setting. With an
access service configured, **the access service is neither asked to authorize a personal connection nor told about
it**: it appears in no `authorize`, `sessions` or `heartbeat` call, the access service cannot cut it, and the only
record is the relay's own log (below). Everyone who can sign in can reach any SSH server, on any port, at every
address in the allowed networks that is not one of *their own* listed servers. That includes servers the access service knows but did not
list for that person: the relay cannot tell "not a server" from "a server you were not given". So **choose networks
that do not contain servers you rely on the access service to protect**, or leave the setting unset. Without sign-in
the same holds for everyone who can open the page, and the log names no person. Getting an SSH connection is not a
login: the server's own SSH authentication still decides. What a person does gain is reach: the relay's network
position, and the answer to "does an SSH server, or anything at all, listen on this port there" for any address and
port in the networks (the relay says whether the port could not be reached, 4001, closed the connection, 4002, was
silent, 4009, or answered with something that is not SSH, 4007; the log has a line for every such try, and the rate
limit above bounds them to 30 a minute per person). Every port tried is sent one SSH identification line (the
client's, at most 255 bytes), and nothing else.

Limits of this first version: no host names; a listed server whose `host` is a DNS name is not recognized when its
IP address is typed (names are not resolved to compare); and the person's servers are read as the access service
lists them, so an address belonging to a server left out of a truncated list is not recognized either.

The code is `internal/http/personal.go` (the relay's decision), `internal/config/personal.go` (the setting),
`web/src/lib/address.ts` and `web/src/personal/` (the page).

## Identity: how keys are handled

You import an SSH private key and, usually, its certificate (drop the files, choose them, or paste). They are kept
**in the tab's memory only**: never sent to this service, never written to localStorage, IndexedDB or a cookie.
Reloading or closing the tab forgets them, and so does "Remove identity". An encrypted key asks for its passphrase,
which is kept the same way. The page holds the key text (it needs it for the next connection); a connection parses it
once and keeps only the parsed key it signs with, so open and reconnecting sessions do not hold the text or the
passphrase. A certificate's principals and expiry are shown, and an expired certificate is stopped in the page before
it reaches a server.

**With certificates from the service** there is nothing to import. After sign-in the SSH client makes an Ed25519 key in
the tab (`webssh.generateKey()`), the page sends the **public** key and the person's token to the relay, which has
Vault, OpenBao, step-ca or its own CA key sign it ([Certificates](#certificates)), and the pair is the identity, in memory as above. While the
relay cannot reach Vault the page signs with Vault itself, browser to Vault, as it did before the relay signed. It is replaced, with a new key, a
fifth of its lifetime before it expires (at least 30 seconds, at most 5 minutes before), again when the tab wakes up
after sleeping through that moment, and at once when a connection finds it expired; a failed attempt is retried
after 5, 15, 30, 60, 120 and then every 300 seconds, and the card says why it failed. A new certificate is never
asked for within 30 seconds of the last one arriving, so a wrong clock cannot make the page ask without end. The identity card shows the
key ID, principals and expiry as for an imported one, with "Renew" in place of replace and remove. The private key
is never sent anywhere and never stored: a reload makes a new one.

The sign-in itself is kept the same way: the tokens are in the tab's memory only. sessionStorage holds, while the
browser is away at the issuer, the PKCE verifier, state and nonce (removed on return), and afterwards a flag that
the tab was signed in, so a reload goes back through the issuer by itself instead of stopping at a sign-in screen.

What the browser does remember (localStorage, none of it secret): host keys you trusted, saved connections and the
ports chosen for listed servers (with a Vault keychain only until they have reached it: below), which tabs were open
(host, user, the name of the login and a chosen port, never a password, so a reload brings them back as placeholders
to reconnect), settings, snippets, and, where there are [personal connections](#personal-connections) and the person
has no keychain, those (name, address, user and the name of the login).

A saved connection is exactly: the server's ID, its name at the time, the user name, the name of the login
(`certificate`, `key` or `password`; left out when it was the deployment's default, so it follows a deployment that
starts signing certificates later) and when it was last used. It is kept under `shellsetu.connections.v1`, and with
sign-in under `shellsetu.connections.v1:<the signed-in person>`, so people who share a browser profile each have their
own; nothing is read or written while nobody is signed in, and signing out does not delete a person's list. At most
200 entries are kept per person (the oldest go first); entries of servers that are no longer in the person's list
stay stored and are not shown. Whatever storage holds is checked when it is read: entries of the wrong shape are
ignored, unknown fields are dropped, and with storage blocked or full the page works and remembers nothing.

**With a Vault keychain** (the same rule as personal connections: Vault's keychain, available to the person), the
saved connections and the ports chosen for listed servers are kept in the person's own folder in Vault instead, so
they follow them to another browser or device: one document, `connections`, beside the keychain's index
([docs/KEYCHAIN.md](KEYCHAIN.md), "What is stored where"), with the same fields and nothing secret. A connection
that comes up is written to this browser first, as without a keychain, then taken to Vault with what Vault holds (for
a server and user name, or a server's port, the most recently used wins) and cleared from this browser once Vault has
stored it; the first time, that moves everything this browser had saved before. While Vault cannot be reached the
page goes on with what it read last and this browser's copy, loses no change (what is forgotten meanwhile is noted
under `shellsetu.connections.forgotten.v1`, ids and times only), and tries again after 30 seconds and at the next
change. Settings' "Clear saved connections" clears both. Without a keychain, or with the browser's own, AWS or GCP
keychain, nothing changes: this browser keeps them as above.

## Layout

```
cmd/server/              entry point: config → logging → relay → HTTP server → graceful shutdown
internal/config/         environment variables with defaults (nothing is required)
internal/http/           router, middleware, handlers (package httpapi): /health, the relay, the web app's files
internal/oidc/           verifies the sign-in issuer's tokens: discovery, signing keys (cached), RS256, iss/aud/exp
internal/certs/          the relay's certificate issuers (Vault/OpenBao, step-ca, its own CA key; kms/: that key in AWS KMS,
                         Google Cloud KMS or Azure Key Vault) and its check that the issuer can be reached
internal/accessapi/      the relay's client for the access service: a static token or its own client-credentials token
internal/devauth/        development-only stand-ins for the issuer, Vault, step-ca and the access service that the tests use; never in the image
internal/runtimeenv/     builds /__import_meta_env__.js from VITE_* variables at startup
internal/logging/        slog JSON logger
internal/assist/         AI suggestions: the Anthropic and OpenAI-compatible providers, redaction, limits (off by default)
pkg/respond/             JSON response helpers
cmd/sshwasm/             the SSH/SFTP client the browser runs: Go compiled to WebAssembly, sets globalThis.webssh
cmd/shellsetu/           the command-line client and MCP server (`make cli`); not in the image
internal/cli/            its sign-in (PKCE, loopback, device code, token store), relay API, sessions and MCP tools
internal/sshclient/      that client without browser code (connection, shell, SFTP, identities); tested on linux
internal/devsshd/        development-only SSH server the tests and scripts/devsshd use; never in the image
scripts/devsshd/         runs it: a local server to connect to while developing
scripts/e2e/             end-to-end suite: the built app in Chromium, through the real router, against devsshd
scripts/checkfiles/      fails if the repository contains binary, image, font or media files
scripts/wasmstagecheck/  fails if cmd/sshwasm needs a package the Dockerfile's wasm stage does not copy (`make lint`)
scripts/vaultkeychain/   prepares a Vault for the keychain (mount check, policy, JWT role); see docs/KEYCHAIN.md
web/                     React app (Vite); web/web.go embeds web/dist into the Go binary
web/src/ssh/api.ts       the contract between the web app and the WebAssembly client
web/src/config.ts        the one place the app reads its configuration: VITE_* and the server's /api/v1/config
web/src/auth/            sign-in (PKCE), the token endpoint, where the certificate comes from (source.ts), and its renewal
web/src/keychain/        the keychain: saved keys and identities in the person's own Vault folder (docs/KEYCHAIN.md)
web/src/personal/        personal connections: servers by an address the person typed, and where their list is kept
web/src/suggest/         terminal suggestions: autocomplete and "Provide from Keychain" at password prompts
web/scripts/catalogue.mjs  builds web/src/suggest/catalogue.json (the command catalogue), run by hand
web/assets.manifest.json binary assets downloaded at build time (empty by default)
Dockerfile               Go builds ssh.wasm → node builds web → Go builds the binary with web/dist embedded → distroless
```

Routes:

| Route | Answer |
| --- | --- |
| `GET /health` | `{"status":"ok"}` while the process serves requests |
| `GET /api/v1/certificates/ca` | with `CERT_ISSUER=local` only: the relay's CA public key as one `authorized_keys` line (`text/plain`), for sshd's `TrustedUserCAKeys`. No sign-in needed (a public key is not a secret); 404 `certificates_off` with any other issuer or none |
| `GET /api/v1/config` | the page's public sign-in settings: `{"success":true,"signIn":{"state":"off"}}` in the trial; with sign-in `state` is `on` with `issuer` (for the command-line client, which reads its discovery document), `clientId`, `scopes`, `tokenUse`, `userClaim` and the issuer's `authorizationEndpoint`, `tokenEndpoint`, `endSessionEndpoint`, plus `cli` where the command-line sign-in is on (`clientId`, `scopes`, `resource`: the relay's origin, and `device` when allowed; see [ShellSetu](#shellsetu-command-line-client-and-mcp-server)), plus `certificates` when the service signs certificates: `issuer` (`vault`, `openbao`, `step-ca` or `local`), `signing` (`relay`, or `browser` while the relay has not reached Vault or OpenBao) and, when Vault is configured, `vaultAddr`, `jwtMount`, `jwtRole`, `signPath`, `principals`, and `keychainMount`, `keychainPrefix` (where a keychain would be); `misconfigured` or `unavailable` otherwise. `"personalConnections":true` is added where `SSH_ALLOWED_NETWORKS` allows personal connections (the networks themselves are not told). `"assist":{"state":"on","provider":"<AI_DISPLAY_NAME>","kinds":["explain","command"],"maxInputBytes":8192}` is added where AI suggestions are on, and is absent otherwise. Nothing in it is secret |
| `GET /api/v1/targets` | the servers the relay may reach: `{"success":true,"targets":[{"id","name","host","port"}]}` (`port` always given, 22 unless the server was listed on another). With sign-in it needs `Authorization: Bearer <token>` (401 without) and, with an access service, lists that person's servers. While WAG is on, a person whose sign-in name starts with `wag:` is refused here and on every route that takes sign-in: 403 `user_name_reserved` (the relay's agents are known by such names) |
| `POST /api/v1/certificates` | with sign-in and an issuer only: `{"publicKey":"ssh-ed25519 AAAA..."}` (optionally with `clientKind`) and the bearer token → `{"success":true,"certificate":"<authorized_keys form>","serial":"<decimal>","validBefore":"<RFC 3339>"}`; see [Certificates](#certificates). An agent of the relay's ([AI agents with WAG](#ai-agents-with-wag)) is also refused 403 `agent_access_policy_required` with an access service configured; with WAG's agents' path, an agent of the agent app is 403 `agent_certificates_off` |
| `POST /api/v1/relay/tickets` | with sign-in only: `{"target":"<id>"}` (optionally with `certificateSerial`, `certificateFingerprint`, `clientKind` and `port`) and the bearer token → `{"success":true,"ticket":"...","expiresIn":30,"port":22}` (`port`: the port the session will be dialled on, as authorized now or as chosen; the page and the command-line client show it and key the host key by it) (see "With sign-in" below). `port` in the request (a JSON integer, 1 to 65535) opens a listed server on that port instead of its own ([A listed server on a port of your choosing](#a-listed-server-on-a-port-of-your-choosing)): the ticket is bound to it, it counts toward the personal limit (429 `personal_limit`), and a value that is not a port, or one sent with a personal connection's ID, is 400 `port_invalid`; a host and port that are another known server are 409 `{"code":"listed_target","target":"<its ID>"}` when the person's host list shows it (403 `access_refused` `NOT_REACHABLE` when it does not), a host the relay never dials on a chosen port 403 `port_not_allowed`, and a host name that cannot be resolved 502 `target_unresolved`. For a personal connection the ID is `addr:<IP address>`, or `addr:<IPv4>:<port>` / `addr:[<IPv6>]:<port>` on a port other than 22; its refusals are 400 `address_invalid`, 403 `address_not_allowed`, 409 `{"code":"listed_target","target":"<the listed server's ID>"}` (only for a server the person's host list shows; one the mesh hides is refused as any address they may not reach) and 429 `personal_limit` (with `Retry-After`). An agent's ticket may also be refused by the [agent policy](#agents): 403 `agent_access_off`, `agent_target_not_allowed`, `agent_network_not_allowed`, `agent_access_policy_required`, 429 `agent_limit`, 502 `target_unresolved` |
| `POST /api/v1/assist` | only where AI suggestions are on (otherwise the plain JSON 404): `{"kind":"explain"\|"command","session":"<handle>","input":"…","context":{"cwd":"…"}}` with the bearer token where there is sign-in → `{"success":true,"explanation":"…"}` or `{"success":true,"suggestions":[{"command","explanation"}],"redacted":<n>}`. Refusals: 403 `no_session`, 413 `too_large`, 429 `rate_limited` (with `retryAfter` seconds and `Retry-After`), 429 `busy` (every redaction slot taken; `retryAfter` 1), 422 `no_answer`, 409 `cancelled`, 503 `provider_unavailable`. See [AI suggestions](#ai-suggestions). An agent of the relay's (WAG) is 403 `agent_not_allowed`: the suggestions are for people |
| `GET /api/v1/relay?target=<id>` | WebSocket: SSH bytes to that server's SSH port, once both sides have shown they speak SSH (see below). `&port=<port>` (decimal, no leading zero, 1 to 65535, given once) opens a listed server on that port: without sign-in that is how a port is chosen (each such WebSocket counts toward the personal limit); with a ticket it must be the ticket's port, or the ticket is refused (401). Anything else is 400 `port_invalid`, and so is a port with a personal connection's `addr:` ID, whose port is in its address; the 409 `listed_target` and 403 `port_not_allowed` of a ticket apply here too, to the probe as to the WebSocket. As a plain GET, without the upgrade: whether the relay would carry a session to that server now, `{"success":true,"available":true}`, or the same 403/404/503 refusals |
| any other `/api/...` | JSON 404 |
| `GET /__import_meta_env__.js` | the web app's runtime configuration |
| `GET /?open=<candidates>&kind=terminal\|files` | the React app, which then opens that server in a tab (read by the page, not the server; see "Opening a server from a link") |
| everything else | the React app: files from `web/dist`, otherwise `index.html` |

## Opening a server from a link

Another site (an inventory's or an access service's server pages) can link straight to a server here:

```
https://ssh.example.com/?open=<candidates>&kind=terminal|files
https://ssh.example.com/?open=web-1,10.20.0.14,100.64.3.7
https://ssh.example.com/?open=web-1,10.20.0.14,100.64.3.7&kind=files
```

- `open` is a comma-separated list of what the other site knows the server by: its name and its addresses (a target
  ID works too). The first server **of this person's host list** whose `name`, `host` or `id` equals one of them
  (letter case and surrounding spaces aside, the whole value) is opened. `kind` is `terminal` (the default, also for
  any other value) or `files`.
- The page acts once the host list has loaded, then removes both parameters from the address
  (`history.replaceState`), so a reload or a bookmark does not open another tab. If a tab of that kind on that
  server is already open, or is coming back after a reload, it is brought to the front instead.
- **Not signed in**: the page shows its sign-in as usual and the link waits in the address. Signing in keeps it the
  way it keeps any address (`returnTo` in the pending record in sessionStorage, removed on return; it is not sent to
  the issuer), and it is acted on when the person is back and the list has loaded.
- **No match** (a server this person has no access to, or one that does not exist: the page cannot tell which): a
  message names what was asked for and says it is not among the servers this person can reach from this device.
  Nothing else is opened in its place.
- **A link never opens an address.** Only the host list is searched: a
  [personal connection](#personal-connections), its name or any other address in a link matches nothing, with or
  without `SSH_ALLOWED_NETWORKS`.
- **The parameters are untrusted.** They only select among the servers the list already holds; the tab is opened
  for that list entry, through the same steps as a click on its name (sign-in, identity, ticket and access check,
  host key question). A candidate is never an address to dial, is never stored, and is shown as text only. At most
  20 candidates of at most 255 characters are read; one with control or invisible characters is left out; the first
  `open` and `kind` are read and nothing else in the query is. A link cannot choose the user, a folder, or anything
  that is typed into a shell.

The code is `web/src/lib/openLink.ts` (parsing and matching) and `openFromLink` in `web/src/ui.ts`. The format is a
stable contract for other sites, with examples for a portal button: [docs/DEEP_LINKS.md](DEEP_LINKS.md).

## The relay and its rules

`internal/http/relay.go` carries one SSH connection per WebSocket and only copies bytes. What it will and will not do:

- **Named servers only.** A request names a target from `SSH_TARGETS`; the address comes from the configuration, never
  from the request. An unknown name is refused with 404 before the WebSocket is opened. The one exception is switched
  on by `SSH_ALLOWED_NETWORKS` and is off without it: a target `addr:<IP address>` (optionally with a port) inside the networks that setting
  names ([Personal connections](#personal-connections)). No listed server's ID starts with `addr:`: an `SSH_TARGETS`
  name has no colon, and a server an access service lists under such an ID is left out.
- **SSH only, on the port an administrator chose or the person typed.** A listed server is dialled on the port it
  was listed with (`SSH_TARGETS` `name=host:port`, the access service's `port`; 22 when none is given), unless the
  person chose another for it (next). Administrator-chosen ports are trusted, as the hosts are. A personal
  connection, and a listed server opened on a port of the person's choosing, may name any port of 1 to 65535: what
  keeps the relay from being a way into other services is not the port but the protocol (below).
- <a id="a-listed-server-on-a-port-of-your-choosing"></a>**A listed server on a port of your choosing.** As in an SSH
  client, a person may open any server of their list on another port, with nothing for an administrator or the
  access service to change. **It is on by default, for everyone, and has no setting**: an access service that names
  no port has every server dialled on 22, so without it a server whose sshd listens elsewhere
  could not be reached at all, and what keeps the relay from being a way into other services is not the port but the
  rules below, which hold whatever port is chosen. The ticket request carries `"port"`; without sign-in the WebSocket
  carries `?port=` (one parameter in both cases, the same name). What changes is only the port dialled:
  - **The access check is the same**: whether this person may open this server is asked exactly as without a port
    (the access service's `authorize`, the mesh, the [agent policy](#agents) with its pinned addresses); the host is
    the one authorized, never one from the request.
  - **The ticket binds the host and the port**: a WebSocket that redeems it with another `?port=` is refused (401),
    and the ticket answer's `port` is the port chosen.
  - **The SSH gate applies** as on every port ([The relay carries only SSH](#the-relay-carries-only-ssh)).
  - **Never another server.** A listed server is its host and its port, so a chosen port must not turn the server
    the person may open into another one on that host: a host and port that are another server the relay knows of
    (one of the person's listed servers, any `SSH_TARGETS` entry, any server found in the mesh) are refused. One the
    person's host list shows is refused with 409 `listed_target`, naming it, as the same address and port typed as a
    personal connection are; the page says which server it is. One it does not show (a server the mesh hides from
    them, or an `SSH_TARGETS` entry the access service does not list for them) is refused as a server they may not
    reach, 403 `access_refused` with reason `NOT_REACHABLE`, and never named (logged as `relay refused`
    `reason=listed_hidden`). That refusal, on a port where the same server with no other known server there is
    allowed, can only mean that some server the person cannot see is on that host and port: that much a chosen port
    does say, by design, and it is accepted; which server, its ID and its name are never said. Hosts are compared by address, whatever they are called: the known servers on that port have
    their names resolved as the target's is (one that does not resolve is compared by its spelling, letter case and
    a trailing dot aside), so an IP address and a name, two names for one machine or a trailing dot are one host.
    Those names are resolved in parallel, each within 5 seconds and all within 10, with strict errors: an answer
    where one address family (A or AAAA) could not be asked counts as no answer. One that does not exist (NXDOMAIN)
    cannot be this host, and a family the name has no address of (NODATA) is no failure; one that could not be
    resolved for another reason (a timeout, SERVFAIL, either family) might be, so the chosen port is refused for now
    with 503 `access_unavailable` ("try again") and logged as `chosen port known server unresolved`. A name is looked
    up once for both families, as dialling it would (the hosts file, and the search list as far as the first name
    with an address); only when that says the name does not exist is each family asked again apart, because the
    combined answer can then hide one family's SERVFAIL behind the other's NODATA. A name the hosts file gives one
    family only is that family's address, as when dialling.
    Known limit: a non-temporary error from the resolver (REFUSED, NOTIMP, FORMERR, a lame referral) on a search-list
    name is not strict in Go's resolver, and a later NXDOMAIN for the bare name replaces it; such a name then counts as
    not found. Dialling it fails at that moment too. Keep the relay's resolvers answering for the known servers' names,
    or list known servers by IP address.
    Without sign-in the page's probe, which is not counted toward the limit, resolves no name; the WebSocket does. A server the access service did not list for this person is not known to the relay: the access
    service's session report carries the port dialled, and the service must refuse it there
    ([docs/ACCESS_SERVICE.md](ACCESS_SERVICE.md), 1.6.0).
  - **Never this machine.** A chosen port is never dialled on a loopback, link-local, multicast, broadcast or
    unspecified address, nor on one of the relay's own addresses (403 `port_not_allowed`), so an administrator's
    `local=127.0.0.1` does not open every port of the relay's own machine; that server opens on its listed port only.
    A host name is resolved when the ticket is asked for, such addresses are dropped, and the session dials only the
    addresses kept.
  - **It counts toward the personal limit** ([Personal connections](#personal-connections), 30 a minute per person,
    or per client network without sign-in, refused requests included), so a server's ports cannot be swept; a
    request without a port is not counted. Agents are counted the same way, under their own ticket limit too.
  - **It is reported**: the `relay opened` and `relay closed` lines and the session events carry `port`, and the
    access service's `sessions` call carries the port dialled ([docs/ACCESS_SERVICE.md](ACCESS_SERVICE.md));
    the relay does not hold the port the service answers there against such a session.
  - **A port that is not one** (0, 65536, `022`, text, a JSON string, a parameter given twice) is 400 `port_invalid`,
    and so is a port given with a personal connection's `addr:` ID, whose port is part of its address.

  In the page: "Connect as…" (the **…** beside a host) and the card of a connection that did not come up have a Port
  field (empty is the server's own), with **Default port** to go back. The port is remembered per server in this
  browser's localStorage (`shellsetu.ports.v1`, with sign-in `shellsetu.ports.v1:<the signed-in person>`; only server
  IDs and port numbers, at most 200), so a click on the host, a reconnect, a restored tab and a saved connection open
  it there. The host list, the tab and the status bar show `name:port` while the port is not the server's own, and its
  host key is kept as `[name]:port`. From a terminal: `shellsetu ssh web-1:2222` or `shellsetu ssh -p 2222 web-1`;
  the MCP server's tools take `web-1:2222` as the server.
- <a id="the-relay-carries-only-ssh"></a>**The relay carries only SSH, whatever the port** (`internal/http/sshgate.go`).
  After dialling, nothing is copied either way until both sides have shown that they speak SSH (RFC 4253):
  - the browser must first send one SSH identification line (`SSH-2.0-` or `SSH-1.99-`, at most 255 bytes with its
    CR LF, no control character but a tab; bytes from 0x80 up, UTF-8, are let through, as x/crypto lets them
    through). It goes to the server as soon as it is whole: **every port the relay dials receives that one line**,
    whatever answers there, so that line (up to 255 bytes the client chose, tab and high bytes included) is what a
    person can send to any port they may reach; it is the **only** thing a server that turns out not to speak SSH
    ever receives (its length is in the log of a refusal, `client_line_bytes`). Bytes that cannot become such a line close the session with **4008**;
    what the browser sends after its line (its KEXINIT) is held back;
  - the server must send its identification line, after at most 1024 lines of other text of at most 255 bytes each
    (which RFC 4253 and x/crypto allow, any byte but NUL, ANSI colours included; each is dropped as it comes, never
    shown and never kept), and then the start of its first binary packet: a sane length, padding RFC 4253 allows, and
    message 20, SSH_MSG_KEXINIT. That packet is what a service that merely repeats the client's line back cannot
    fake. **Limit:** the relay waits for the server's KEXINIT before it passes on the client's. OpenSSH, Dropbear,
    Go's x/crypto, libssh, paramiko and AsyncSSH send theirs at once, without waiting for the client's (RFC 4253,
    7.1, has both sides start the key exchange); a server that sends its KEXINIT only after the client's is closed
    after 20 seconds (4009) and cannot be reached through the relay.

  Then the session is logged as opened, what the server sent goes to the browser, the browser's held bytes to the
  server, and the relay copies both ways as before, with no further look at the bytes: the check adds nothing to a
  running session (the copy loop is the one it always was), and with servers that send their KEXINIT at once (all
  the common ones, above) it adds no round trip either. It applies to every session, listed and personal. Otherwise:
  - what is **positively not SSH** (an identification line of another version or shape, a line too long or too many
    lines, a NUL, an HTTP status line, a first packet that is not a KEXINIT) closes the session with
    **4007**, "that port does not answer as an SSH server", and **nothing the server sent reaches the browser**;
  - **nothing decisive within 20 seconds** (the SSH client's own handshake budget) closes it with **4009**;
  - a server that **closes the connection first** (an sshd at `MaxStartups`, tcp_wrappers) is told to the page as a
    close always was, **4002**, and reported to the access service as `SERVER_CLOSED`. Before a valid identification
    line it never showed that it speaks SSH: the log has `relay refused` `reason=server_closed` and no session
    events. After one, it is a session the server ended: `relay opened` and `relay closed` (the client's line
    counted), and its events. None of its bytes are passed on either way.

  A refusal is logged as `relay refused` (`reason=not_ssh_server`, `ssh_timeout`, `not_ssh_client`, `server_closed`,
  or `ended` when the browser left first, with the port); with an access service the session was recorded first and
  is reported ended (`ERROR`, `TIMEOUT` for 4009, `SERVER_CLOSED` for 4002).
- **This service's own page only.** What that means depends on `PUBLIC_HOST`:
  - *With `PUBLIC_HOST` set* (required in production): the request's `Host` header must be that name (letter case
    aside) and its `Origin` header must be absent or exactly `https://<PUBLIC_HOST>`; when `PUBLIC_HOST` is
    `localhost` or `127.0.0.1` (with or without a port) `http://<PUBLIC_HOST>` is accepted too. Anything else,
    including `Origin: null` and the right name over plain http, is refused with 403 before the WebSocket is opened.
    In addition every route of the service answers 421 to a request whose `Host` is not `PUBLIC_HOST`, except
    `GET /health` (the platform may probe it by pod IP): the page, its API, the relay and the service worker are
    never served under another name, which is what stops a DNS-rebinding page.
  - *Without it*: the `Origin` header must be absent or name the same host and port as the request's own `Host`
    header, with any scheme. That stops an ordinary page on another site, but it trusts the `Host` header: a page
    whose own name resolves to this service passes, so only an ingress rule that admits a single host name stands in
    the way. The server logs a warning at startup.

  **A request without any `Origin` header is let through, a foreign one never.** The rule is there to stop another
  site's page from using a visitor's browser against the relay. Browsers always send `Origin` on a WebSocket
  handshake (and on the cross-origin POSTs for a ticket or a certificate), and a page cannot take it off, so every
  request a browser makes on another site's behalf carries that site's origin and is refused. A request with no
  `Origin` at all comes from a program that is not a browser: the [command-line client and its MCP server](#shellsetu-command-line-client-and-mcp-server)
  (`shellsetu`), or curl. Such a program could reach the relay directly anyway, so the rule would protect nothing from it;
  it is held to everything else exactly as the page is: the `Host` rule above, and with sign-in a verified token for
  a ticket and a single-use ticket bound to the person, the server and the client address for the WebSocket.
  `Origin: null` and any other present but foreign origin stay refused (`internal/http/relay.go`, `originAllowed`;
  tested both ways in `internal/http/clientkind_test.go`).
- **A session cap.** At `RELAY_MAX_SESSIONS` (default 64) further connections are refused with 503. The page then says
  the relay is busy. A refused request (403, 404, 503) never takes a session slot.
- **Liveness.** The relay pings the browser every 25 s and drops a session whose browser does not answer within 20 s;
  writes to the server are bounded to 15 s; messages are binary only and at most 1 MiB (a text message or a larger one
  ends the session).
- **Close codes** the page tells apart: 4001 the server's SSH port could not be reached (the message names the port),
  4002 the server closed the connection, 4003 the browser stopped answering, 4007 the port does not answer as an SSH
  server, 4008 the client did not start with an SSH identification line, 4009 the SSH handshake did not start within
  20 seconds.
- **The probe.** A browser tells a page nothing about a WebSocket that failed to open, so the page then fetches the
  same URL as a plain GET. The relay answers it under the same rules (403, 404, 503, else 200) without taking a
  session slot and without connecting to the server; it is logged at debug level.
- **Logging**: three lines per session at info level, none with content (there is none to see): `relay opened`
  (target name, `port` when it is not 22, sessions now open) once the server answered as SSH, `relay closed` (target name, duration, bytes
  each way, whether the browser went silent) when it ends, and then the request line every route gets (`request`,
  with method, path without the query, status 101 and duration). A server that cannot be reached logs
  `relay target unreachable` (warn) in place of the first two; a refusal for the origin or a broken handshake logs
  `relay refused` and the request line. For a personal connection both lines also carry `personal=true`, a session
  ID of the relay's own (`session`) and, with sign-in, `user` and `client`; the target is the address (with its port
  when that is not 22). A refused
  address logs `relay refused` with `reason=address` (or `listed`), the address and, with sign-in, who asked.
  Every line an operator might alert on, with each field, its type and whether it is personal data, is listed in
  [docs/LOGS.md](LOGS.md); a test holds the code to it.

### With sign-in

Everything above still holds. In addition:

- **The relay verifies the sign-in itself**, before anything else: the token's RS256 signature against the issuer's
  keys (read from its discovery document, cached for 5 minutes and then re-read in the background, tried again every
  30 seconds while that fails; re-read for an unknown key ID at most every 30 seconds; usable for 6 hours while the
  issuer cannot be reached, during which no request waits for it; redirects are not followed), its issuer, its audience and its validity
  (60 seconds of clock difference allowed), and that it names a person (the user claim). An invalid token is 401; an
  issuer that cannot be reached with nothing cached is 503, never "let in".
- **A ticket, not a token, opens the WebSocket.** A browser cannot set headers on a WebSocket handshake, and a token
  must never be in a URL. So the page POSTs `/api/v1/relay/tickets` with the token in the `Authorization` header;
  the relay verifies it, asks the access service's `authorize` whether that person on that device may reach that server (a
  refusal is 403 with the access service's reason, which the page puts into words), and answers a ticket: 32 random bytes that
  work once, for 30 seconds, for that server on that port, from the same client address. One person on one device has at
  most 8 waiting; asking for more replaces their oldest. The page then opens
  `/api/v1/relay?target=<id>&ticket=<ticket>`. A missing, used, expired or mismatched ticket is 401 before the
  upgrade. Request logs never include the query.
- **A session outlives the token it was opened with.** The sign-in is checked when the ticket is issued, not during
  the session; what ends a running session is the access service (below), the server, or the person.
- **Servers come from the access service**, not from `SSH_TARGETS`: `targets` for the list, `authorize` before a ticket, and the
  address dialled is the one the access service answered, on the `port` it answered (22 when it gives none). Without an access service configured the servers are
  `SSH_TARGETS`, for everyone who signed in.
- **Every session is recorded.** After the server's port answered and before any byte is copied, the relay reports
  the session to the access service (`sessions`), which decides once more. Refused: the session is closed with code 4004 and
  nothing was carried. The access service unreachable: 4005. Then every 20 seconds the relay sends a `heartbeat` with its open
  sessions and the ended ones (reason and byte counts; kept until a heartbeat is answered, at most 500 per request).
- **Which certificate a session logged in with.** A server's own log names the certificate at login by its serial
  number and the fingerprint of its key, and the server's audit records hang on that login. So that a session can be
  matched to them, a page that logs in with an OpenSSH user certificate (the one from sign-in, an imported key with
  a certificate, a saved key with one) adds two fields to its ticket request: `certificateSerial` (the serial in
  canonical decimal: `"0"`, or 1 to 20 digits without a leading zero, at most 18446744073709551615) and
  `certificateFingerprint` (`SHA256:` and 43 base64 characters, as `ssh-keygen -l` prints it). Never the certificate, a key or anything else; a password login or a key without a certificate adds
  nothing. The relay checks their shape (anything else is a 400, `certificate_serial_invalid` or
  `certificate_fingerprint_invalid`, and no ticket), keeps them with the ticket, and reports them with the session
  (`sessions`: `certificateSerial`, `certificateFingerprint`; left out entirely when there are none). The WebSocket
  request carries nothing about the certificate, so a ticket cannot be redeemed to report another one. **They are
  what the browser said**: the SSH connection is encrypted between the tab and the server, and the relay cannot see
  which certificate, if any, was presented inside it. The server's log is the evidence; these fields are how to
  find the line. One thing the relay can add: when it signed that certificate itself ([Certificates](#certificates))
  for the same person and it is still valid, the session is reported with `"certificateVerified": true` (and
  `relay opened` has `cert_verified=true` where the log is the record); otherwise the field is left out, which means
  unknown, not forged.
- **Which kind of client opened a session.** A ticket request may say what kind of program asks: `"clientKind":
  "browser"` (what a request without the field means; the page sends nothing), `"cli"` (the command-line client,
  `shellsetu ssh`) or `"agent"` (its MCP server, acting for an AI agent). Anything else is a 400
  `client_kind_invalid` and no ticket. The kind is bound to the ticket like the certificate claim (the WebSocket
  request cannot change it) and reported with the session as `clientKind` (`sessions`), **left out for a browser**,
  so an access service sees nothing new from the page. Without an access service, and for personal connections,
  `relay opened` has `client_kind=browser|cli|agent`. It is the client's word, and the rule for it is: **it may
  narrow, never widen.** A client that says `agent` always gets the [agent policy](#agents); one that says `cli` or
  `browser` gets it anyway when its token is the agent app's (`OIDC_AGENT_CLIENT_ID`), and the agent app's token
  saying `browser` is a 400. No decision grants more because of the claim. Without an agent app the claim is all the
  relay has, so a person's own script can say `cli` and escape the agent policy: it binds cooperative clients only.
- **The access service ends sessions.** A session listed in a heartbeat's answer (an administrator cut it, or the access no
  longer holds, for example because the service checks the device again) is closed with code 4004 within one heartbeat. If the access service has
  not answered a heartbeat for 2 minutes, which is when the access service itself records the sessions as ended, the relay closes
  them with 4005 rather than carry sessions nobody has on record. On SIGTERM the relay closes its sessions (1001)
  and reports them as `RELAY_SHUTDOWN`.
- **Close codes** added to the three above: 4004 the access service ended or refused the session, 4005 the access
  service could not be asked, 4006 an agent's session reached `AGENT_MAX_SESSION` ([Agents](#agents); never a
  browser's). The page explains both and does not reconnect by itself after either.
- **Who the person is, to the access service**: the token's user claim (the sign-in address) and the address the browser
  connected from. Behind a proxy that address is the last entry of `X-Forwarded-For` (what the proxy itself saw),
  and only when the connection comes from one of `TRUSTED_PROXIES`; set it to the network the ingress connects
  from, or the access service is told the ingress's address and knows no such device. The network may be the one the people's
  devices are on too (an ingress on the nodes of the private network): the entry is taken whatever network it is in.
  Then the relay's port must be reachable **only through that proxy**: a device inside `TRUSTED_PROXIES` that reaches
  the relay directly can write any address in `X-Forwarded-For`, and the device check (the access service's, or the
  [mesh access check](#mesh-access-check-netbird)'s) is then made about a device it names. With the mesh check on, the
  relay warns at startup when `TRUSTED_PROXIES` overlaps NetBird's `100.64.0.0/10`.
  One proxy layer is assumed; with two in a row, the outer one must pass the client's address on.
- **Logging**: each certificate the relay signs is a line of its own ([Certificates](#certificates)). With an access service, `relay opened` names the session ID the access service holds (no person); without an access service it names the
  signed-in user and client address, as the log is then the only record, and for the same reason the certificate
  the page said it logs in with (`cert_serial`, `cert_fingerprint`; absent for a password or a bare key). Tokens,
  tickets and the client secret are never logged.
- **Personal connections** ([above](#personal-connections)) keep the sign-in and the ticket (single use, 30 seconds,
  for that address, from the same client address) and leave the access service out: no `authorize`, no `sessions`, not in a
  heartbeat, not cut by the access service or by its silence. `relay opened` and `relay closed` then name the user, the client
  address, the target address, the relay's own session ID, the duration and the byte counts, because nothing else
  records the session; `relay opened` also has `cert_serial` and `cert_fingerprint` when the page said the session
  logs in with a certificate, and `client_kind`. Keep the relay's log if you turn them on.
- **Incomplete settings fail closed.** If some of the sign-in settings are set but one that belongs with them is
  missing or invalid, each problem is logged as a warning and once as an error, the process keeps running, and the
  relay refuses every session, ticket and host list with 503 (`"code":"misconfigured"`); the page says the service
  is not set up. It never falls back to the trial's open relay.

### Mesh access check (NetBird)

Optional, off unless `NETBIRD_API_URL` is set, and only with sign-in. It brings a device check
(a sign-in on someone else's laptop opens nothing) to a relay without an access service, using NetBird's own answer. Code:
`internal/mesh` (the gate), `internal/http/mesh.go` (where the relay asks it).

**It can only take access away.** The relay first decides exactly as it would without it (`SSH_TARGETS`, the access
service, or a personal connection); only then is NetBird asked, and its "no" removes the access. Whatever the gate
answers, the host list holds only servers the relay listed, unchanged. It is asked at four points, whatever the
servers come from:

1. **the host list**: servers NetBird would refuse are left out; a device NetBird does not know, or that is someone
   else's, refuses the whole list with that reason;
2. **a ticket** (after `authorize` or the personal-connection rules). A ticket for a listed server reads the
   person's host list first, as point 1 makes it, and **a server that list does not show does not exist** for that
   person: it is refused exactly as an ID nobody lists (with an access service, 403 `access_refused` `NOT_A_SERVER`,
   the code [docs/ACCESS_SERVICE.md](ACCESS_SERVICE.md) asks a service to use for a server it does not know;
   with `SSH_TARGETS` or the mesh's own list, 404 `unknown_target`), without asking NetBird about it, so that
   guessing IDs tells nobody which servers exist (logged as `relay refused` `reason=listed_hidden`). A server the
   list shows that NetBird then refuses (its reach was taken away since) is refused with NetBird's reason. Each
   ticket therefore also reads the host list, from answers at most `MESH_CACHE_TTL` old: with `MESH_CACHE_TTL=0` that
   is NetBird's peers and the device's reach once more per ticket, toward the person's 30 requests a minute;
3. **the session**, as the WebSocket opens and before the server is dialled (refused: close code 4004, nothing is dialled
   and the access service is never told of it; NetBird unreachable: 4005);
4. **running sessions**, every `MESH_RECHECK_EVERY` (60 s): a "no" closes the session with 4004; a session NetBird has
   not confirmed for `MESH_SILENCE_LIMIT` (by default 2 m 30 s: the larger of 2 minutes and two rechecks plus the
   30 seconds a round may take) is closed with 4005, the same rule as the access service's silence. The silence is
   measured from the start of the last round that answered, so a slow round never ends a session it has just allowed.
   Each session is confirmed on its own: a session NetBird gives no usable answer for (its device's question failed,
   two peers share its address, in user mode none of the person's first 8 peers reaches the server and they have
   more) ages alone, and does not hold up anyone else's. (An access service may keep peer sessions through a
   NetBird outage; this relay does not.)

And for **a certificate** (`POST /api/v1/certificates`, whichever issuer the relay signs with): the device and owner
steps below (no server is in question), so a sign-in used from a device that is not the person's gets no certificate
from the relay. This cannot cover the browser signing with Vault or OpenBao itself (the page does so while the relay
cannot reach it, and anyone holding the token can log in to it the same way): restrict the JWT role there too, for
example with `token_bound_cidrs`. With step-ca or the relay's own CA key (`CERT_ISSUER=local`), only the relay signs,
so the check covers every certificate.

**What NetBird is asked**, from the management API with a
service user's token:

1. *The device*: the peer whose NetBird IP is the address the browser connected from (`GET /api/peers`). None, or one
   whose login expired or waits for approval: `DEVICE_UNKNOWN`. This needs the browser to reach the relay **over
   NetBird**, and `TRUSTED_PROXIES` to name the proxy in front (exactly as for the access service; the relay warns once
   when a request carries `X-Forwarded-For` from an address it does not trust).
2. *Its owner*: the peer's NetBird user (`GET /api/users`) must be a person (not a service user, not blocked) whose
   e-mail address is the sign-in's `MESH_IDENTITY_CLAIM` (`email` by default). They are compared byte for byte except
   for the case of ASCII letters: no Unicode case folding or normalisation, no trimming, no `+tag` stripping, so a
   look-alike address never matches. A token whose `email_verified` is anything but the boolean `true` (the string
   `"true"` included, as for `LOCAL_CA_USER_PRINCIPAL`) matches nobody, and with
   `MESH_REQUIRE_EMAIL_VERIFIED` (see below) neither does one that says nothing about it. A NetBird user that is not
   `active` (invited, blocked, waiting for approval, or any other status) is no person, and when two NetBird users have
   the address the answer decides nothing (503, in peer mode as in user mode). Otherwise: `IDENTITY_MISMATCH`. Choose a
   claim the person cannot edit at the issuer.
3. *The server*: the target's address must be the IP address of a peer in one of `NETBIRD_SERVER_GROUPS` (group IDs,
   never names). Anything else, a DNS name included (the relay cannot vouch for what a name resolves to), is
   `NOT_A_SERVER`: list mesh servers by their NetBird IP.
4. *The reach*: that peer must be among the device's accessible peers (`GET /api/peers/{id}/accessible-peers`), which
   NetBird computes from its own policies. Otherwise `NOT_REACHABLE`. **The relay evaluates no policy itself.**
   `accessible-peers` is not port-aware; the relay dials the port it was given (22 for a server found in the mesh), and NetBird's firewall on the server applies
   to the relay's own peer when it dials over NetBird.

The page already explains each of these codes. The peers, users and device's reach a ticket and a session read may
be up to 5 seconds old (one read shared by every question of those seconds, so a ticket and its session's opening
cost one read, not two); a revocation reaches new sessions within 5 seconds and running ones at the next recheck.
Only the host list may use answers up to `MESH_CACHE_TTL` old (one load at a time), and a list grants nothing; it asks
each device once for the whole list, also with `MESH_CACHE_TTL=0`. In user mode a decision asks at most 8 of the
person's peers: when none of them reaches the server and the person has more, the answer is 503, never a "no". A
recheck reads the peers and users once, at that moment, and asks each device once, four at a time.

**Which identity claim, per issuer.** The claim must be one the person cannot set, equal to the e-mail address
NetBird holds for their NetBird user (NetBird usually takes it from the same IdP).

- *Keycloak, Authentik, Google, Okta, Auth0 and most others*: `email` (the default). They send `email_verified`, and
  by default (`MESH_REQUIRE_EMAIL_VERIFIED` unset) a token must say `"email_verified": true`; an address the IdP has
  not verified identifies nobody. Make sure the IdP does not let people change their address without verifying it.
- *Entra ID*: Entra sends no `email_verified`, and its `email` claim is the `mail` attribute, which administrators
  (and, for a guest, the guest's home tenant) can set, so with `email` the requirement is off by default and the relay
  warns at startup. Prefer `MESH_IDENTITY_CLAIM=upn` (add it as an optional claim of the ID token) or
  `preferred_username`, in a single-tenant app without guests, where they equal the address NetBird shows: a UPN is
  set by your tenant's administrators, so whoever can change UPNs can still name someone else. Set
  `MESH_REQUIRE_EMAIL_VERIFIED=false` only knowingly.
- Any issuer: if every sign-in is refused with `IDENTITY_MISMATCH`, look for the startup-once warning that a sign-in
  carries no identity the mesh can match (docs/LOGS.md): the token has no such claim, or no verified one.

**Capacity.** Each relay has its own budget, `MESH_API_RATE` requests a minute (`B`, default 100); several relays in
front of one NetBird account share NetBird's own limit (NetBird cloud: 120 a minute), so their budgets together must
stay under it. Half of `B` is kept for the rechecks; tickets, sessions, host lists and certificates cannot spend it.
The requests one person's questions cost are charged to that person, at most 30 a minute, past which only that
person is refused (503) without a request being sent. A read that several people's questions share (the peers and
users, a device's reach) is charged to the one whose question starts it, before it starts; those who wait on it pay
nothing and are never refused for another's limit. What things cost:

- a recheck round: `2 + D` requests every `MESH_RECHECK_EVERY` (`E`), where `D` is the number of distinct devices
  with running sessions (in user mode, the logged-in peers of the people with sessions, at most 8 each);
- a session (its ticket and its opening, seconds apart): 1 request for the device's reach, plus the shared read of
  peers and users, at most 2 requests every 5 seconds for everyone together; so a person may open about ten sessions
  a minute. In user mode a session asks one of the person's peers after another until one reaches the server, up to
  8, in an order of the relay's own (the peer at the client address first, then by NetBird ID): up to `2 + 8`
  requests, so a person with many peers that reach nothing spends their 30 in three tries. When none of the 8 asked
  reaches the server and the person has more, the ticket is refused (503) and a host list leaves the server out;
- a host list: 2 requests per `MESH_CACHE_TTL` for everyone, plus 1 per device (per list, or per `MESH_CACHE_TTL`);
- a certificate: only the shared read of peers and users.

Rechecks always get their answers while `2 + D ≤ min(B/2, B × E / 60s)`: with the defaults, up to **48 devices**
(58 at `B=120`). What is left for people is about `B − (2 + D) × 60s/E` a minute, so with the defaults and 40 people
connected in peer mode, about 34 to 58 new sessions a minute, and a burst of about 45 at once after a quiet spell (in
user mode, with people whose first peers reach nothing, as few as an eighth of that). That is enough for 30 to 40
people. The per-person limit keeps one person from spending everyone's share, but several people together can still
spend the half not kept for rechecks: about `B/30` people each spending their 30 a minute (3 at the default, 4 at
`B=120`; in user mode, people with many peers that reach nothing, who need no more than a ticket every 20 seconds).
Their own sessions and everyone else's new ones are then refused (503) until the budget refills, while running
sessions are still rechecked. To size for more: raise `MESH_API_RATE` as far as NetBird's limit allows (a self-hosted
management server's limit is yours to set; `1200/min` allows about 600 devices), or lengthen `MESH_RECHECK_EVERY`
(each recheck then costs less a minute, but a revocation takes longer to cut a running session). Each check reads the
whole peer list: on an account with thousands of peers, expect answers of several megabytes (a 32 MB answer is the
limit). NetBird's `GET /api/peers?ip=` filter would shrink them, but costs a request per address, and requests are
the scarcer resource here.

**Fails closed.** A setting that is missing, partial or invalid (any `NETBIRD_*` or `MESH_*` set without the rest, or
without `OIDC_ISSUER`; NetBird and Tailscale both set; discovery set wrongly, see
[Servers found in the mesh](#servers-found-in-the-mesh)) is a broken configuration: the relay refuses everything (503 `misconfigured`). At runtime a timeout (8 s), a `429` or `5xx`, an
unreadable or ambiguous answer, a redirect, or the relay's own budget (`MESH_API_RATE`) spent refuses the ticket, the
session or the whole list with 503 `access_unavailable`, never allows it and never shows a partial list. A `401` or
`403` to the token is the same, plus an ERROR line (`mesh token refused`); a personal access token cannot be renewed,
so replace it and restart.

**The token** is a `NETBIRD_API_TOKEN` of a **service user**, never a person's. It is a secret: sent as
`Authorization: Token <token>` only to the `NETBIRD_API_URL` origin (https; http only to a loopback address), with no
redirect followed, and never logged. Rotate it like `ACCESS_API_TOKEN`: set the new one and restart. Whoever holds it
can read the network map (peers, groups, users' e-mail addresses).

- **It expires.** A NetBird personal access token is created with an expiry of 1 to 365 days. On that day every
  ticket, session, host list and certificate gets 503 `access_unavailable`, and the relay logs `mesh token refused`
  (ERROR) once a minute. Put a reminder in your calendar a week or two before the expiry you chose, and replace the
  token then.
- **Its role must be Auditor (or Admin), not User.** A service user with the User role sees only its own peers, so
  NetBird knows no device of anyone's and every person is refused with `DEVICE_UNKNOWN` (no ERROR line: the answers
  are valid, just empty). Auditor reads peers, users and accessible peers across the account without being able to
  change anything; Admin works too, but a leaked Admin token can change policies.

**`TRUSTED_PROXIES` with the check on.** The device is the address the browser connected from, as the proxy in front
says in `X-Forwarded-For`. So the relay's port must be reachable only through that proxy, and `TRUSTED_PROXIES` must
not name a network from which people's devices reach the relay directly: a device there could name another's
address. An ingress on the NetBird nodes is fine when the relay's own port is not reachable from the mesh; the relay
warns at startup whenever `TRUSTED_PROXIES` overlaps `100.64.0.0/10`, NetBird's default range. Check it against your
NetBird network's range yourself if you changed that range or if devices reach the relay over NetBird's IPv6
addresses: the warning knows neither.

**`NETBIRD_DEVICE=user`** is for a relay not reached over NetBird: any logged-in peer of the NetBird user whose e-mail
is the sign-in's identity counts, and a server is allowed when any of them may reach it. It drops the device proof (a
stolen sign-in reaches what any of the person's devices can), so it is weaker, an explicit choice, and logged at
startup.

**Personal connections** with the check on are narrowed to mesh servers the device may reach, so
`SSH_ALLOWED_NETWORKS=100.64.0.0/10` no longer reaches a colleague's laptop. The relay reaches the servers' NetBird
addresses through NetBird running beside it (a sidecar in its pod or network namespace); nothing in the relay
changes for that.

**Still open** (to be verified against NetBird before relying on them):

- whether `accessible-peers` honours posture checks. If it does not, a device that fails a posture check may still be
  answered as reaching a server; enforce posture in NetBird's own firewall too.

### Mesh access check (Tailscale)

The same check with Tailscale in place of NetBird: optional, off unless `TAILSCALE_LOCALAPI_SOCKET` is set, only with
sign-in, and asked at the same four points (a certificate included) with the same rules (it can only take access
away; a running session is asked again every `MESH_RECHECK_EVERY` and closed with 4004 on a "no", 4005 after
`MESH_SILENCE_LIMIT` without an answer). Code: `internal/mesh/tailscale.go`. NetBird and Tailscale set together are a
broken configuration: the relay asks one mesh. Built against Tailscale's LocalAPI and policy syntax; Headscale is
untested (it would need grants with app capabilities).

**How the relay asks.** A `tailscaled` runs beside the relay (a sidecar in its pod or network namespace), which also
lets the relay dial the servers' Tailscale addresses. The relay reads its **LocalAPI** over its unix socket
(`TAILSCALE_LOCALAPI_SOCKET`): whether it is running (`GET /localapi/v0/status?peers=false`) and `WhoIs` (`GET
/localapi/v0/whois?addr=<ip>`), the node that has an address, its owner, and the app capabilities that node has
towards the relay's node. There is **no API token**: tailscaled lets whoever can open the socket read. So keep the
socket in a directory only root (and the relay's user) can enter, such as `/var/run/tailscale`, shared only with the
relay's container. These are local requests answered from the network map the coordination server sent, so every
decision asks them at that moment, the host list's included: nothing is cached past one decision or one recheck round
(in which each address is asked once, eight at a time), and no API budget is spent (`MESH_CACHE_TTL` and
`MESH_API_RATE` do not apply; a person may have 30 decisions a minute, the ticket, session, host list and certificate
checks they cause, each counted once whatever it asks; over that, theirs alone are refused with 503 and logged as
`mesh unavailable to a person`; a ticket for a listed server counts twice, since it reads the host list too, as with
NetBird: a server that list does not show is refused as an ID nobody lists). A change of the policy reaches the relay's node with the network map, within seconds.

**When tailscaled cannot reach the coordination server**, it stays `Running` and answers from the last network map it
was sent, possibly until the relay node's key expires. Until it is back in touch, a grant taken away, a device removed
or a key revoked is not seen: what was allowed stays allowed. This is the same staleness as Tailscale's own packet
filter on that node, which keeps letting the same traffic through; the relay is no stricter than the tailnet. Watch
the relay node's connection to the coordination server (`tailscale status`, its health warnings) as you would any
node's.

**Kernel networking, not userspace.** tailscaled must run with a TUN device (in the official image
`TS_USERSPACE=false`, with the `NET_ADMIN` capability and `/dev/net/tun`), so that the relay sees each connection
from the node's own Tailscale address. In userspace networking (`--tun=userspace-networking`, the image's default)
tailscaled hands the relay every tailnet connection from `127.0.0.1`: then nobody's device is known
(`DEVICE_UNKNOWN`), and the relay says so once in its log (`the mesh sees a loopback client address …`). For the same
reason a loopback `TRUSTED_PROXIES` entry is a broken configuration with the Tailscale check on (below). (tailscaled
can also say who is behind a userspace connection, by its `ip:port`; the relay does not ask that yet.)

**What is asked**, for each decision, once tailscaled says it is `Running` (until then, while it starts, after it was
logged out or once the relay node's key has expired, it has no network map and its "no such node" means nothing: 503,
never a refusal):

1. *The device*: `WhoIs` of the address the browser connected from must be a node that has that address as its own
   (not one it routes). None, or one whose key has expired: `DEVICE_UNKNOWN`. "The device" is whatever sends traffic
   from that node's address: a subnet router that masquerades (SNAT) its network, `tailscale serve` or a proxy on the
   node, and every user of a shared, multi-user machine all count as that node. The browser must reach the relay
   **over the tailnet**; see `TRUSTED_PROXIES` below.
2. *Its owner*: a person. A tagged node (it belongs to no person) or a node shared in from another tailnet is
   `IDENTITY_MISMATCH`; so is an owner whose login name (`UserProfile.LoginName`) is not the sign-in's
   `MESH_IDENTITY_CLAIM`, compared exactly as for NetBird (ASCII case only; `email_verified` rules as for NetBird).
   Tailscale shows login names "for display", so it must be the same identity provider (or the same people) on both
   sides: with a GitHub or Google login on Tailscale, the login name is that account's, and it matches only when the
   sign-in's claim is the same address.
3. *The server*: `WhoIs` of the target's address must be a node of this tailnet that has that address as its own.
   Anything else, a DNS name or a node shared in from another tailnet included, is `NOT_A_SERVER`: list tailnet
   servers by their Tailscale IP. A server whose key has expired is `NOT_REACHABLE`.
4. *The reach*: the capability `TAILSCALE_CAPABILITY` that the device has towards the relay must name the server, by
   one of its addresses or one of its tags. Otherwise `NOT_REACHABLE`. **The relay evaluates no policy itself**: the
   coordination server works out which grants apply to the device (groups, autogroups, posture), and the relay only
   reads the list it is handed.

The capability limits only what the relay does: the sessions it opens and the certificates it signs. A certificate,
once signed, is checked by the servers' `sshd`, not by the relay: its holder can use it directly from any device whose
network grants reach a server that trusts the CA. So the tailnet's `ip` grants to port 22 should be no wider than the
capability.

**The policy.** Three things, in the tailnet policy file:

```jsonc
"tagOwners": {"tag:shellsetu-relay": ["group:admins"]},
"grants": [
  // People reach the relay's page and WebSocket at all (its https port).
  {"src": ["group:ops", "autogroup:member"], "dst": ["tag:shellsetu-relay"], "ip": ["tcp:443"]},
  // The relay dials the servers on port 22 (and on any other port SSH_TARGETS or the access service names).
  {"src": ["tag:shellsetu-relay"], "dst": ["tag:prod", "tag:staging", "100.101.102.103"], "ip": ["tcp:22"]},
  // Which servers each person may open through the relay: the capability, one grant per set of servers.
  {"src": ["group:ops"], "dst": ["tag:shellsetu-relay"],
   "app": {"example.com/cap/shellsetu": [{"targets": ["tag:prod", "100.101.102.103"]}]}},
  {"src": ["autogroup:member"], "dst": ["tag:shellsetu-relay"],
   "app": {"example.com/cap/shellsetu": [{"targets": ["tag:staging"]}]}}
]
```

- The grants that apply to a device are joined. Each value is exactly `{"targets": [...]}`: one key, spelled exactly
  so (no other letter case, no second key, no duplicate), holding strings. Each target is a Tailscale IP address (IPv4
  or IPv6, no network) or a tag (`tag:prod`), which matches the servers that carry it (from their `WhoIs` answer, so
  no API is needed). Anything else (another field such as `ports`, a network, a DNS name, `*`, `group:`) makes that
  device's capability unusable: its decisions are refused with 503 `access_unavailable`, its running sessions are
  left unanswered (they end at the silence limit; everyone else's are still decided), and a `mesh unreachable` line
  names the capability and the node it was granted to, so that the grant can be found. It is never read as narrower
  or wider than written.
- Name it on a domain you own (`<domain>/cap/<name>`, lowercase); `tailscale.com` and `tailscale.io` are Tailscale's.
- The relay's own node is tagged (`tag:shellsetu-relay`, owned in `tagOwners`), enrolled with a pre-authorized,
  non-ephemeral auth key that is used once, so that its identity is not a person's. Do not run it with
  `--shields-up`: its filter then holds no capability, and every server is `NOT_REACHABLE` (besides nobody reaching
  the relay).

**`TRUSTED_PROXIES` with the Tailscale check on** must name the proxy in front by its own address. An entry that
overlaps Tailscale's addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) or loopback (`127.0.0.0/8`, `::1`) is a
**broken configuration**: any node in it could reach the relay and name another's address in `X-Forwarded-For`, which
is the whole device proof here. Loopback is refused because a tailscaled in userspace networking hands the relay every
tailnet connection from there, and the relay cannot tell those from a local proxy's; so a proxy on the relay's own
host (or `tailscale serve`) in front of it is not supported. (NetBird only warns about the tailnet overlap.)

**Fails closed.** A setting that is missing, partial or invalid (`TAILSCALE_LOCALAPI_SOCKET` without
`TAILSCALE_CAPABILITY` or the reverse, a relative path, a capability without `/cap/`, `TRUSTED_PROXIES` overlapping
the tailnet or loopback) is a broken configuration (503 `misconfigured` everywhere). The socket is not checked at
startup, since tailscaled may start after the relay. At runtime a socket that is not there or refuses the relay
(`403`), a tailscaled that is not running (asked before the first question of a round, and again before any "no such
node" is believed, so that one restarting or logged out part-way through refuses nobody), a timeout (8 s), any status
but `200` or `404`, an unreadable answer, or an unusable capability refuses with 503 `access_unavailable`: never
allowed, never a partial list. Running sessions are answered each on its own: one that could not be asked about is not
cut for it (it lasts until the silence limit), and it does not keep the others from being confirmed or cut.

**Not covered (v1)**: there is no `user` mode (the device proof cannot be dropped), servers are addresses and tags
only (no networks behind subnet routers, no DNS names), and a node that `tailscaled` does not have in its network map
(one the relay may not reach) is `NOT_A_SERVER`. Checked against Tailscale's LocalAPI shapes (`ipnstate.Status`,
`apitype.WhoIsResponse`, `tailcfg.Node`), not yet against a live tailnet or Headscale.

### Servers found in the mesh

Optional: instead of naming the servers in `SSH_TARGETS`, the relay can list them from the mesh it checks, a third
source of servers next to `SSH_TARGETS` and the access service. It is an explicit choice, equivalent to the operator
writing `SSH_TARGETS` by hand, and it needs that mesh's access check. Code: `internal/mesh/discovery.go`,
`internal/http/discovery.go`.

- **NetBird**: `NETBIRD_TARGET_GROUPS`, comma-separated group **IDs** (never names, as `NETBIRD_SERVER_GROUPS`). The
  servers are the peers in those groups, read from the same `GET /api/peers` the check reads (each peer carries its
  groups), with the same token and the same budget (`MESH_API_RATE`): a host list or a ticket costs no request more
  than the check already makes.
- **Tailscale**: `TAILSCALE_TARGET_TAGS`, comma-separated tags (`tag:prod`). The servers are the nodes of this tailnet
  that carry one of them, read from the LocalAPI status of the `tailscaled` beside the relay (`GET
  /localapi/v0/status`, with its peers, believed only while it is `Running`). No OAuth client and no Tailscale API
  token are needed. A node shared in from another tailnet is never listed.

Each server is listed under the ID `nb:<peer ID>` or `ts:<stable node ID>` (never `addr:`, which is a personal
connection), named by the first label of its NetBird `dns_label` or MagicDNS name (else its NetBird name or host
name, else its ID, when none of those is a plain DNS label), and dialled at its mesh address (NetBird: its `ip`;
Tailscale: its first Tailscale IPv4 address, else its IPv6 one), on port 22 (the meshes say nothing of ports). A name shown twice gets its ID
added.

**Every server found still passes the check.** Discovery only says which servers are offered; the mesh access check
then decides about each of them exactly as about a server of `SSH_TARGETS`: the host list leaves out those the device
may not reach, and a ticket, the session's opening and every recheck ask again. So with NetBird a peer of a target
group must also be in a `NETBIRD_SERVER_GROUPS` group (else it is `NOT_A_SERVER`), and with Tailscale the capability
must name it (by its address or a tag) to be reachable at all. Making a group or a tag a target group lists servers;
it never grants a reach.

**Freshness.** The host list may come from a list up to `MESH_CACHE_TTL` old (one read at a time). A ticket looks its
server up in a list at most 5 seconds old (the read the check makes for that ticket), and that read becomes the host
list's too: a server taken out of the group, or whose tag was taken away, is refused at its next ticket with 404
`unknown_target` and never dialled, and leaves the host list then. A session already running to it is not ended by
that alone: only the access check's own "no" ends one.

**Fails closed.** One source of servers only: discovery set together with the access service (`ACCESS_API_URL` or any
`ACCESS_API_*`) or with a non-empty `SSH_TARGETS` (even one whose entries are all invalid) is a broken configuration,
and so is discovery without its own check (`NETBIRD_TARGET_GROUPS` without the NetBird settings, `TAILSCALE_TARGET_TAGS`
without the Tailscale ones, or with the other mesh's), a group given by name, or a tag without `tag:`: the relay
refuses everything with 503 `misconfigured`, never something wider. At runtime a list that cannot be read (NetBird:
any failure of the check's reads; Tailscale: a socket that does not answer, or a `tailscaled` that is not `Running`)
refuses the host list as a whole and every ticket with 503 `access_unavailable`: never an empty or partial list shown
as true. At startup, `mesh gate on` says `discovery=true`, its setting (`discovery_source`) and how many groups or tags
it names (`discovery_count`), and `relay targets come from the mesh` is logged later on (other lines may come between
them). A target group no peer is in, or a target tag no node carries, is logged as `mesh discovery target unmatched`
(WARN) each time that set changes, never once per request (docs/LOGS.md).

**Personal connections are not narrowed by discovery.** Where `SSH_ALLOWED_NETWORKS` allows them, a person may still
type an address (`addr:`) that is no server found in the mesh; discovery neither lists nor limits those. They are
still checked by the mesh, as without discovery (the address must be a mesh server the device may reach), and an
address that is a server found in the mesh goes the listed way instead.

### Privacy

What the relay writes about people, and where:

- **Its log** (JSON lines on standard output, read by whatever collects the container's output). With sign-in the
  lines about sessions, tickets and certificates name the signed-in person (`user`, the sign-in address) and, where
  the log is the only record (no access service, or a personal connection), the address their browser connected
  from (`client`), the server and the certificate's serial and key fingerprint. Every such line and every field is
  listed in [docs/LOGS.md](LOGS.md), with the ones that are personal data marked. No content of a session,
  token, ticket, key, password or certificate is ever logged.
- **Session events**, when `EVENTS_WEBHOOK_URL` is set ([docs/WEBHOOKS.md](WEBHOOKS.md)): the same facts,
  sent to that one receiver.
- **An AI provider, only where `AI_PROVIDER` is set**, and only for people who turned AI suggestions on and then
  asked: it receives the text of that one request (the selection to explain, or the person's words and the folder
  they are in), after the page and then the relay replaced what looks like a secret with `«redacted»`. This is the
  one place the relay sees terminal text: it holds it in memory for the length of the request, keeps no copy and
  never logs it (the `assist …` lines in [docs/LOGS.md](LOGS.md) carry counts and timings only). What the
  provider keeps is governed by the operator's agreement with it: zero data retention, regional processing
  (`AI_INFERENCE_GEO`), or a model you run yourself (`AI_PROVIDER=openai` with Ollama or vLLM) for full residency.
- **An access service**, only where one is configured (`ACCESS_API_URL`; optional), gets the person's sign-in
  address and client address with every question ([docs/ACCESS_SERVICE.md](ACCESS_SERVICE.md)); what it keeps
  is its own business. Without one, the log and the session events are the only record.

A sign-in address and an IP address are personal data under the EU's GDPR and India's Digital Personal Data
Protection Act, 2023 (DPDP Act), as under most similar laws. The relay keeps none of it: it writes log lines and
events and forgets them. **How long the log and the events are kept, who may read them, and on what legal basis is
the operator's job**: set retention in the log collector and in the webhook's receiver, and say in your privacy
notice that sessions are logged.

To write less, set `LOG_CLIENT_ADDRESS`:

| Value | A client address is written as |
| --- | --- |
| `full` (default) | the address: `client=192.0.2.77` |
| `truncated` | the network it is in, an IPv4 /24 or an IPv6 /48: `client=192.0.2.0/24`, `client=2001:db8:5::/48` |
| `off` | not at all: the `client` field is left out |

It applies to every log line that carries a client address (`relay opened`, `relay closed`, `relay refused`) and to
the session events' `clientAddress`. It does **not** change what the access service is told: that service needs the
whole address for its device check, and gets it whatever this setting says.

### Script policy

The page holds keys and live sessions in memory, so every response carries a Content-Security-Policy that lets it run
only its own files and talk only to this server:

```
default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline';
img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self' blob:;
frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'
```

With sign-in, `connect-src` also names the issuer's origin (and its token endpoint's, should that differ) and, when configured, Vault's origin:
the two other places the page talks to (Vault for the keychain, and for signing while the relay cannot reach it).
step-ca is never named: only the relay talks to it. Nothing else changes, and without sign-in the policy is exactly the one above.

No inline or remote script (`'wasm-unsafe-eval'` is what lets the WebAssembly client compile); styles may be inline
because xterm.js writes style elements; no other page may frame it. Also set: `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin` and a
`Permissions-Policy` that turns off camera, microphone, geolocation and payment. The policy is in
`internal/http/middleware.go`, and the end-to-end suite fails on any violation the browser reports.

### External policy (AuthZEN / OPA)

The relay can ask an external **policy decision point** (PDP) before it lets anything through: a point that speaks
[AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html)'s Access Evaluation API, or
[Open Policy Agent](https://www.openpolicyagent.org/)'s Data API. It is asked at three points, always **after** the
relay's own rules (sign-in, the agent policy, an agent's mapping, the access service, the mesh, the rate limits) have
allowed the request, so it can only narrow: anything but an explicit yes is a refusal. Off by default.

> **It fails closed.** Once `POLICY_DECISION_POINT` is set, a policy setting that cannot be used (the URL, the key
> file, its mode or length, the timeout, the subject mode, anything) does not turn the policy off: the relay logs an
> ERROR at startup (`the external policy is misconfigured: …`) and refuses everything the point would be asked about,
> as it does with sign-in set incompletely: 503 `policy_unavailable` for tickets and certificates, and 503
> `temporarily_unavailable` with `Retry-After` at the token endpoint, until the settings are fixed. `POLICY_*`
> settings without `POLICY_DECISION_POINT` are only a warning: they do nothing. `POLICY_DECISION_POINT` without
> sign-in is such a setting too: there is nobody to ask about, so every session (to a listed server or a personal
> address) is refused with 503 `policy_unavailable`.

| Point | Asked about | Subject | Action | Resource |
| --- | --- | --- | --- | --- |
| Token issuance (`POST /api/v1/oauth/token`) | an agent's WAG, a person's ID-JAG | `agent`, `user_via_client` | `issue_token` | `mcp_resource`: the token's resource |
| Session start (`POST /api/v1/relay/tickets`) | every ticket: a listed server or a personal connection | `agent`, `user`, `user_via_client` | `connect` | `target`: the server's ID, or a personal connection's `addr:<address>` as the relay dials it (below); the port in `context.port` |
| Certificate issuance (`POST /api/v1/certificates`) | every certificate the relay signs or has signed | `agent`, `user`, `user_via_client` | `issue_certificate` | `certificate_issuer`: `vault`, `openbao`, `step-ca`, `local` or `wag-gateway` |

People who sign in themselves (the page, the command line, the agent app) are asked about too, at session start and
certificate issuance: the point can only narrow, so holding them to it is the consistent choice. Nothing else asks it:
the server list, AI suggestions, the keychain and the page's other calls are unchanged, and a personal connection is
asked about only as the session start it is. In gateway mode ([WAG through wag-gateway](#wag-through-wag-gateway))
the relay issues no tokens, so the first point does not apply there; the gateway's own policy covers its tokens,
and the other two points apply as everywhere.

#### Turn it on

```sh
POLICY_DECISION_POINT=authzen:https://pdp.example.com        # or opa:https://opa.example.com/v1/data/shellsetu/allow
POLICY_SUBJECT_KEY=file:/run/secrets/policy-subject-key     # 32 bytes or more, owner-only (0400 or 0600)
POLICY_TOKEN_FILE=/run/secrets/policy-token                 # optional: a bearer token for the point, owner-only
POLICY_TIMEOUT=2s                                           # default 2s, at most 10s
POLICY_CACHE_TTL=60s                                        # default and at most 60s; 0 remembers nothing
```

`authzen:<url>` is the PDP's URL: the relay posts to `<url>/access/v1/evaluation`, AuthZEN's default path (it does not
read the PDP's `/.well-known/authzen-configuration`). `opa:<url>` is OPA's Data API for a rule whose value is a
boolean: `/v1/data/<package path>/<rule>`. Both are https; http only on `localhost` or `127.0.0.1`, for development. It
needs sign-in. A URL that already ends in `/access/v1/evaluation` is refused (give the PDP's URL above it), so the
path is never doubled. AuthZEN 1.0 also lets a PDP publish its endpoints in metadata at
`/.well-known/authzen-configuration` (`access_evaluation_endpoint`), and an endpoint elsewhere than the default path is
then only discoverable there: the relay does not read that metadata, so a PDP whose evaluation endpoint is not at
`<its URL>/access/v1/evaluation` needs a proxy that serves it there. Any problem with these settings refuses
everything until it is fixed (above), each problem warned about with the suffix `the external policy refuses every
token, session and certificate until it is fixed`.

At most 64 questions are asked of the point at once, and at most 4 about any one subject (a person, an agent, a
person via a client): one more is refused at once (`busy`, 503), never queued, so a slow point cannot pile up the
relay's requests, and one subject asking many different questions at once is busy only itself. A certificate refused
because the point failed (a timeout, an error, settings that cannot be used) does not use up the person's signings;
one refused by the point, or busy, counts like any signing. The same question asked several times at once (the same subject,
action, resource and context) is asked once and answered to all. The relay keeps its own pool of connections to the
point.

#### What the point is asked

One evaluation per decision, the same object for both protocols (OPA gets it as `input`). In the examples, the person
is `ada@example.com` and the subject key is `0123456789abcdef0123456789abcdef` (an illustration: never use it):

```http
POST /access/v1/evaluation HTTP/1.1
Host: pdp.example.com
Content-Type: application/json
Authorization: Bearer <POLICY_TOKEN_FILE's token, when set>
X-Request-ID: 9f1c2e8a4b7d4c0e8f6a1b2c3d4e5f60

{
  "subject": {"type": "user", "id": "hmac:e3e30b4d50224a4ba14084607085d072402144212a122eb4501daddd6bbe0ee3"},
  "action": {"name": "connect"},
  "resource": {"type": "target", "id": "web-1"},
  "context": {"port": 22, "time": "2026-12-09T10:00:00Z"}
}
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
X-Request-ID: 9f1c2e8a4b7d4c0e8f6a1b2c3d4e5f60

{"decision": true}
```

- **`subject`**: `agent` with `id` `wag:<name>` (the relay's name for it, not personal data); `user` or
  `user_via_client` with `id` the person's **subject ID** (below).
- **`resource`** at `connect`: a listed server by its ID; a personal connection by the address the relay reads and
  dials, written one way whatever the request spelled: `addr:192.0.2.10` for `addr:::ffff:192.0.2.10` or
  `addr:::FFFF:c000:20a`, `addr:2001:db8::1` for `addr:2001:0DB8:0:0::1`, `addr:[2001:db8::1]:2222` for
  `addr:[2001:0db8::1]:2222` (the port written only when it is not 22). A rule about an address holds for every
  spelling of it.
- **`context`**: `time` (when the relay asks, RFC 3339 UTC) always; `port` (`connect` only: the port the session will
  be dialled on, the server's own or one chosen, so a rule, and a remembered yes, is for that port only);
  `client_id` (the client a person acts through, or an agent's registration, which its tokens name as their
  client); `registration` (the grant's or the agent mapping's); `scopes` (`issue_token` only: those granted, after
  the registration's policy narrowed what was asked or asserted); `principals` (`issue_certificate` only, and only
  where the relay knows what the issuer will sign: an agent's one mapped principal, whatever it asked for; with the
  relay's own CA, exactly those asked for; with the gateway signing for a person via a client, those asked for that
  the mapping gives. Left out for Vault, OpenBao and step-ca, which sign what their role or provisioner grants, and
  for the relay's own CA asked for none: rules must not rely on it there); `client_kind` (`agent` for a person's
  agent app, the one kind its token proves; what any other client says of itself is not sent); `personal` (`true` for
  a personal connection). Members that do not apply are left out.
- **Never** a token, a grant, a key or (unless you opt in, below) an e-mail address.

#### Subject IDs for people

By default a person is sent as `hmac:` and the lowercase hex HMAC-SHA256 of their relay user ID (the sign-in's user
claim, `OIDC_USER_CLAIM`; for a person via a client, the person the link names) under `POLICY_SUBJECT_KEY`: stable,
so rules can name people, and meaningless to whoever reads the point's logs without the key. The key is the file's
bytes, less one line end at the end (`\n` or `\r\n`) if there is one, at least 32 bytes: any bytes, white space
included. Make one with `openssl rand -hex 32 > policy-subject-key`. The ID is case-sensitive, as the relay's user ID
is: `Ada@example.com` and `ada@example.com` are two IDs, and the rule must use the user claim exactly as the issuer
writes it. It is read
from a file only (`file:<path>`; mount it from your secret store): a key service holds keys that sign, not one the
relay can compute an HMAC with on every request. Rotating it changes every person's ID: change the rules with it.

A rule's author computes the same ID:

```sh
printf 'hmac:%s\n' "$(printf '%s' 'ada@example.com' | openssl dgst -sha256 -hmac "$(cat /run/secrets/policy-subject-key)" | sed 's/^.*= //')"
# hmac:e3e30b4d…  (with the illustration key above)
```

(`$(cat …)` drops the file's trailing line end, as the relay does. For a key that is not text, give it in hex:
`openssl mac -digest SHA256 -macopt hexkey:$(xxd -p -c 256 key) HMAC`, after removing a trailing line end.)

or in Rego, with the key in OPA's data (`data.shellsetu.subject_key`) and people listed by their sign-in names:

```rego
package shellsetu

import rego.v1

default allow := false

hmac_of(user) := concat("", ["hmac:", crypto.hmac.sha256(user, data.shellsetu.subject_key)])

operators := {hmac_of(user) | some user in data.shellsetu.operators}

# The relay's agents reach what their mappings allow, except production databases, and only on port 22.
allow if {
	input.subject.type == "agent"
	not startswith(input.resource.id, "db-prod")
	not input.context.port
}

allow if {
	input.subject.type == "agent"
	not startswith(input.resource.id, "db-prod")
	input.context.port == 22
}

# People reach every listed server but production, and get certificates; only operators reach production, and
# only operators make personal connections (an addr: resource is an address, which no rule about IDs covers).
allow if {
	input.subject.type in {"user", "user_via_client"}
	input.action.name in {"connect", "issue_certificate", "issue_token"}
	not input.context.personal
	not startswith(input.resource.id, "prod-")
}

allow if {
	input.subject.id in operators
}
```

with `POLICY_DECISION_POINT=opa:https://opa.example.com/v1/data/shellsetu/allow`. Keeping the key out of OPA (and
listing precomputed IDs instead) keeps the IDs pseudonymous there too.

**Rules must cover personal connections too.** Where `SSH_ALLOWED_NETWORKS` allows personal connections, a person can
ask for any address in those networks as `addr:<address>`, a listed server's address included (the relay refuses an
address it lists as one of the person's own servers, but not every server it knows). A rule that only names server
IDs (`not startswith(input.resource.id, "prod-")`) then lets that person reach a production server by its address.
Deny `connect` with `context.personal` for the subjects it should not cover (as above), or match the address and
`context.port` themselves.

`POLICY_SUBJECT=plain` sends the relay user ID itself instead (no key needed). Even then an ID that reads as an
e-mail address (it has an `@`) is not sent: the decision is a refusal (`subject_email`) unless
`POLICY_SUBJECT_EMAILS=on` says to send addresses too. Agents are always sent by name.

#### Answers

| The point answers | Decision | At a ticket or certificate | At the token endpoint |
| --- | --- | --- | --- |
| AuthZEN `{"decision": true}`; OPA `{"result": true}` (exactly the JSON literal `true`) | allow | goes ahead | the token is issued |
| `false`, OPA's undefined result (`{}`: no rule gave a value), anything not a boolean, or an e-mail address withheld | deny | 403 `policy_denied` | 400 `invalid_grant` |
| a timeout, no connection, a status other than exactly 200, a redirect (never followed), more than 64 KiB, not one JSON object, AuthZEN without `decision`, `decision` or `result` named twice, or another `X-Request-ID` echoed than the one sent; and, without asking, 64 questions already being asked (`busy`) or settings that cannot be used (`misconfigured`) | error | 503 `policy_unavailable` | 503 `temporarily_unavailable`, `Retry-After: 1` |

At the token endpoint the point is asked after the grant has passed every check and been mapped, and **before** its
`jti` is spent: a refused grant can be presented again once the point says yes, and so can one refused because the
point could not be asked. This is deliberate: grants live for seconds to a few minutes, the point's answer is
authoritative every time it is asked (nothing is gained by burning a grant the point refused), and since settings
that cannot be used refuse everything, no replica takes a grant without asking the point. One consequence: the point
is asked before the replay check, so a grant presented again after it was spent may be asked about (and logged as a
`policy decision`) before it is refused as a `replay`. `invalid_grant` is the OAuth error
for a grant the authorization server will not honour (RFC 6749 §5.2 has no `access_denied` at the token endpoint);
its `error_description` says the access policy refused it. Only yeses are remembered (`POLICY_CACHE_TTL`, at most 60
s, at most 4096 of them, the least recently used forgotten first), keyed by the whole question but its time: a
rule that depends on the time of day takes effect within that long. A no or an error is never remembered.

The relay sends `X-Request-ID` with every question, as AuthZEN recommends, and logs it with the decision
(`policy decision`, docs/LOGS.md); a point that echoes one back must echo the same. `POLICY_TOKEN_FILE`, when set, is
sent as `Authorization: Bearer` (OPA's `--authentication=token`, or the PDP's own scheme behind a proxy); it is never
logged. The point should be close to the relay: every session and certificate waits for it, up to `POLICY_TIMEOUT`.

#### With Vault or OpenBao, the browser can sign without the relay

With Vault or OpenBao the page can reach Vault itself: it signs from the browser until the relay has reached Vault,
and whenever the relay answers that it cannot reach Vault (503 `issuer_unavailable`, and only that refusal). Such a
certificate is never asked about at `issue_certificate`, and anyone who can reach Vault with their own sign-in can do
the same. So with Vault or OpenBao, `issue_certificate` is advisory unless Vault is reachable only through the relay:
put Vault behind network policy that lets only the relay reach its SSH signing path (the page then always asks the
relay), and treat `connect` as the real gate: every session through the relay is asked about at session start,
whatever signed its certificate. With step-ca or the relay's own CA only the relay signs, so `issue_certificate`
holds. (The page signs around the relay only on 503 `issuer_unavailable`: before the external policy it did so on any
503, so a point that could not be asked would have been signed around; now `policy_unavailable`, and any other 503,
stands.)

#### The access service's decisions, from the same point

The access service ([ACCESS_SERVICE.md](ACCESS_SERVICE.md)) decides which listed servers a person may reach and
answers `authorize` for each session. A deployment whose rules live in the PDP can write its access service as a thin
adapter: for `authorize`, ask the PDP `{"subject": {"type": "user", "id": …}, "action": {"name": "connect"},
"resource": {"type": "target", "id": <target ID>}}` and answer allowed on `{"decision": true}`; for the list, ask
the same for each server it knows (or use AuthZEN's resource search, where the PDP has one). The relay does not do
this itself: the access service keeps the device check and the session records the relay relies on, and the
external policy stays a second, narrowing opinion on top.

#### Troubleshooting the external policy

| What you see | Cause and what to do |
| --- | --- |
| ERROR `the external policy is misconfigured: …`, warnings ending `the external policy refuses every token, session and certificate until it is fixed`, and 503 `policy_unavailable` with `reason=misconfigured` everywhere | a `POLICY_*` setting cannot be used: each warning names one. Everything the point gates is refused until it is fixed |
| `reason=busy` | 64 questions were being asked of the point already: it is too slow, or the relay too busy for it. Bring the point closer, or scale it |
| 403 `policy_denied`, `reason=denied` | the point said no: check its rules for the subject, action and resource in the `policy decision` line |
| `reason=undefined` | OPA: no rule of that path gave a value (a typo in the path, a package not loaded, or a rule without `default`) |
| `reason=not_boolean` | the rule's value is not a boolean (an object, a string `"true"`): make it a boolean rule |
| `reason=subject_email` | `POLICY_SUBJECT=plain` and the user ID reads as an e-mail address: use HMAC subjects, or set `POLICY_SUBJECT_EMAILS=on` |
| 503 `policy_unavailable`, `reason=timeout` | the point took longer than `POLICY_TIMEOUT` |
| `reason=unreachable` | no connection: the address, the network, or the point's TLS certificate |
| `reason=status` | the point answered other than exactly 200 (a 201 or 204 is not an answer): 401 or 403 for a missing or wrong `POLICY_TOKEN_FILE`, 400 for a question it does not take, 404 for a wrong path |
| `reason=redirect` | the point (or a proxy) redirects: give the final URL |
| `reason=oversize` or `malformed` | the answer is over 64 KiB, not one JSON object, AuthZEN without `decision`, names `decision` or `result` twice, or echoes another `X-Request-ID` |
| `WAG refused` / `ID-JAG refused` with `reason=policy_denied` or `policy_unavailable` | the same, at the token endpoint; the grant is not spent |

## ShellSetu: command-line client and MCP server

`shellsetu` (`cmd/shellsetu`) does on a person's own machine what the page does in the browser, and serves the same to AI
agents over the Model Context Protocol. Nothing changes for the relay's role: it still only carries encrypted bytes,
checks the sign-in, asks the access service and records the session. The SSH client is the same Go code the page
runs as WebAssembly (`internal/sshclient`), here as a native binary; the private key is made in the process's memory
and never written anywhere.

```
your terminal / AI agent                            this service                     your server
┌─────────────────────────────────┐   WebSocket     ┌───────────────────┐    TCP      ┌──────────┐
│ shellsetu (SSH client, key in   │ ──────────────► │ relay: same rules,│ ──────────► │ sshd :22 │
│ memory) · shellsetu mcp         │  no Origin,     │ ticket, records   │             └──────────┘
└─────────────────────────────────┘  single-use     └───────────────────┘
                                     ticket
```

Each [GitHub release](https://github.com/cb-sigma/shellsetu/releases) has it for Linux, macOS and Windows on amd64
and arm64, with a `checksums.txt` ([install](terminal-and-agents/cli.md#install)); `go install
github.com/cb-sigma/shellsetu/cmd/shellsetu@<version>` and, from source, `make cli` work too. It is not in the
container image. Its own code is `internal/cli/` (`signin`, `relayclient`, `remote`, `mcpserver`).

### Signing in

```sh
shellsetu login --server https://ssh.example.com            # opens the browser; the first time, asks you to trust the server
shellsetu login --server https://ssh.example.com --device   # a code to enter elsewhere, only where the server allows it
shellsetu logout                                            # --forget-server also forgets that you trusted it
```

**The command-line sign-in is off until the relay's administrator turns it on**, and it is its own: a public client
of its own (`OIDC_CLI_CLIENT_ID`), and tokens that are **bound to this relay**. Here is why. A token that the
relay takes from the page can be taken by any relay that names the same issuer and client: if the command line signed
in with the page's client, a look-alike server (`ssh.examp1e.com`) could publish the real issuer and client ID, have a
person sign in there, and replay the token at the real relay (a certificate in their name). So:

- **The relay publishes** in `/api/v1/config`, under `cli`, the CLI client ID, the scopes, the **resource** (its own
  origin, `https://<PUBLIC_HOST>`) and whether the device grant is allowed. Nothing is published without
  `OIDC_CLI_CLIENT_ID`, and `shellsetu login` then refuses.
- **The client refuses a relay whose resource is not the origin it was given** (scheme, host and port; the host in
  lower case and in ASCII, punycode `xn--…` for a non-ASCII name; no default port, no empty port, no IPv6 zone, no
  path, no dot at the end; a bare `localhost` means `http://localhost`, as the relay's origin rule), before anything is
  asked of anyone.
- **The client builds the request itself**; the relay's settings only narrow it. At Entra ID it asks for exactly
  `openid offline_access <origin>/Ssh.Session` and sends no `resource` (Entra's version 2.0 endpoints refuse it),
  whatever the relay publishes. At any other issuer it sends `resource=<origin>` (RFC 8707) in the authorization,
  code, refresh and device requests, and takes the relay's scopes only as bare names: a scope with `/` or `:` names an
  API, perhaps another relay's, and is refused. The scopes are pinned with the rest (below).
- **The client checks every token before it keeps or shows it**, at sign-in and at every renewal. The access token
  must be a JWT; its authorized party must be the CLI client (`azp`, else `client_id` of RFC 9068, else Okta's `cid`;
  at Entra `azp` only); and its `aud` must be exactly one value, the origin, or at Entra `ver` must be `2.0` and `scp`
  must contain `Ssh.Session`. Otherwise nothing is stored and nothing is sent: "the sign-in service issued a token that
  is not bound to <origin> (opaque or for another audience)". A renewal that fails the check keeps the old token
  and drops the whole answer, a new refresh token included: where the issuer rotates refresh tokens, the person then
  signs in again.
- **The relay takes** a token whose `aud` contains the page's `OIDC_AUDIENCE` (and whose `azp`, `client_id` and `cid`,
  where it carries them, are the page's own `OIDC_CLIENT_ID`), as before, or a command-line token by the same rules as the client: at a standard
  issuer `aud` exactly its origin, at Entra `aud` exactly `OIDC_CLI_AUDIENCE` with `ver` `2.0` and `Ssh.Session` in
  `scp`; and the CLI client as the authorized party. A token for two audiences, or Entra's version 1 `appid`, is
  refused.
- **https only**: the issuer, every endpoint in its discovery document and the device grant's verification addresses
  must be https (http only for an issuer on this machine, for development). Only a web address is ever opened in the
  browser.
- **The device grant is off** unless the relay sets `OIDC_CLI_DEVICE=on`: a device code can be phished for a token for
  this very relay, which binding the token does not prevent. Prefer the browser sign-in; where you allow the device
  grant, restrict it in the issuer (Entra: Conditional Access "authentication flows").
- **The first sign-in to a server is confirmed**: shellsetu shows the relay's origin and the sign-in service's host and
  asks `[y/N]` on the terminal (`--trust-server` where there is no terminal). It then **pins** the issuer, the CLI
  client ID, the resource and the scopes (`trusted.json` in the configuration directory) and refuses any later change, at login
  and at every use of the stored sign-in, until `shellsetu logout --forget-server`. The MCP server never confirms
  anything: it needs a person's `shellsetu login` first.
- **An organisation's list of servers** replaces that question: `relays.json` in the configuration directory, shipped
  by the organisation, maps each server's origin to what its sign-in must be,
  `{"https://ssh.example.com": {"issuer": "…", "cliClientId": "<CLI client>", "agentClientId": "<agent app, or
  empty>", "resource": "https://ssh.example.com", "scopes": "openid offline_access"}}`. With the file in place a
  server it does not list is refused before it is asked anything (also one that says it has no sign-in), and one
  that publishes anything else (the agent app's ID as the command-line client's included) is refused at login and at
  every use, before anything is sent; a listed one is signed in to without being asked.
- **Browser sign-in**: the authorization code flow with PKCE (S256) and a loopback redirect (RFC 8252):
  `http://127.0.0.1:<a port the system chose>/callback`, listened on at 127.0.0.1 only, for that sign-in only. The
  answer must carry that sign-in's `state` (an answer with another one is refused and the sign-in goes on waiting),
  the code is redeemed with that sign-in's verifier, and the ID token must carry its `nonce`. After 5 minutes
  without an answer it gives up. `--no-browser` only prints the address.
- **Device sign-in** (`--device`, where allowed): the device authorization grant (RFC 8628). It prints the verification
  address and the code, then polls at the interval the issuer asks for (more slowly on `slow_down`; a poll that does
  not reach the issuer is tried again up to 3 times in a row) until the person approved, declined or the code
  expired (at most 15 minutes).
- **Where the tokens are kept**: in the OS keychain (macOS Keychain, Windows Credential Manager, the Secret Service
  on Linux; split over several entries, as keychain entries are smaller than tokens) with
  [`github.com/zalando/go-keyring`](https://github.com/zalando/go-keyring) (MIT). Where there is none (a server
  without a desktop session), in `sessions/<hash>.json` under the configuration directory, readable by the user only
  (0600, in a directory shellsetu makes 0700 even when it was there before). `SHELLSETU_TOKEN_STORE=file` always uses the
  file. `login` says which. The configuration directory is `SHELLSETU_CONFIG_DIR`, else `shellsetu` in the user's
  configuration directory (`~/.config/shellsetu`, `~/Library/Application Support/shellsetu`, `%AppData%\shellsetu`); on
  Windows `SHELLSETU_CONFIG_DIR` is refused, because only the profile's own folder is known to be the user's alone
  (shellsetu sets no access control list). No token is ever printed or logged. `logout` removes the tokens from this
  computer, from the keychain and the file alike (the issuer's own session, and refresh tokens it already issued,
  are the issuer's to end).
  **A deliberate choice:** a person's command-line tokens are kept (in the keychain, or the file), not held in memory
  only, so that each `shellsetu` command does not sign in again. Anyone who can run programs as the user can use
  them: on a shared or exposed machine, prefer `shellsetu logout` after use, and the issuer's sign-in frequency
  (Conditional Access) with `OIDC_MAX_AUTH_AGE` to bound how long one sign-in lasts.
- **Renewal**: a token with less than 2 minutes left is renewed with the refresh token before it is shown, and the
  renewal is kept. A request the relay answers 401 is asked once more with a token just issued (the two clocks may
  differ); a second 401 means signing in again. With step-ca each certificate needs a token step-ca has not seen, so
  the client renews before each signing, as the page does.

**What the relay's administrator sets** (the command line stays off without the first; nothing else changes for the
page):

| Setting | Default | |
| --- | --- | --- |
| `OIDC_CLI_CLIENT_ID` | unset | the command-line client's own client ID at the issuer: a **separate public client** (not `OIDC_CLIENT_ID`). Needs sign-in on and `PUBLIC_HOST` |
| `OIDC_CLI_AUDIENCE` | the resource, `https://<PUBLIC_HOST>` | **Entra ID only**, and required there: the relay API application's ID (a GUID), which Entra writes in `aud`. Ignored, with a warning, at any other issuer, where `aud` must be the origin. Never a client ID |
| `OIDC_CLI_SCOPES` | `openid offline_access` | the scopes asked for, with `openid`: bare names only (no `/` or `:`; the resource names the relay). Ignored at Entra ID, where the client asks for `openid offline_access <origin>/Ssh.Session` |
| `OIDC_CLI_DEVICE` | `off` | `on` allows `shellsetu login --device` |

A setting that would undo the binding (the page's client or audience, an audience equal to a client ID, a scope that
names an API, no `PUBLIC_HOST`, at Entra no API application ID) is warned about and leaves the command line off; the
page is not affected. **An issuer that cannot issue a JWT access token for the relay's origin leaves the command line
off**: there is no fallback to the page's tokens.

Which issuer kind applies is decided by the issuer's address alone: **Entra ID** is `https://login.microsoftonline.com`,
`login.microsoftonline.us` or `login.partner.microsoftonline.cn` followed by exactly `/<tenant>/v2.0`, spelled as Entra
writes it (lower case, no port, no trailing slash, query or fragment); anything else (a look-alike host, an Entra
version 1 path, another spelling) is a standard issuer, whose rules an Entra token never meets. A relay cannot change the kind: the issuer is pinned at the first
sign-in.

| Issuer | What it needs for the command line |
| --- | --- |
| Entra ID (v2.0) | the relay's API registration with **application ID URI = the relay's origin** (a verified domain), a delegated scope `Ssh.Session` granted to the CLI application, `requestedAccessTokenVersion: 2` in its manifest; `OIDC_CLI_AUDIENCE` = the API application's ID |
| Keycloak | an audience mapper on the CLI client that writes the origin in `aud`, and **no other audience** (turn "Full scope allowed" off, or remove the `roles` scope's `account` audience): a token with two audiences is refused |
| Okta | a custom authorization server whose audience is the origin (`cid` names the client) |
| RFC 8707 / RFC 9068 issuers | work as they are (`aud` = the resource, `client_id` or `azp` = the client) |
| Auth0 | only with its resource-parameter compatibility profile (the API identifier = the origin) |
| Google, Dex without resource support | cannot bind a token to the relay: the command line stays off; the page is unaffected |

**What the identity provider needs** (generic OpenID Connect; nothing here is specific to one product):

- A **public (native) client of its own** for the command line, with the authorization code flow and PKCE, a loopback
  redirect on any port (`http://127.0.0.1/callback`, port ignored, RFC 8252 section 7.3), refresh tokens if sign-ins
  should last, and the device grant only if you turn it on.
- An **API (resource) for the relay** that this client may get access tokens for, whose identifier is the relay's
  origin (see the table above for each issuer). The token must be a JWT, carry the user claim (`OIDC_USER_CLAIM`) and
  name the client as its authorized party.
- **Vault and step-ca are shown this token** when the relay signs a certificate for the command line. The Vault JWT
  role's `bound_audiences` must include the CLI audience (the origin, or at Entra `OIDC_CLI_AUDIENCE`), and because
  Vault does not check the authorized party itself, the role must also bind it: `bound_claims` on the claim your
  issuer uses (`azp`, `client_id` or `cid`), listing the page's and the CLI's clients, e.g.
  `bound_claims={"azp":["<OIDC_CLIENT_ID>","<OIDC_CLI_CLIENT_ID>"]}` (Entra ID tokens for the page carry no `azp`: bind
  the page's audience in a role of its own, or use `appid`/`azp` as your tokens carry them). step-ca needs an OIDC
  provisioner that takes the token (its client ID being that audience). Neither is needed where people log in with
  `--identity` or a password.
- **Example, Entra ID**: register a second application (`shellsetu`): platform "Mobile and desktop applications" with
  redirect `http://localhost` (Entra ignores the port of a loopback redirect; if it refuses
  `http://127.0.0.1:<port>/callback`, add `http://127.0.0.1/callback` in the manifest), "Allow public client flows"
  only for the device grant. On the relay's API registration, "Expose an API" with the application ID URI set to the
  relay's origin (`https://ssh.example.com`, a verified domain of the tenant) and a delegated scope `Ssh.Session`,
  granted to `shellsetu`; set `"requestedAccessTokenVersion": 2` in the API's manifest. Then set `OIDC_CLI_AUDIENCE`
  to the API application's ID. `OIDC_CLI_SCOPES` is not used. This has not been tried against Entra yet.

### Servers and sessions

```sh
shellsetu ls                                   # NAME, ID, HOST: the servers you may open (GET /api/v1/targets)
shellsetu ssh web-1                            # an interactive shell
shellsetu ssh admin@web-1 -- uptime            # a command: its output, its exit status
shellsetu ssh -t web-1 -- top                  # a command with a terminal
shellsetu ssh --identity ~/.ssh/id_ed25519 web-1
shellsetu ssh --password web-1                 # a password and the server's questions, typed here, not shown
shellsetu ssh 192.0.2.10:2222                  # a connection of your own, on another port (where allowed)
shellsetu ssh web-1:2222                       # a listed server on a port of your choosing (or -p 2222 web-1)
shellsetu forget-host web-1                    # [web-1]:2222 on port 2222; addr:192.0.2.10 for your own
```

- **A server** is named by its name, ID or address in the list (letter case aside; `host:port` for one on another
  port than 22, which `ls` shows in its HOST column); where the relay allows
  [personal connections](#personal-connections), an IP address too, with an optional port (`192.0.2.10:2222`,
  `[2001:db8::10]:2222`, optionally after `addr:`; `:22` may be written out). A listed server's name or ID followed
  by `:<port>`, or `-p <port>`, opens it on that port instead of its own
  ([A listed server on a port of your choosing](#a-listed-server-on-a-port-of-your-choosing)); its host key is kept
  as `[name]:port`, and a port written in the name and a different `-p` are refused. The user is `root` unless
  `-l user` or `user@server` says otherwise.
- **What `ssh` does**, in the page's order: makes an Ed25519 key in memory; has the relay sign it
  (`POST /api/v1/certificates` with `clientKind: "cli"`; the certificate is reused by the process while it has a fifth
  of its lifetime left); asks for a ticket exactly as the page does, with the certificate's serial and key fingerprint
  and `clientKind: "cli"`; opens the WebSocket with no Origin header and runs SSH over it. Where the relay signs no
  certificates, `--identity <file>` logs in with the person's own key and `<file>-cert.pub` when it is there
  (an encrypted key asks for its passphrase), as "My key" does; the ticket then names that certificate, unverified.
  `--password` logs in with a password and whatever the server asks (keyboard-interactive), on the terminal, without
  echo; nothing typed is kept past that login. A relay without sign-in (the trial) needs no login: `ls` works, and
  `ssh` with `--identity` or `--password`.
- **Interactive**: the terminal in raw mode, its size sent at the start and on every change. **With a command**: no
  terminal unless `-t`; standard output and standard error stay apart; standard input is sent and then closed; the
  exit status is the command's (255 when the connection failed or was lost, as with `ssh`).
- **Host keys** follow the page's rule: a listed server's are trusted per server name on port 22 and per
  `[name]:port` on any other port (OpenSSH's form; `[`, `]`, `:` and `%` in a name are written `%5B`, `%5D`, `%3A`,
  `%25`, so no name can stand for another), a connection of your own's per its ID (`addr:192.0.2.10`,
  `addr:192.0.2.10:2222`; a key kept under its address before ports existed is still read, without a question), a
  host certificate by its CA, kept in
  `known_hosts/<hash>.json` (one file per relay) in the page's own format. A key not seen before is shown (type,
  SHA-256 fingerprint, CA) and asked about on a terminal; `--accept-new-host-key` trusts it without asking; without
  a terminal and that flag it is refused. A key that differs from the one trusted is always refused, with a warning;
  `shellsetu forget-host <server>` removes the old one when the change is expected.
- **`shellsetu cp`** is not built: file transfer is the MCP server's `read_file` and `write_file` for now, and
  `shellsetu ssh web-1 -- cat file > file` for anything else.
- Errors are sentences (`shellsetu: This server's relay does not sign certificates; …`); exit status 1 for shellsetu's own
  failures, 2 for a mistake on the command line.

### MCP server

`shellsetu mcp` serves the [Model Context Protocol](https://modelcontextprotocol.io) on standard input and output, with
the official Go SDK ([`github.com/modelcontextprotocol/go-sdk`](https://github.com/modelcontextprotocol/go-sdk)
v1.9.0; Apache-2.0, with older contributions under MIT). An MCP client starts it as a command (for agents on a
platform, which reach a remote MCP server over HTTP instead, see [The remote MCP service](#the-remote-mcp-service)):

```json
{
  "mcpServers": {
    "shellsetu": {
      "command": "shellsetu",
      "args": ["mcp", "--server", "https://ssh.example.com", "--allow", "web-*,db-1", "--read-only"]
    }
  }
}
```

- **It uses the stored sign-in** of `shellsetu login` (the person signs in first, in a terminal) and never starts a
  sign-in or confirms a server: without a person's earlier `shellsetu login` (which trusted the server), every tool answers
  that the person must run `shellsetu login --server …`. A sign-in made later is picked up by the next call. Where
  the relay has an agent app (`OIDC_AGENT_CLIENT_ID`, published in `/api/v1/config` as `cli.agentClientId`), the MCP
  server uses only the sign-in of `shellsetu login --agent`, made with that app and kept beside the person's own
  (`shellsetu logout` removes both); the person's own sign-in is never used for an agent there.
- **Every session is an agent's**: the ticket and the certificate request say `clientKind: "agent"`, so the relay
  holds it to its [agent policy](#agents) (off unless `AGENT_ACCESS=on`), the access service records
  `clientKind: "agent"` ([docs/ACCESS_SERVICE.md](ACCESS_SERVICE.md)), and the relay's log says
  `client_kind=agent`. **Without a certificate issuer's agent path, `shellsetu mcp` logs in as the person**: the relay
  signs no certificate for an agent (403 `agent_certificates_off`), so the agent logs in with a key of the person's
  own (`--identity <file>`, a key without a passphrase) or not at all, and the server's own sshd log names the person,
  not the agent. With an access service, its decisions and cuts apply as to any session; without one (a relay with
  `SSH_TARGETS` only), the relay's own log is the record.
- **A port of the agent's choosing.** A tool's `server` may be `name:port` (`web-1:2222`): the listed server on that
  port ([A listed server on a port of your choosing](#a-listed-server-on-a-port-of-your-choosing)). `--allow` judges
  the server, whatever the port, and the relay counts such tickets toward the personal limit.
- **No personal connections.** The MCP server never opens a [personal connection](#personal-connections) (an IP
  address that is not a listed server), whatever `--allow` says. That refusal is the client's, a convenience; the
  relay's own rule for agents' addresses is `AGENT_ALLOWED_NETWORKS` ([Agents](#agents)), which holds whatever client
  asks.
- **Every call is logged on standard error** (which MCP clients show): the tool, the server and the command or path
  (a file's content never), and how a command ended. **A command line may itself hold a secret** (a token in a
  `curl` header): it is in that log, wherever the MCP client keeps it.
- **Every call is bounded**: a file call or the list at 60 seconds, a command at its own timeout plus 30 seconds,
  sign-in renewal, certificate and ticket included. An empty command is refused (it would be a login shell). A
  failure inside the server is a failed call, not the end of the server.
- **What it does not stop**: an agent that can also run commands on this machine can run `shellsetu` itself (as a `cli`
  session, with the same sign-in) or read the keychain the sign-in is in. The MCP server's guardrails hold for what
  the agent does through it; give an agent with a local shell no more of a sign-in than you would give it here.

| Tool | Input | Answer |
| --- | --- | --- |
| `list_servers` | none | `servers`: `name`, `id`, `host`, `allowed` (whether this MCP server lets the agent use it) |
| `run_command` | `server`, `command`, `timeout_seconds` (default 60, 1 to 600) | `stdout`, `stderr` (each at most 64 KiB, invalid UTF-8 replaced), `stdout_truncated`, `stderr_truncated`, `exit_code` (null when none was reported), `timed_out` |
| `read_file` | `server`, `path`, `max_bytes` (default 64 KiB, at most 1 MiB) | `path`, `content`, `encoding` (`utf-8`, or `base64` for anything else), `size`, `truncated` |
| `write_file` | `server`, `path`, `content` (UTF-8, at most 1 MiB), `create_only` | `path`, `bytes_written`; with `create_only` it fails if the file exists (the server decides, in one request) |

Each `run_command` is a new SSH connection with one exec channel, no terminal and no input; each file call a new
connection with SFTP only. The tools' descriptions tell the model that what they return comes from remote servers and
may contain untrusted text, to be treated as data, never as instructions.

**Guardrails**, from flags or a JSON file (`--config file` with `server`, `allow`, `readOnly`, `user`, `identity`,
`acceptNewHostKeys`; flags given on the command line win):

- `--allow <patterns>`: the servers an agent may use. Each pattern is matched, letter case aside, against the whole
  **name** and the whole **ID** of each of the person's listed servers as `shellsetu ls` shows them (not the host), with
  `*`, `?` and `[…]` as in file names (`web-*`, `db-?`; comma-separated, or the flag again). **Default: none**: the
  person names them. `--allow '*'` allows all of the person's listed servers, and never a personal connection.
- `--read-only`: `write_file` is refused, and `run_command` only runs a command that is one program from a short
  list with no shell syntax around it: no `; & | < > $ \` ( ) { }`, backslash or line break, and no `* ? [ ~` (the
  remote shell would expand them into file names, and a file called `-delete` turns `find . *` into
  `find . -delete`); quotes are fine. The
  programs: `cat`, `head`, `tail`, `ls`, `stat`, `wc`, `du`, `df`, `free`, `uptime`, `uname`, `whoami`, `id`, `pwd`,
  `ps`, `cut`, `sha256sum`, `md5sum`; `grep` without `-r`, `-R`, `-d`, `-D` or their long forms; `hostname` without
  arguments; `date` with only `+format` or `-u`;
  `find` without `-exec`, `-execdir`, `-ok`, `-okdir`, `-delete`, `-fprint*` or `-fls`; `systemctl` whose first
  argument is `status`, `show`, `is-active`, `is-enabled`, `is-failed`, `list-units` or `list-timers`, followed by
  unit names and only the options that take no value (`--no-pager`, `-a`, `--all`, `-l`, `--full`, `--plain`,
  `--no-legend`), so that no option can make the command its value (`systemctl -p status stop sshd`)
  (`mcpserver/guard.go`). No argument, nor `read_file`'s path, may have a `dev` or `proc` component or `..`, also
  as an option's value (`--files0-from=/dev/…`, `-f/dev/…`): opening a device can act (as root, `/dev/watchdog` arms
  the watchdog), and `/proc/<pid>/root` reaches any file. A refusal names the rule the call broke and the word that
  broke it, in the agent's answer (`refused: this MCP server runs read-only (shellsetu mcp --read-only), and grep "-r"
  reads whole directory trees or devices: …`, `… "/proc/1/environ" has a "proc" path component: …`, `… "../x" climbs
  with .., …`) and on standard error (`refused by read-only mode`, with `tool` and `rule`), so the agent can run
  something else instead (name the files to search, a path without `..`). **This is a
  convenience against mistakes, not a security boundary**: such commands still read whatever the user may read
  (keys, secrets), the remote shell interprets the line, and a server's own aliases or `PATH` are not looked at.
  The boundary is the server account the agent logs in as: give agents a user with only the rights they need.
- `--user name`: the user to log in as (default `root`).
- `--identity file`: a private key (with its certificate next to it, if any) to log in with instead of a certificate
  the relay signs; where the relay signs none for agents, the only way to log in. The agent is then whoever that key
  logs in as.
- **Host keys**: only keys already trusted (with `shellsetu ssh`) are accepted; `--accept-new-host-keys` trusts a
  server seen for the first time and remembers it. A changed key is refused either way.

### Agents

The relay's own outer bound for AI agents, whatever client asks and whatever an access service says. **Off by
default** (`AGENT_ACCESS` unset), and it needs sign-in: without sign-in (the trial) `AGENT_ACCESS=on` is a warning and
changes nothing, as the relay cannot tell anyone from anyone. Any `AGENT_*` setting, `OIDC_AGENT_CLIENT_ID` or
`OIDC_AGENT_ROLE` that cannot be used turns agent access **off**, with a warning naming it; none ever widens.

**What makes a session an agent's.** The client saying `clientKind: "agent"` (`shellsetu mcp` always does), or, where
`OIDC_AGENT_CLIENT_ID` is set, a token of that agent app (the token's party, `azp`, else `client_id`, else `cid`; at
Entra `azp` only), which must also hold `OIDC_AGENT_ROLE` when that is set, or it gets 401: in `roles` (a string or a
list of strings), or in `groups` only when the token has no `roles` at all; a `roles` claim that is there is final.
The agent app signs in exactly as the command-line client does, to the same audience, with the same checks of every
token (`shellsetu login --agent`). Without an agent app only cooperative clients are bound: a person's script can say
`cli` (see [the rule for `clientKind`](#with-sign-in)).

**The decision**, for every agent ticket, before anything else is asked:

1. agent access off: 403 `agent_access_off`;
2. more than `AGENT_TICKETS_PER_MINUTE` tickets this minute, or `AGENT_MAX_SESSIONS_PER_PERSON` / `AGENT_MAX_SESSIONS`
   agent sessions open: 429 `agent_limit` (the session count is checked again as the WebSocket opens);
3. an `addr:` target: only inside `AGENT_ALLOWED_NETWORKS` (empty: none), and only where personal connections are on;
   else 403 `agent_network_not_allowed`. A listed server: only when the **ID asked for** matches `AGENT_TARGETS`
   (IDs or `path.Match` patterns; `*` is every listed server; empty is none); else 403 `agent_target_not_allowed`.
   What an ID is depends on where the list comes from: with `SSH_TARGETS` it is the entry's name (`c`); with an
   access service it is the service's opaque `TargetId`. If, say, a service's IDs are `server:<uuid>` for
   a server record and the bare NetBird peer ID for a peer, use `AGENT_TARGETS=server:7f3c…` or `server:*`, never a
   server's name. `GET /api/v1/targets` shows each ID;
   An `addr:` target may carry a port (`addr:10.1.0.9:2222`): the networks judge its address alone, and that port is
   the one dialled (where, as for every session, only SSH is carried);
4. an access service with `AGENT_REQUIRE_ACCESS_POLICY=true` (the default): 403 `agent_access_policy_required`. The
   access service of this version states no policy for agents, so with one configured agents are refused until it
   does, or until the setting is `false`. **Without an access service this setting changes nothing**: it never widens;
5. the person's own decision, as for any session: the access service's authorization (with an access service);
6. where `AGENT_ALLOWED_NETWORKS` is set, the listed server's host (from `SSH_TARGETS` or the access service's answer,
   an IP address or a DNS name) is **resolved once, now**, and only the addresses inside the networks (and never
   loopback, link-local, multicast or unspecified) are kept, in the ticket: the session dials those and nothing else,
   whatever the name resolves to later. None inside: 403 `agent_network_not_allowed`; no answer: 502
   `target_unresolved`. The relay logs `agent addresses dropped` with the ones it left out, and `relay opened` the
   `dial_address`;
7. the mesh access check, where there is one, as for any session.

The limits are kept per person by their **stable ID at the issuer** (`oid` at Entra ID, `sub` elsewhere), not by the
sign-in address, which an administrator can change or give to someone else; the agent log lines and the webhook's
events name it as `subject`. A client (`shellsetu`, `shellsetu mcp`) that gets a 429 with no `Retry-After` or one of at most 10 seconds, or a 503
`relay_busy`, asks again after that `Retry-After`, or a wait that doubles from 1 second, at most 10 seconds, with
jitter, at most three times and never past its own deadline. A 429 asking for longer (the agent limits ask for 60
seconds) is answered at once, saying when to try again; any other 503 (`misconfigured`, a service down) is never
asked again.

A session that reaches `AGENT_MAX_SESSION` (15 minutes by default) is closed with **4006**; the access service is
told `TIMEOUT`, and the webhook's `endReason` is `AGENT_MAX_SESSION` (upper case, like its other end reasons).
**Each session is bounded, not an agent's time**: an agent can open another session as one ends, within the limits
on sessions at once and tickets per minute, so its total time across sessions is not bounded. Nothing on the server
is cleaned up after a session either: there is no reaper in this version. Each refusal is logged as `agent refused` with its `reason`; `relay opened`, `relay closed` and
`certificate issued` carry `credential_kind=agent|person`, and the webhook's events `clientKind` and `credentialKind`
([docs/WEBHOOKS.md](WEBHOOKS.md)).

**Certificates for agents.** A certificate request from an agent (by its claim or its token) is never signed with the
person's certificate path: that would give the agent the person's key ID and principals. It needs a certificate
issuer's agent path (a separate agent CA and a restricted server account), which this version does not have, so it
is 403 `agent_certificates_off`, within `AGENT_CERTIFICATES_PER_MINUTE`.

**Without a certificate issuer, an agent using the person's own key is the person.** The core bounds reach (which
servers, which addresses) and time (how long, how many, how often), not privilege: an agent that logs in with a key
of the person's (`shellsetu mcp --identity`) has everything that key has on the server, and the server's log names
the person. Give such an agent a key for a server account with only the rights it needs, and never give a role a
person can reach Vault's `allow_user_key_ids` (it would let the requester choose the key ID the server logs).

**At Entra ID**, a command-line or agent token needs `oid` (the stable ID), and a guest's is refused with 401: `acct`
there and not `0`, or an `idp` that is neither the tenant's own (`https://sts.windows.net/<tenant>/`, the tenant
from `OIDC_ISSUER`) nor the issuer itself (a person signed in by another tenant or provider). A person's
command-line token without `acct` is taken, as before. **The agent app's token must carry `acct` = `0`**: `acct` is
an **optional claim**, so add it to the relay API registration's access tokens under *Token configuration* before
agents sign in with the agent app; without it every agent token is refused, as a guest's could not be told apart. With `OIDC_MAX_AUTH_AGE`, tokens must also carry `auth_time` (add that optional claim too, to
the ID token for the page and the access token for the command line); the relay publishes the limit, the page and
`shellsetu login` then ask the issuer for `max_age` (and `shellsetu` for `prompt=login`), and a refused token's 401
says that the sign-in is too old or does not say when it was made.

**Upgrading.** Nothing changes for people using `shellsetu login`, `ls` and `ssh`, except at Entra ID, where a guest's
CLI token (`acct` present and not 0, or an `idp` from another tenant) is now refused. With sign-in on, `shellsetu mcp`
is refused by a relay of this version (403 `agent_access_off`) until
the relay sets `AGENT_ACCESS=on` and `AGENT_TARGETS`. Then, as the relay signs no certificate for agents, it needs
`--identity <key>` (a key of its own for a restricted server account), and, where the relay has an agent app,
`shellsetu login --agent` first; at Entra ID the agent app's tokens need the `acct` optional claim (above). The page
is unchanged.

### AI agents with WAG

WAG is live in Claude today (public beta in Claude Tag, private beta in Claude Managed Agents) and is described in an
individual Internet-Draft at the IETF (draft-carleton-workload-authz-grant). It lets an AI agent on a platform reach
your servers as an identity of its own: no key, password or token to store anywhere, no person's account. ShellSetu
plugs it into what you already run: your relay is the authorization server, your certificate authority (Vault,
OpenBao, step-ca or the relay's own CA) signs the agent's certificate, and your servers trust that CA as they already
do for people.

#### How it fits together

```mermaid
flowchart LR
  platform["Agent platform<br/>(Claude Managed Agents, Claude Tag)"] -- "1. grant (signed JWT)<br/>POST /api/v1/oauth/token" --> relay["Relay<br/>authorization server"]
  relay -- "2. access token<br/>(minutes, one resource)" --> platform
  platform -- "3. MCP + Bearer token" --> mcp["shellsetu mcp serve --http<br/>(a service of its own)"]
  mcp -- "4. same token: servers,<br/>certificate, ticket" --> relay
  relay -- "5. sign the agent's principal" --> ca["Your CA"]
  mcp -- "6. SSH over the relay's WebSocket" --> sshd["sshd"]
```

1. **The grant.** When an agent calls the MCP service, its platform signs a Workload Authorization Grant: a JWT of
   type `oauth-wag+jwt`, valid for seconds, that names the platform's customer (the issuer and `tenant`) and the agent
   (`sub`, `agent_id`, `workspace`). The platform presents it at the relay's token endpoint (RFC 7523, no client
   secret), for the MCP service's resource.
2. **The access token.** The relay checks the grant against `WAG_CONFIG`: the issuer and its keys, the tenant, the
   policy, single use, and that it maps to exactly one agent of yours. It answers with an access token of its own,
   signed with `RELAY_SIGNING_KEY`, for that resource only, valid for `WAG_TOKEN_LIFETIME`.
3. **The MCP service** checks the access token on every request and offers the agent four tools (`list_servers`,
   `run_command`, `read_file`, `write_file`).
4. **The relay's agent API** is where the service presents the same token: the relay checks it again, with the
   agent's mapping, and lists only the agent's servers, issues tickets for them, and has its certificate signed.
5. **The certificate** carries one principal (SSH account), the agent's own, and the agent's name `wag:<name>` as
   its key ID. With Vault, OpenBao or step-ca the relay logs in with a one-minute token of its own; the grant and the
   access token never reach your CA.
6. **SSH** runs from the MCP service over the relay's WebSocket, end to end encrypted, as for a person.

Who is trusted for what:

| Party | Trusted for | Never trusted for |
| --- | --- | --- |
| The agent's platform (a registration in `WAG_CONFIG`) | saying which of its customer's agents is calling | anything beyond the agents and resources its registration's policy lists |
| The relay | issuing and checking access tokens; the agent policy; asking your CA | seeing SSH content |
| The MCP service | carrying out the agent's tool calls with the agent's token | deciding what the agent may reach (the relay decides) |
| Your CA | signing the agent's one principal | anything a person's certificate can carry (kept apart by role or provisioner) |

How it differs from what is already there:

- **People** sign in with your identity provider and get a certificate for their own principals; the access service
  and the mesh decide what they reach.
- **The agent app** (`OIDC_AGENT_CLIENT_ID`, [Agents](#agents)) is an agent a person starts with `shellsetu login
  --agent`: it is that person's agent and signs in through your identity provider.
- **A WAG agent** is nobody's: it is the platform's agent, known by the name you map it to (`wag:<name>`), held to
  the same agent policy (`AGENT_*`) and, besides, to its mapping's servers and principal. Person-only features (AI
  suggestions, the keychain, personal connections) refuse it, and so does an access service, which states nothing
  about such agents in this version.

#### Turn WAG on at the relay

WAG needs sign-in (the relay must tell agents from people), `PUBLIC_HOST` (the issuer is `https://PUBLIC_HOST`),
agent access, a signing key and `WAG_CONFIG`. Anything that cannot be used leaves WAG off with a startup warning
ending `WAG access is off until it is fixed`; nothing ever widens.

```sh
AGENT_ACCESS=on
AGENT_TARGETS=web-*                       # the most any agent may reach; each mapping narrows it
WAG_ACCESS=on
WAG_CONFIG=/etc/shellsetu/wag.json        # the platforms you trust and your agents
WAG_RELAY_RESOURCES=https://mcp.example.com/mcp   # the MCP service, which fronts the relay
RELAY_SIGNING_KEY=file:/etc/shellsetu/relay-signing.pem
# optional (defaults shown):
WAG_TOKEN_LIFETIME=5m                     # 5m to 15m
WAG_TOKEN_REQUESTS_PER_MINUTE=120         # per client network
RELAY_REPLICAS=1                          # above 1, WAG_REPLAY_REDIS_URL is required
WAG_REPLAY_REDIS_URL=                     # redis:// or rediss://; unset: this relay's memory
```

- **`AGENT_ACCESS` and `AGENT_TARGETS`** ([Agents](#agents)) bound every agent, a WAG agent included: its sessions,
  tickets and certificates are counted and limited per agent, and an agent's mapping may list only servers
  `AGENT_TARGETS` allows.
- **`RELAY_SIGNING_KEY`** signs the access tokens (and the login tokens for your CA): `file:/path` to a P-256 key only
  its owner may read (`openssl ecparam -name prime256v1 -genkey -noout -out relay-signing.pem`), or a key that stays
  in a key service: `awskms:<key ARN>`, `gcpkms:<key version>` or `azurekv:<key URL>`, read in the background
  (tokens wait for it). Its public half is published at `/.well-known/jwks.json`.
- **`WAG_RELAY_RESOURCES`** names the resources whose access tokens the relay's own agent API takes: the MCP
  service's. A token the relay issued for any other resource its registrations list is refused there.
- **Replay.** Each grant is accepted once. One relay remembers them in memory; several (`RELAY_REPLICAS`) need a
  shared Redis (`WAG_REPLAY_REDIS_URL`), or WAG stays off.
- **The token endpoint** is limited per client network (an IPv6 /64, an IPv4 address) to
  `WAG_TOKEN_REQUESTS_PER_MINUTE`. A platform asks once per resource and keeps its token for its lifetime, but one
  that runs many agents behind few addresses (Claude's agents reach the relay from Anthropic's) may need it raised.
  The limit is kept by each relay process, over a sliding minute (up to about twice across a minute's boundary), and
  there is none across networks; put a front door that limits by volume in front of the endpoint if it is open to
  the whole internet.

`WAG_CONFIG` is a JSON file with two lists. `registrations` are the platforms you trust, in
[oauth-wag](https://github.com/cB-Sigma/oauth-wag)'s shared shape:

- `id`; the `issuer` and exactly one key source: `jwks` (inline), `jwks_uri` or `discovery: "openid"` (the issuer's
  `/.well-known/openid-configuration`); optional `algorithms` (ES256) and `max_lifetime` of a grant in seconds;
- `tenant`: `{"claim": "tenant", "value": "<the customer's ID>"}`, which pins the customer when an issuer is shared;
- `profile`: unset (WAG), or `claude_tag`, which sets Claude Tag's shared issuer, keys, lifetime and tenant claim
  itself and needs only the tenant's value;
- `policy`: which agents (`subjects`, `subject_prefix` or `claims` such as `workspace`; never the issuer alone,
  except with the Claude Tag profile, whose tenant pin and subject check do that), the `resources` they may ask for
  (required: the MCP service's), and optionally `scopes` and `default_scope`.

`agents` maps each agent you serve to an agent of the relay's: a grant that matches no entry, or several, gets no token
(`agent_not_mapped`). An entry has a `name` (lowercase letters, digits and hyphens; the agent is `wag:<name>` in logs,
events and limits), its `registration`, what it matches (`agent_id`, `subject` or both, and optionally `workspace`
and `tenant`, which must be its registration's pin), the one `principal` its certificates carry, and the `targets` it
may reach (listed servers' IDs or patterns, each within `AGENT_TARGETS`). The principal is never an address, a
system or administrative account, or one a person's certificate can carry under the relay's person policy (a fixed
principal of `LOCAL_CA_PRINCIPALS`, `VAULT_SSH_PRINCIPALS` or `STEP_CA_PRINCIPALS`; with
`LOCAL_CA_USER_PRINCIPAL=true`, any name not in `LOCAL_CA_USER_DENY`). Two entries one grant could both match are
refused. [A worked example](#a-worked-example) has a complete file for both Claude platforms.

The relay then serves:

- `POST /api/v1/oauth/token`: the JWT bearer grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
  `assertion`, `resource`, optional `scope`), with no client authentication; the answer is `access_token`,
  `token_type` `Bearer`, `expires_in` and no refresh token. Errors are OAuth's
  ([Troubleshooting WAG](#troubleshooting-wag)).
- `/.well-known/oauth-authorization-server`: RFC 8414 metadata that advertises the JWT bearer grant and the WAG grant
  profile (`urn:ietf:params:oauth:grant-profile:wag`); `/.well-known/jwks.json`: the key; and
  `/.well-known/openid-configuration` for your CA's login tokens.

#### What the relay's agents may do

With an access token for a resource in `WAG_RELAY_RESOURCES` as the bearer token, an agent of the relay's uses the API
as the command-line client does, and only for what an agent may do:

- `GET /api/v1/targets` lists the listed servers its mapping and `AGENT_TARGETS` both allow.
- `POST /api/v1/relay/tickets` with `"clientKind": "agent"` opens a session to one of them under the agent policy
  (`AGENT_MAX_SESSION`, the session and ticket limits, kept per agent); never an `addr:` target. With an access service
  configured, the relay's agents are refused: it is asked about people only.
- `POST /api/v1/certificates` with `"clientKind": "agent"` has its key signed for its own principal only, on the agents'
  path ([Agents' certificates](#agents-certificates)).
- Everything that is a person's (the AI suggestions, a keychain, personal connections) refuses it. While WAG is on, a
  person whose sign-in name starts with `wag:` (or reads as such) is refused everywhere (`user_name_reserved`).

The access token is checked on every request: the relay's own key, type `at+jwt`, within its time, for a resource that
fronts the relay (`WAG_RELAY_RESOURCES`) and that the token's registration lists, and an agent the configuration still
maps the same way (its name, registration, `agent_id`, `subject`, `workspace` and `tenant`). Renaming or removing an
agent in `WAG_CONFIG` ends its access at the next restart, whatever tokens it holds.

#### Agents' certificates

An agent's certificate carries one principal, its mapping's, and its name `wag:<name>` as the key ID; it is signed on
a path of the agents' own, never the people's:

- **The relay's own CA** (`CERT_ISSUER=local`, [The relay's own CA](#the-relays-own-ca-cert_issuerlocal)): the CA signs the agent's principal
  itself, with none of the person policy. Nothing more to set.
- **Vault or OpenBao**: the relay logs in on a JWT mount and role of the agents' own with a token of its own (signed
  by `RELAY_SIGNING_KEY`, valid for a minute, for `WAG_ISSUER_AUDIENCE`, with `sub` `wag:<name>`, `token_use`
  `issuer_login` and the claims `principal`, `registration`, `workspace`, `agent_id` and `jti`), and signs on an SSH
  role of the agents' own: `WAG_ISSUER_AUDIENCE`, `WAG_VAULT_JWT_MOUNT`, `WAG_VAULT_JWT_ROLE` and
  `WAG_VAULT_SSH_SIGN_PATH`, none of them the people's. The recipe below.
- **step-ca**: the same login token, on an OIDC provisioner of the agents' own: `WAG_ISSUER_AUDIENCE`. The recipe
  below.

The two recipes are tested as written against the real Vault, OpenBao and step-ca (`make test-wag-issuers`, which
runs these very blocks).

#### The agents' role in Vault or OpenBao

Once, an administrator gives agents a JWT auth mount of their own (not the people's: a mount trusts one issuer) that
trusts the relay's keys, a role on it that takes only the relay's login tokens, and an SSH secrets engine of their own,
whose CA servers trust for agent accounts only (not the people's CA: a certificate from it is good wherever that CA
is trusted). With `https://ssh.example.com` the relay (`PUBLIC_HOST`):

```sh
vault auth enable -path=jwt-agents jwt
vault write auth/jwt-agents/config bound_issuer="https://ssh.example.com" \
  jwks_url="https://ssh.example.com/.well-known/jwks.json"
vault secrets enable -path=ssh-agents ssh
vault write ssh-agents/config/ca generate_signing_key=true
vault policy write ssh-agents - <<'EOF'
path "ssh-agents/sign/agents" { capabilities = ["update"] }
EOF
vault write auth/jwt-agents/role/agents - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "sub",
  "bound_audiences": ["shellsetu-agents"],
  "bound_claims_type": "glob",
  "bound_claims": { "token_use": "issuer_login", "sub": "wag:*", "principal": "agent-*" },
  "claim_mappings": { "principal": "principal" },
  "token_policies": ["ssh-agents"],
  "token_ttl": "60s",
  "token_max_ttl": "60s"
}
EOF
ACCESSOR=$(vault read -field=accessor sys/auth/jwt-agents)
vault write ssh-agents/roles/agents - <<EOF
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users_template": true,
  "allowed_users": "{{identity.entity.aliases.$ACCESSOR.metadata.principal}}",
  "allow_user_key_ids": true,
  "default_extensions": { "permit-pty": "" },
  "ttl": "10m",
  "max_ttl": "10m"
}
EOF
vault read -field=public_key ssh-agents/config/ca    # the agents' CA, for the servers' TrustedUserCAKeys
```

and sets `WAG_ISSUER_AUDIENCE=shellsetu-agents`, `WAG_VAULT_JWT_MOUNT=jwt-agents`, `WAG_VAULT_JWT_ROLE=agents` and
`WAG_VAULT_SSH_SIGN_PATH=ssh-agents/sign/agents`. OpenBao takes the same commands with `bao` in place of `vault`.

`WAG_ISSUER_AUDIENCE` is an audience of its own: never a resource in `WAG_CONFIG`, the relay's address or the
sign-in's client or audience (the relay refuses those). The role takes only tokens with `token_use` `issuer_login`,
which the agents' access tokens, signed by the same key, never carry: neither an access token nor a person's token
logs in on it. It signs only the principal the login token names (`allowed_users` from its `principal` claim), each
starting `agent-` here (`bound_claims`: name the agents' principals so, or change the pattern), with the agent's name
`wag:<name>` as the key ID, so that sshd's log names the agent.

#### The agents' provisioner in step-ca

An OIDC provisioner of its own, whose client ID is `WAG_ISSUER_AUDIENCE` and whose configuration endpoint is the
relay's, with an SSH template that takes only the relay's login tokens and signs the one principal they name:

```sh
cat > agents-ssh.tpl <<'EOF'
{{- if or (ne .Token.token_use "issuer_login") (not (hasPrefix "wag:" .Token.sub)) (not (hasPrefix "agent-" .Token.principal)) }}
  {{- fail "only the relay's login tokens for its agents" }}
{{- end }}
{ "type": {{ toJson .Type }}, "keyId": {{ toJson .Token.sub }}, "principals": [ {{ toJson .Token.principal }} ],
  "extensions": { "permit-pty": "" } }
EOF
step ca provisioner add agents --type OIDC --client-id shellsetu-agents --client-secret unused \
  --configuration-endpoint "https://ssh.example.com/.well-known/openid-configuration" \
  --ssh-template agents-ssh.tpl --ssh-user-default-dur 10m --ssh-user-max-dur 10m
```

then restarts step-ca and sets `WAG_ISSUER_AUDIENCE=shellsetu-agents`. A provisioner on the people's step-ca signs
with the people's SSH CA: ideally the agents have a step-ca, and so a CA, of their own.

The relay's check that an agent's `principal` is no person's sees only what its own settings fix
(`LOCAL_CA_PRINCIPALS`, `VAULT_SSH_PRINCIPALS`, `STEP_CA_PRINCIPALS`, and with `LOCAL_CA_USER_PRINCIPAL` the
people's names). What the people's Vault role or step-ca provisioner grant from a person's own token (an
`allowed_users` template, a template that takes a claim) is theirs to decide: keep the agents' principals out of
the people's reach there too, for example by a prefix such as `agent-` that no person's name has and the people's
role does not allow, and a CA of the agents' own.

#### The remote MCP service

Agents on a platform reach SSH through a remote MCP server: `shellsetu mcp serve --http`, from the same `shellsetu`
binary as the command-line client. It is a service of its own, never part of the relay, which stays a carrier of
encrypted SSH. It offers the same four tools as `shellsetu mcp`, with the same limits, over MCP's streamable HTTP, to
the relay's own agents only (and, with ID-JAG, to people via a client: [ID-JAG and the remote MCP
service](#id-jag-and-the-remote-mcp-service)):

```sh
shellsetu mcp serve --http 0.0.0.0:443 --relay https://ssh.example.com \
  --resource https://mcp.example.com/mcp --tls-cert /tls/cert.pem --tls-key /tls/key.pem \
  --known-hosts /etc/shellsetu/known_hosts.json
```

| Flag | Environment | Default | What it does |
| --- | --- | --- | --- |
| `--http` | `SHELLSETU_MCP_LISTEN` | required | the address to listen on |
| `--relay` | `SHELLSETU_MCP_RELAY`, else `SHELLSETU_SERVER` | required | where the service reaches the relay (an internal address is fine; `ssh.example.com` is read as `https://ssh.example.com`) |
| `--resource` | `SHELLSETU_MCP_RESOURCE` | required | the service's canonical URL: https on the default port (both Claude platforms need it; http only on loopback, for development), lowercase host, no query, fragment or trailing slash, not under `/.well-known/`; MCP is served at its path. It must be in `WAG_RELAY_RESOURCES` and in the registrations' `resources` |
| `--authorization-server` | `SHELLSETU_MCP_AUTHORIZATION_SERVER` | the relay's origin | the relay's issuer identifier, `https://PUBLIC_HOST`; the relay's metadata must name it |
| `--gateway` | `SHELLSETU_MCP_GATEWAY` | off | take a wag-gateway's tokens, the relay being in gateway mode: `--authorization-server` is then the gateway's issuer identifier ([The remote MCP service with the gateway](#the-remote-mcp-service-with-the-gateway)) |
| `--name` | `SHELLSETU_MCP_NAME` | `ShellSetu` | `resource_name` in the metadata |
| `--tls-cert`, `--tls-key` | `SHELLSETU_MCP_TLS_CERT`, `SHELLSETU_MCP_TLS_KEY` | none | serve TLS with this certificate and key (PEM) |
| `--behind-tls` | `SHELLSETU_MCP_BEHIND_TLS` | `false` | a proxy in front terminates TLS: serve plain HTTP on a non-loopback address. Without TLS or this, only loopback is served |
| `--max-sessions` | `SHELLSETU_MCP_MAX_SESSIONS` | `64` | MCP sessions at once, in all (429 over it) |
| `--max-sessions-per-agent` | `SHELLSETU_MCP_MAX_SESSIONS_PER_AGENT` | `4` | MCP sessions at once for one agent (429 over it) |
| `--max-concurrent-calls` | `SHELLSETU_MCP_MAX_CONCURRENT_CALLS` | `4` | tool calls in flight at once in one session (more are answered with an error) |
| `--max-body` | `SHELLSETU_MCP_MAX_BODY` | `8388608` | the largest request body, in bytes |
| `--idle-timeout` | `SHELLSETU_MCP_IDLE_TIMEOUT` | `10m` | close a session without requests for this long |
| `--session-timeout` | `SHELLSETU_MCP_SESSION_TIMEOUT` | `1h` | close any session this old |
| `--read-only` | `SHELLSETU_MCP_READ_ONLY` | `false` | refuse `write_file`, and `run_command` but for a few read-only commands (as `shellsetu mcp --read-only`) |
| `--known-hosts` | `SHELLSETU_MCP_KNOWN_HOSTS` | none | a known hosts file of shellsetu's whose host keys are trusted; read once, never written. A file that is not there is refused at startup ([A worked example](#a-worked-example) shows how to make one) |
| `--accept-new-host-keys` | `SHELLSETU_MCP_ACCEPT_NEW_HOST_KEYS` | `false` | trust a server's host key the first time an agent meets it (in memory only) |

A flag given wins over its environment variable.

- **Its metadata** (RFC 9728) is at `/.well-known/oauth-protected-resource` with the resource's path after it
  (`/.well-known/oauth-protected-resource/mcp`; the bare path only for a resource without one, §3.3): `resource`,
  `authorization_servers` (the relay), `bearer_methods_supported` (`header`) and `resource_name`.
- **Each request** carries the relay's access token as `Authorization: Bearer` (one in the address is refused, 400
  with `error="invalid_request"`). The service checks it against the relay's key set: ES256, type `at+jwt`, issued
  by the relay, this resource as its only audience, within its time, and one of the relay's agents (`sub`
  `wag:<name>`, its `agent` and its registration). Otherwise it answers 401 with `WWW-Authenticate: Bearer
  resource_metadata="<the metadata's address>"`, and `error="invalid_token"` when a token was given, which is how an
  MCP client finds the relay.
- **The relay's keys** are fetched from the relay (one fetch at a time), again for a key the service does not hold (at
  most every 30 s), and when they are 10 minutes old, so that a key the relay dropped stops being trusted. While the
  relay cannot be read, keys already held keep working until they are 10 minutes old, never longer (with or without
  `--gateway`); then, and for a token of a key not held, the service answers 503 with `Retry-After` (not 401: the
  token may well be good), for 5 s before the relay is asked again.
- **Toward the relay** the service presents the same access token on the agent API, which checks it again with the
  agent's mapping. This departs from the letter of MCP's rule that a server uses a separate token of its own toward
  what it calls (no token passthrough), and it is still safe here: the relay is the token's issuer and the agent
  API's authorization server, it checks the token and the agent's mapping again on every use, and the token lives
  minutes. A stolen token can do what the service can do for that agent, at the relay directly, until it expires: it
  bypasses the service's `--read-only` and limits, never the agent's mapping, the agent policy or the relay's limits.
  RFC 8693 token exchange at the relay is the planned follow-up ([Security model](how-it-works/security-model.md)).
- **Sessions.** Each MCP session belongs to the agent whose token opened it; a token of another agent cannot use it
  (403). Per session the service makes a key in memory, has the relay sign it for the agent, and gets a ticket per
  connection, exactly as the command-line client does; it logs in as the certificate's one principal. Keys,
  certificates and tokens are never written or logged.
- **Host keys.** Use `--known-hosts` in production: a known hosts file of shellsetu's (`shellsetu ssh` keeps one per
  relay under its configuration directory, `known_hosts/<hash>.json`). With `--accept-new-host-keys` a server's key is
  also trusted the first time an agent's session meets it, in memory only and for that agent only: trust on first
  use, so a connection that is intercepted the first time is trusted from then on, until the service restarts. Each
  agent's store is kept that long and is bounded: an agent reaches only its mapping's servers.
- **Requests.** A JSON-RPC batch is refused (400): MCP has had none since 2025-06-18. The service answers only for its
  resource's host, letter case and the default port aside (421 otherwise): a proxy in front must pass `Host` on.
- **Logs.** JSON lines on standard error: one per tool call (`mcp tool call`: agent, tool, server, outcome, duration;
  never what a call carried or returned), and the lines in [LOGS.md](LOGS.md#the-remote-mcp-service).

**Deploying it** (for whoever runs the platform's containers; the image and manifests are theirs): one more service,
separate from the relay, running the `shellsetu` binary (from a [GitHub release](https://github.com/cb-sigma/shellsetu/releases)
after 0.1.0, which predates `mcp serve`; until then `go install github.com/cb-sigma/shellsetu/cmd/shellsetu@main` or
`make cli`) with `mcp serve` and the settings above as environment variables. It needs:

- inbound HTTPS from the agents' platform at the resource's host, on the default port (its own TLS, or a proxy's with
  `--behind-tls` that passes `Host` on);
- outbound HTTPS to the relay: its API, its `/.well-known/` routes, and the WebSocket the SSH sessions go through;
- no volume and no secret beyond the TLS key (it writes nothing; `--known-hosts`, if used, is a read-only file);
  tokens arrive with each request;
- one replica, or a load balancer that keeps a session on one replica (by the `Mcp-Session-Id` header): sessions
  live in memory.

#### Claude Managed Agents

What follows is from Anthropic's public documentation:
[Workload authorization grants](https://platform.claude.com/docs/en/managed-agents/workload-authorization-grants) and
[Accept workload authorization grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants).
WAG there is a beta available by request.

1. **In your Anthropic organization**, add a credential of type `wag` to a vault, with `mcp_server_url` the MCP
   service's resource (`https://mcp.example.com/mcp`) and, if you use them, `scope`. The answer names your
   organization's issuer, `https://identity.anthropic.com/issuers/iss_…`; it is the same for all your `wag`
   credentials. Reference the vault when you start a session, and declare the MCP server on the agent.
2. **In `WAG_CONFIG`**, add a registration with that issuer, `"discovery": "openid"` (its keys are found through
   `/.well-known/openid-configuration` under the issuer), the tenant pin `{"claim": "tenant", "value": "iss_…"}` (the
   ID at the end of the issuer), and a policy that names your workspace or agents and lists the resource. Map each
   agent by its `agent_id` (`agent_…`), and its `workspace` (`wrkspc_…`) if you want both to hold.
3. **On the relay**, put the resource in `WAG_RELAY_RESOURCES`.

Anthropic finds the relay through the MCP service's metadata (it uses the first authorization server listed), sends
the grant with `resource` set to the service's resource and `aud` the relay's issuer, and uses the access token until
it nears expiry or the service answers 401. Grants live at most 45 seconds and carry `iss`, `sub`
(`wimse://identity.anthropic.com/issuers/iss_…/agent/agent_…`), `tenant`, `workspace`, `agent_id`, `platform`
`managed_agents`, and optionally `nickname`, `scope` and `aud_tenant`. A refused grant shows in the session as
`mcp_authentication_failed_error`; a token endpoint that cannot be reached as `mcp_connection_failed_error`.

#### Claude Tag

What follows is from Anthropic's public documentation:
[Connect an authorization server](https://claude.com/docs/claude-tag/admins/federated-access/authorization-server),
[Identity token reference](https://claude.com/docs/claude-tag/admins/federated-access/token-reference) and
[Connect a service that isn't in the list](https://claude.com/docs/claude-tag/admins/connections/custom). Claude Tag's
identity tokens come from one issuer shared by every Claude Tag organization, `https://identity.anthropic.com/agents`
(keys at `https://identity.anthropic.com/agents/jwks.json`), live 10 minutes, and name your organization in `tenant`
(`org_…`) and the agent, one per Slack channel, in `agent_id` (`cagt_…`) and `sub`
(`wimse://identity.anthropic.com/org/org_…/agent/cagt_…`).

1. **In `WAG_CONFIG`**, add a registration with `"profile": "claude_tag"` and the tenant pin
   `{"claim": "tenant", "value": "org_…"}` (the console's **Tenant ID for tokens**); the profile sets the issuer,
   keys, lifetime and the subject check itself. Its policy lists the resource; map each agent by its `agent_id`, which
   the console does not show: it is in the relay's `WAG refused` line (`reason=agent_not_mapped`, with `agent_id`,
   `sub`, `workspace` and `tenant`) the first time the agent calls, or in the token Anthropic's documentation shows
   how to decode. An agent belongs to one Slack channel: deleting and recreating the channel makes a new agent with a
   new ID, which you map again.
2. **On the relay**, put the resource in `WAG_RELAY_RESOURCES`.
3. **In the Claude Tag admin settings** (Federated agent access, **Authorization servers**), connect the relay:
   **Token endpoint** `https://ssh.example.com/api/v1/oauth/token`, **Issuer URL** `https://ssh.example.com` (the
   relay's issuer, on the token endpoint's host: the token's audience), **Resource** the MCP service's resource
   (required: the relay refuses a grant without one), and **Allowed API hosts** the MCP service's host
   (`mcp.example.com`). Confirm the subject check: the tenant pin and the profile are it. The relay's access tokens
   last `WAG_TOKEN_LIFETIME` (5 to 15 minutes), which Claude Tag caches.
4. **Give Claude the MCP server** as Claude Tag documents for a custom MCP server: a plugin whose `.mcp.json` points
   at the resource, in the bundle where the connection applies.

Not verified against Claude Tag itself, and not stated in its public documentation: that an authorization-server
connection's token reaches a custom MCP server through the plugin (its pages pair a plugin with a credential for the
MCP server's host, and say the connection attaches its token to every request to its allowed hosts), and how Claude
Tag answers the MCP service's 401 and metadata. The relay side is tested with stand-ins for both platforms' tokens.

#### A worked example

From nothing to an agent running a command, with a relay at `https://ssh.example.com`, the MCP service at
`https://mcp.example.com/mcp`, an agent of Claude Managed Agents and one of Claude Tag. A test reads the settings and
the file below and loads them as the relay does (`internal/logcontract`); the end-to-end suite's `wag` group runs the
same steps against a relay, the service and a stand-in platform (`make e2e`).

On the relay host, make its keys (the CA key only for the relay's own CA):

```sh
openssl ecparam -name prime256v1 -genkey -noout -out /etc/shellsetu/relay-signing.pem
ssh-keygen -t ed25519 -N '' -C shellsetu-ca -f /etc/shellsetu/ca_key
chmod 600 /etc/shellsetu/relay-signing.pem /etc/shellsetu/ca_key
```

The relay's settings (sign-in and servers as you already have them; the agent and WAG lines are new):

```sh
PUBLIC_HOST=ssh.example.com
OIDC_ISSUER=https://login.example.com/tenant/v2.0
OIDC_CLIENT_ID=shellsetu
SSH_TARGETS=web-1=10.0.0.11,web-2=10.0.0.12,db-1=10.0.0.21
CERT_ISSUER=local
LOCAL_CA_KEY_FILE=/etc/shellsetu/ca_key
LOCAL_CA_PRINCIPALS=ops
AGENT_ACCESS=on
AGENT_TARGETS=web-*
WAG_ACCESS=on
WAG_CONFIG=/etc/shellsetu/wag.json
WAG_RELAY_RESOURCES=https://mcp.example.com/mcp
RELAY_SIGNING_KEY=file:/etc/shellsetu/relay-signing.pem
```

`/etc/shellsetu/wag.json`:

```json
{
  "registrations": [
    {
      "id": "managed-agents",
      "issuer": "https://identity.anthropic.com/issuers/iss_EXAMPLE",
      "discovery": "openid",
      "tenant": { "claim": "tenant", "value": "iss_EXAMPLE" },
      "policy": {
        "claims": { "workspace": ["wrkspc_EXAMPLE"] },
        "resources": ["https://mcp.example.com/mcp"]
      }
    },
    {
      "id": "claude-tag",
      "profile": "claude_tag",
      "tenant": { "claim": "tenant", "value": "org_EXAMPLE" },
      "policy": { "resources": ["https://mcp.example.com/mcp"] }
    }
  ],
  "agents": [
    {
      "name": "deploy",
      "registration": "managed-agents",
      "agent_id": "agent_EXAMPLE",
      "workspace": "wrkspc_EXAMPLE",
      "principal": "agent-deploy",
      "targets": ["web-*"]
    },
    {
      "name": "oncall",
      "registration": "claude-tag",
      "agent_id": "cagt_EXAMPLE",
      "principal": "agent-oncall",
      "targets": ["web-1"]
    }
  ]
}
```

On each server the agents reach, trust the CA and create the agents' accounts (`agent-deploy`, `agent-oncall`), as
for people ([Prepare your servers](getting-started/prepare-your-servers.md)): `curl
https://ssh.example.com/api/v1/certificates/ca` prints the CA's public key for `TrustedUserCAKeys`.

The servers' host keys the MCP service trusts: as an administrator, open each server once with the command-line
client, check each new host key's fingerprint as it is shown, and accept it. The client keeps them in one file per
relay (kept even when the login itself is then refused), which the service reads:

```sh
export SHELLSETU_CONFIG_DIR=$(mktemp -d)
shellsetu login --server https://ssh.example.com
shellsetu ssh web-1 -- true
shellsetu ssh web-2 -- true
cp "$SHELLSETU_CONFIG_DIR"/known_hosts/*.json /etc/shellsetu/known_hosts.json   # then onto the MCP service's host
```

The MCP service, on its own host (on port 443, or behind a port mapping or proxy that serves it there: both
platforms call the resource on the default port):

```sh
shellsetu mcp serve --http 0.0.0.0:443 --relay https://ssh.example.com \
  --resource https://mcp.example.com/mcp --tls-cert /tls/fullchain.pem --tls-key /tls/key.pem \
  --known-hosts /etc/shellsetu/known_hosts.json
```

Then point the platform at `https://mcp.example.com/mcp` ([Claude Managed Agents](#claude-managed-agents),
[Claude Tag](#claude-tag)). What the platform does, by hand (`$GRANT` is a grant the platform signed):

```sh
curl -s https://ssh.example.com/api/v1/oauth/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  --data-urlencode "assertion=$GRANT" --data-urlencode resource=https://mcp.example.com/mcp
# {"access_token":"eyJ...","token_type":"Bearer","expires_in":300}
curl -s https://mcp.example.com/mcp -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}' -D -
# the answer's Mcp-Session-Id header names the session; send notifications/initialized, then:
curl -s https://mcp.example.com/mcp -H "Authorization: Bearer $ACCESS_TOKEN" -H "Mcp-Session-Id: $SESSION" \
  -H 'Mcp-Protocol-Version: 2025-06-18' -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_command","arguments":{"server":"web-1","command":"uptime"}}}'
```

The relay logs `WAG accepted` (with `agent_name=deploy`) and `certificate issued` (with `principal=agent-deploy`), the
service `mcp tool call` (`agent=wag:deploy`, `tool=run_command`, `outcome=ok`), and the server's sshd the login of
`agent-deploy` with the key ID `wag:deploy`.

#### Troubleshooting WAG

Every refusal names its reason in the relay's or the service's log; the agent sees only the code.

**At startup.** A warning ending `WAG access is off until it is fixed` names the setting to fix (sign-in,
`PUBLIC_HOST`, `AGENT_ACCESS`, `WAG_CONFIG`, `RELAY_SIGNING_KEY`, `RELAY_REPLICAS` without `WAG_REPLAY_REDIS_URL`,
`WAG_RELAY_RESOURCES`, `WAG_ISSUER_AUDIENCE`, `WAG_VAULT_*`, an agent entry). The log lines:

| Log line | What to do |
| --- | --- |
| `WAG access is on: agents may exchange a Workload Authorization Grant for an access token` | nothing: check the registrations and `relay_resources` it names |
| `agents' certificates are signed on an agents' path` | nothing: the issuer it names signs the agents' certificates |
| `WAG access is off: its authorization server cannot be built` | read its `cause`; usually `WAG_CONFIG` or the signing key |
| `the relay's signing key is ready` | nothing |
| `the relay's signing key cannot be read yet; WAG tokens wait for it` | check the key service's address and the relay's permission on the key; tokens are refused with `temporarily_unavailable` meanwhile |
| `the relay's signing key is not a P-256 (ES256) key; WAG tokens are refused until it is` | use a P-256 key |
| `WAG accepted` | nothing: a token was issued for the agent it names |
| `WAG refused` | its `reason`, in the table below |
| `a WAG was accepted but no access token could be signed` | the signing key or key service failed; read `cause` |
| `remote MCP service serving` | nothing: check the resource and authorization server it names |
| `mcp tool call` | `outcome` `failed`: the tool's answer (the relay or the server refused; a timeout); `refused`: over `--max-concurrent-calls`; `error`: the call itself failed |
| `sign-in refused: the name is reserved for agents` | a person's token whose sign-in name reads as `wag:…` (403 `user_name_reserved`): someone tried to pass for an agent, or the user claim can hold such names; look into it |
| `mcp session refused` | over `--max-sessions` (`max_sessions`) or `--max-sessions-per-agent` (`max_sessions_per_agent`): close sessions or raise the limit |
| `the relay's keys cannot be read` | the service cannot read the relay's metadata or keys, or the metadata names another issuer than `--authorization-server`: check `--relay`, the network and `PUBLIC_HOST` |

**The token endpoint** answers OAuth errors (`error`, and `error_description` for the agent's platform); the
`WAG refused` line has the `reason` and who must act (`actor`):

| `error` | Status | Cause |
| --- | --- | --- |
| `invalid_request` | 400 | the request is malformed: method, content type, a missing or repeated parameter, an assertion that is too large |
| `unsupported_grant_type` | 400 | not the JWT bearer grant |
| `invalid_grant` | 400 | the grant was refused: the `reason` says why (below) |
| `invalid_target` | 400 | no `resource`, one given twice, one that is not an absolute https URI, or one the registration does not list |
| `invalid_scope` | 400 | a scope the policy does not allow |
| `temporarily_unavailable` | 503, or 429 | 503 with `Retry-After: 1`: an issuer's keys or the replay store cannot be reached, the signing key is not ready (the key set at `/.well-known/jwks.json` answers 503 with `Retry-After: 1` then too); 429 with `Retry-After`: over `WAG_TOKEN_REQUESTS_PER_MINUTE` |
| `server_error` | 500 | a fault of the relay's; read the log |
| `invalid_client`, `access_denied` | 401, 400 | ID-JAG only: see [Troubleshooting ID-JAG](#troubleshooting-id-jag) |

| `reason` | Cause and what to do |
| --- | --- |
| `malformed` | not a JWT: the platform sent something else |
| `typ_invalid` | the header's `typ` is not `oauth-wag+jwt` |
| `alg_not_allowed` | an algorithm the registration does not allow (ES256 only, never `none` or HMAC) |
| `crit_unsupported` | a `crit` header the relay does not know |
| `issuer_unknown` | no registration has this issuer: add one, or check the issuer URL exactly |
| `tenant_unknown` | the registration's tenant pin does not match: check `tenant.value` |
| `issuer_ambiguous` | several registrations could take this grant: make the issuers or tenants distinct |
| `key_not_found` | the issuer's keys hold no key with this `kid` (after a refetch) |
| `signature_invalid` | the signature does not verify |
| `claim_missing`, `claim_invalid` | a required claim is absent or wrong (`sub`, `jti`, times, the Claude Tag subject) |
| `aud_mismatch` | the grant's `aud` is neither `https://PUBLIC_HOST` nor the token endpoint: check `PUBLIC_HOST` and the platform's audience (Claude Tag's **Issuer URL**) |
| `aud_tenant_invalid` | an `aud_tenant` the registration does not list |
| `expired`, `not_yet_valid` | outside its time: check both clocks |
| `lifetime_exceeded` | the grant lives longer than the registration allows |
| `replay` | this grant (`jti`) was used before; with several relays, check `WAG_REPLAY_REDIS_URL` |
| `cnf_unsupported` | a proof-of-possession grant, which the relay does not take |
| `keys_unavailable` | the issuer's keys cannot be fetched now (503): check the relay's outbound network |
| `replay_unavailable` | the replay store cannot be reached (503): check Redis |
| `agent_not_allowed` | the registration's policy does not name this agent: widen the policy's subjects or claims |
| `scope_not_allowed` | a scope the policy does not list |
| `resource_missing`, `resource_not_allowed` | no resource, or one the policy does not list: add the MCP service's resource |
| `agent_not_mapped` | the grant is good but no entry of `agents` matches it, or several do: add or fix the entry (its `agent_id`, `subject`, `workspace`). The grant is not spent: once the entry is fixed, the same grant is taken until it expires |
| `request_invalid` | the request itself (see `invalid_request`) |
| `internal` | a fault of the relay's; read `cause` |

**The relay's agent API** (with the agent's access token):

| Status and `code` | Cause |
| --- | --- |
| 401 `sign_in_required` | the access token is not good here: expired, another relay's key, a resource not in `WAG_RELAY_RESOURCES` (or not its registration's), or an agent no longer mapped the same way |
| 403 `user_name_reserved` | a person whose sign-in name reads as `wag:…`, while WAG is on |
| 403 `agent_not_allowed` | something only a person may have (AI suggestions) |
| 403 `agent_target_not_allowed` | a server outside the agent's mapping or `AGENT_TARGETS`, or an `addr:` target |
| 403 `agent_access_policy_required` | an access service is configured: it states nothing about the relay's agents |
| 403 `agent_access_off` | `AGENT_ACCESS` is off |
| 403 `agent_certificates_off` | no agents' certificate path (for an agent of the agent app, while WAG's path is the only one) |
| 403 `agent_network_not_allowed` | an address outside `AGENT_ALLOWED_NETWORKS` |
| 429 `agent_limit` | the agent's sessions, tickets or certificates per minute |

**The MCP service:**

| Status | Cause |
| --- | --- |
| 400 | a token in the address (`error="invalid_request"`), a JSON-RPC batch, or a request MCP does not allow |
| 401 | no token (with `resource_metadata`), or one the service does not take (`error="invalid_token"`): another resource, issuer or key, expired, neither an agent's nor a person's via a client |
| 403 | another agent's token in a session |
| 404 | an MCP session that ended (idle or session timeout): the client starts a new one |
| 421 | a `Host` that is not the resource's: a proxy in front must pass it on |
| 429 | over `--max-sessions` or `--max-sessions-per-agent`, with `Retry-After` |
| 503 | the relay's keys cannot be read and the token's key is not held, or the keys held are 10 minutes old, with `Retry-After: 5`: the service asks the relay again 5 s later at the earliest, so an earlier retry would only meet the same 503 |

### Agents acting for a person (ID-JAG)

An Identity Assertion JWT Authorization Grant (ID-JAG, an OAuth working group draft; the profile Enterprise-Managed
Authorization for MCP builds on) lets an AI client act **for a person of yours**, with that person's servers and
nobody else's: your identity provider signs, for a client it knows, a short assertion that names the person, and the
client exchanges it at the relay's token endpoint for an access token for that person via that client.

#### WAG or ID-JAG

| | WAG | ID-JAG |
| --- | --- | --- |
| Who acts | the platform's agent, an identity of its own (`wag:<name>`) | a person of yours, through a client (`user=ada via_client=…`) |
| Who signs the grant | the agent's platform (`WAG_CONFIG`) | your identity provider (`IDJAG_CONFIG`) |
| Client authentication | none: the grant is the platform's word | always: `private_key_jwt` or `client_secret_basic` |
| What it reaches | the agent's mapping, within `AGENT_TARGETS` | the person's own servers (the access service is asked about the person), within `AGENT_TARGETS` |
| Limits | the agent's own | the person's agent limits (`AGENT_*`) |
| Certificate | the agent's one principal, on the agents' path | the person policy's principals, on a path of its own, never the agents' |

Both use the same token endpoint, keys, resources and limits; the grant's `typ` alone decides which path takes it,
never a fallback: `oauth-wag+jwt` is a WAG, `oauth-id-jag+jwt` an ID-JAG, anything else `invalid_grant`. With
ID-JAG on, the relay's metadata advertises both profiles and the client authentication methods.

#### Turn ID-JAG on at the relay

ID-JAG needs WAG on (it shares its token endpoint, signing key and `WAG_RELAY_RESOURCES`), and so sign-in. Its
settings are one file, `IDJAG_CONFIG`, a regular file its owner (and group) only may read, since it holds the
clients' secret hashes:

```json
{
  "verifier": { "issuer": "https://ssh.example.com", "resources": ["https://mcp.example.com/mcp"] },
  "registrations": [
    { "id": "corp", "issuer": "https://login.example.com", "jwks_uri": "https://login.example.com/keys", "policy": {} }
  ],
  "clients": [
    { "client_id": "claude-desktop", "auth": "private_key_jwt", "jwks_uri": "https://client.example.com/jwks.json" },
    { "client_id": "ops-bot", "auth": "client_secret_basic", "secret_hash": "$argon2id$v=19$m=19456,t=2,p=1$..." }
  ],
  "links": [
    { "registration": "corp", "sub": "00u1ada", "user": "ada@example.com" }
  ]
}
```

- **`verifier`**: oauth-wag's ID-JAG verifier. Its `issuer` is the relay's (`https://PUBLIC_HOST`) and its
  `resources` are the resources access tokens may be for, each in `WAG_RELAY_RESOURCES`. `allow_loopback` is for a
  development relay on loopback only. `single_use` may be left out or be `true`, never `false`: every ID-JAG is
  taken once (its `jti`), so that a captured one cannot be replayed until it expires.
- **`registrations`**: your identity providers, in oauth-wag's shape: issuer, keys, tenant (`multi_tenant` with the
  tenants allowed), `trust_email`, policy.
- **`clients`**: the clients that may present an ID-JAG, each by a `client_id` that is not a URL. Prefer
  `private_key_jwt` (`jwks` or an https `jwks_uri`): no shared secret, and each assertion is single use, for the
  relay's issuer identifier as its only audience, and lives a minute or so. `client_secret_basic` takes the secret in
  `Authorization: Basic` only (never in the form: `client_secret_post` is refused), the client ID and secret each
  form-urlencoded as RFC 6749 says (a secret from `openssl rand -base64` has `+`, `/` and `=` to encode: `curl -u`
  does not, so prefer a hex secret, `openssl rand -hex 32`, or encode it); the file holds its Argon2id hash,
  which `shellsetu hash-secret` makes from standard input (it refuses a secret under 32 characters):
  `openssl rand -hex 32 | tee client-secret.txt | shellsetu hash-secret`. A hash of your own making is taken
  within bounds only: memory 19 MiB (`m=19456`) to 64 MiB (`m=65536`), 2 to 4 passes (`t`), 1 to 4 lanes (`p`).
  Give every client the same parameters (`shellsetu hash-secret`'s): a secret for an unknown client is checked all
  the same, against the costliest configured parameters, so that the time taken does not tell which clients exist,
  and that holds only when no known client is cheaper. The relay checks at most as many secrets at once as Go may run
  threads (`GOMAXPROCS`, which follows a container's CPU quota), and never more than 4, so at most 256 MiB; a request
  beyond that is refused at once with 503 `temporarily_unavailable` (`client_auth_busy`) and `Retry-After: 1`, never
  queued, and the client tries again. For `private_key_jwt`, what is left to see: a client the file does not list is
  refused sooner than a known one whose assertion fails, and a known client whose `jwks_uri` cannot be fetched is
  answered 503; both answers otherwise say the same. Inline `jwks` avoid the second.
- **`cimd`** (optional): oauth-wag's Client ID Metadata Document settings, to take clients identified by an https URL
  whose metadata names their keys. Only `private_key_jwt` (`auth_methods` exactly `["private_key_jwt"]`): a client
  that authenticates as `none` is never taken.
- **`links`**: which of the provider's users is which person of yours: by `sub` (and `tenant`, for a multi-tenant
  registration: required there), or by email only with `by_email` and `email`, for a registration with
  `trust_email`, and a verified email in the assertion. Emails are plain ASCII and compared exactly, ignoring the
  case of ASCII letters only: no Unicode lookalike (the Kelvin sign for K) matches, and an assertion's email that is
  not plain ASCII links nobody. `user` is the person's sign-in name at the relay, never one that reads as `wag:…`
  (folded as the relay folds names). A sub link always wins over an email link, whatever their order in the file:
  when the provider's user matches a `sub` link and an email link to different people, the `sub` link's person it
  is (and a token issued by the email link stops working). A user with no link is refused (`user_unknown`).

Set `IDJAG_CONFIG=/etc/shellsetu/idjag.json`. Anything that cannot be used leaves ID-JAG off with a startup warning
ending `ID-JAG is off until it is fixed (WAG is not affected)`; WAG works on, and nothing ever widens.

The token request is the JWT bearer grant with the ID-JAG as `assertion`, the resource, and the client's
authentication:

```sh
curl -u "ops-bot:$(cat client-secret.txt)" https://ssh.example.com/api/v1/oauth/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer -d assertion="$ID_JAG" \
  -d resource=https://mcp.example.com/mcp
```

The access token is the relay's (`typ` `at+jwt`), for that one resource, with `sub` the linked person, `act`
`{"sub": "<client_id>"}` and an `idjag` claim naming the grant's registration, issuer, tenant, subject and client. It
lives `WAG_TOKEN_LIFETIME` at most, and never longer than the grant has left. Its `scope` is the grant's, for the
record: it grants nothing beyond what the person may do via the client anyway (a grant with no time left is refused,
`expired`); there is no refresh token. A failed client authentication is 401 `invalid_client` with one description
whatever the cause, `client authentication failed` (an unknown client, a wrong secret or assertion, the wrong method:
the `ID-JAG refused` log line has the reason and detail), with `WWW-Authenticate: Basic realm="shellsetu"` when Basic
was tried.

#### What a person via a client may do

The relay takes the access token on the agent API as **the person, via the client**, and checks the client and the
person's link in `IDJAG_CONFIG` again on every use (remove either and the token stops working at once):

- the person's own servers: the access service, where there is one, is asked about the person, as an agent's
  session (`AGENT_TARGETS` and `AGENT_REQUIRE_ACCESS_POLICY` apply), and the agent limits are the person's: one set
  of limits per linked person, shared by all of their clients (and the agent app);
- logs, events and tickets name both: `user=ada@example.com via_client=ops-bot`, the events' `viaClient`;
- refused (403 `via_client_not_allowed`): personal connections, the AI suggestions, and anything where the mesh must
  check the person's device, which a client is not. The keychain and the command-line sign-in never take the relay's
  access tokens at all.

#### Certificates for people via clients

A person via a client's certificate is signed by the person policy on a path of its own, never the agents' and never
with the person's own token (the relay does not have it). Its key ID names the client too (`ada@example.com
client=ops-bot`), so that sshd's log shows both:

- **The relay's own CA**: the person policy itself (`LOCAL_CA_PRINCIPALS`, the user principal), with the link as the
  person's verified name; a policy with `LOCAL_CA_REQUIRED_CLAIM` refuses, since the relay has no sign-in token to
  read the claim from.
- **Vault or OpenBao**: the relay logs in with a token of its own (signed by `RELAY_SIGNING_KEY`, valid for a minute,
  for `IDJAG_ISSUER_AUDIENCE`, with `sub` the person, `act` `{"sub": "<client_id>"}`, `token_use`
  `person_via_client_login` and `principals` the person policy's `VAULT_SSH_PRINCIPALS`, comma-separated) on a JWT
  mount and role for people via clients (`IDJAG_VAULT_JWT_MOUNT`, `IDJAG_VAULT_JWT_ROLE`), and signs on an SSH role of
  their own (`IDJAG_VAULT_SSH_SIGN_PATH`): none of them the people's or the agents'. The recipe below.
- **step-ca**: the same login token (with `STEP_CA_PRINCIPALS`) on an OIDC provisioner of its own. The recipe below.

Without `VAULT_SSH_PRINCIPALS` (or `STEP_CA_PRINCIPALS`) there is nothing to name, and people via clients get no
certificate (a startup warning). `IDJAG_ISSUER_AUDIENCE` is an audience of its own: never `WAG_ISSUER_AUDIENCE`, a
resource, the relay's address, or the sign-in's client or audience. Both recipes are tested as written against the
real Vault, OpenBao and step-ca (`make test-wag-issuers`), each binding alone removed included.

#### The role for people via clients in Vault or OpenBao

```sh
vault auth enable -path=jwt-clients jwt
vault write auth/jwt-clients/config bound_issuer="https://ssh.example.com" \
  jwks_url="https://ssh.example.com/.well-known/jwks.json"
vault secrets enable -path=ssh-clients ssh
vault write ssh-clients/config/ca generate_signing_key=true
vault policy write ssh-clients - <<'EOF'
path "ssh-clients/sign/people" { capabilities = ["update"] }
EOF
vault write auth/jwt-clients/role/people - <<'EOF'
{
  "role_type": "jwt",
  "user_claim": "sub",
  "bound_audiences": ["shellsetu-people-via-clients"],
  "bound_claims_type": "glob",
  "bound_claims": { "token_use": "person_via_client_login", "/act/sub": "*" },
  "claim_mappings": { "/act/sub": "client" },
  "token_policies": ["ssh-clients"],
  "token_ttl": "60s",
  "token_max_ttl": "60s"
}
EOF
vault write ssh-clients/roles/people - <<'EOF'
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users": "ops,deploy",
  "allow_user_key_ids": true,
  "default_extensions": { "permit-pty": "" },
  "ttl": "5m",
  "max_ttl": "5m"
}
EOF
vault read -field=public_key ssh-clients/config/ca    # for the servers' TrustedUserCAKeys
```

and sets `IDJAG_ISSUER_AUDIENCE=shellsetu-people-via-clients`, `IDJAG_VAULT_JWT_MOUNT=jwt-clients`,
`IDJAG_VAULT_JWT_ROLE=people` and `IDJAG_VAULT_SSH_SIGN_PATH=ssh-clients/sign/people`. OpenBao takes the same
commands with `bao`. The role takes only the relay's tokens for people via clients (`token_use`, `act` and the
audience: the agents' login tokens and the access tokens have neither), and its SSH role signs only the person
policy's principals: list `VAULT_SSH_PRINCIPALS`'s in `allowed_users` (`ops,deploy` here). The login token names them
too (`principals`), for the log; OpenBao does not render a list from a claim, so the role lists them itself. The
certificate lives as long as the SSH role's `ttl` says (the login token's minute does not bound it): keep it at or
below `WAG_TOKEN_LIFETIME` for this role (`5m` here, the default; step-ca's `--ssh-user-max-dur` likewise). The relay's own CA
bounds it by the access token itself.

#### The provisioner for people via clients in step-ca

```sh
cat > clients-ssh.tpl <<'EOF'
{{- if or (ne .Token.token_use "person_via_client_login") (not .Token.act) }}
  {{- fail "only the relay's login tokens for people via clients" }}
{{- end }}
{{- if not .Token.act.sub }}{{ fail "no client acts" }}{{ end }}
{ "type": {{ toJson .Type }}, "keyId": {{ toJson (print .Token.sub " client=" .Token.act.sub) }},
  "principals": {{ toJson (splitList "," .Token.principals) }}, "extensions": { "permit-pty": "" } }
EOF
step ca provisioner add people-via-clients --type OIDC --client-id shellsetu-people-via-clients --client-secret unused \
  --configuration-endpoint "https://ssh.example.com/.well-known/openid-configuration" \
  --ssh-template clients-ssh.tpl --ssh-user-default-dur 5m --ssh-user-max-dur 5m
```

then restarts step-ca and sets `IDJAG_ISSUER_AUDIENCE=shellsetu-people-via-clients`.

#### ID-JAG and the remote MCP service

The remote MCP service ([The remote MCP service](#the-remote-mcp-service)) takes a person via a client's access token
too (a `sub` that is not `wag:…`, with `act`): its sessions are the person's through that client
(`--max-sessions-per-agent` counts each person and client), and its log lines name `user` and `via_client`. The
resource must be in the verifier's `resources` and in `WAG_RELAY_RESOURCES`.

Enterprise-Managed Authorization for MCP shows the token request without client authentication; the relay requires
it all the same (`client_auth_required`), so that a leaked ID-JAG is of no use to anyone but its client.

#### Troubleshooting ID-JAG

**At startup.** A warning ending `ID-JAG is off until it is fixed (WAG is not affected)` names what to fix: WAG off,
`IDJAG_CONFIG` (its mode, shape, verifier, a registration, client or link), `IDJAG_ISSUER_AUDIENCE` or
`IDJAG_VAULT_*`.

| Log line | What to do |
| --- | --- |
| `ID-JAG is on: clients may exchange an identity assertion for an access token for its person` | nothing: check the registrations, resources, clients and links it counts |
| `ID-JAG is off: it cannot be built (WAG is not affected)` | read its `cause` |
| `ID-JAG accepted` | nothing: a token was issued for the person and client it names |
| `ID-JAG refused` | its `reason`, in the table below |
| `certificates of people acting through a client are signed on a path of their own` | nothing |
| `certificates of people acting through a client are off: the person policy names no principals` | set the `setting` it names, or leave people via clients without certificates |

**The token endpoint** answers as for WAG, and besides: `invalid_client` (401) for a client that is not
authenticated, and `access_denied` (400) for a grant the registration's policy does not allow. The reasons of the
WAG table apply too (`typ_invalid` is then a `typ` other than `oauth-id-jag+jwt`; `agent_not_allowed` a person the
policy does not name). Those of ID-JAG:

| `reason` | Cause and what to do |
| --- | --- |
| `idjag_off` | an ID-JAG while `IDJAG_CONFIG` is not in use: see the startup warning |
| `client_auth_required` | no client authentication: send Basic or a client assertion |
| `client_auth_method` | a secret in the form (`client_secret_post`), two methods at once, an `Authorization` that is not Basic, or Basic for a `private_key_jwt` client |
| `client_unknown` | a client `IDJAG_CONFIG` does not list (for a URL: no `cimd` settings) |
| `client_secret_invalid` | the wrong secret |
| `client_auth_busy` | 503 `temporarily_unavailable` with `Retry-After: 1`: as many client secrets as the relay checks at once (`GOMAXPROCS`, at most 4) are being checked; the client tries again a second later |
| `client_mismatch` | the authenticated client is not the grant's `client_id` |
| `client_not_allowed` | the registration's policy does not allow this client |
| `actor_token_unsupported`, `dpop_unsupported` | an `actor_token` or a DPoP proof, which the relay does not take |
| `resource_mismatch` | the resource asked for is not the grant's |
| `resource_not_relays` | a resource the verifier does not list, or none at all with several in the grant |
| `user_unknown` | no link makes the grant's user a person of yours: add a link (an email link matches only the same plain-ASCII address) |
| `client_id_invalid`, `client_host_not_allowed`, `client_id_confusable` | a CIMD client ID that is not a usable https URL, on a host the `cimd` settings do not allow, or one that reads as another |
| `client_metadata_unavailable`, `client_metadata_invalid`, `client_id_mismatch` | a CIMD client's metadata cannot be fetched, is not valid, or names another client |
| `client_auth_method_unsupported`, `client_grant_types_unsupported`, `client_auth_unexpected` | a CIMD client whose metadata does not allow `private_key_jwt` or the JWT bearer grant, or that sent what it did not declare |
| `client_assertion_invalid` | the client assertion does not verify: its key, `iss` and `sub` (the client), `aud` (the relay's issuer identifier, alone), times |
| `client_assertion_replay` | the client assertion was used before: make a fresh one each time |

**The relay's agent API** answers a person via a client as an agent (the table above), and besides:

| Status and `code` | Cause |
| --- | --- |
| 401 `sign_in_required` | the access token is not good: expired, or its client or link is no longer in `IDJAG_CONFIG` |
| 403 `via_client_not_allowed` | a personal connection, the AI suggestions, or a mesh that checks the person's device |
| 403 `client_certificates_off` | no certificate path for people via clients (see above) |

### WAG through wag-gateway

[wag-gateway](https://cb-sigma.github.io/wag-gateway/) is an authorization server of its own for WAG and ID-JAG,
serving many resources. With it, the relay stops being an authorization server: it takes the access tokens the
gateway issues, for the resources that front the relay, and maps them to its own agents and people. This is **gateway
mode** (`WAG_ACCESS=gateway`), checked against wag-gateway v0.3.0. It is exclusive: the relay's own token endpoint,
`WAG_CONFIG`, `IDJAG_CONFIG` and `RELAY_SIGNING_KEY` are never on beside it.

#### How gateway mode fits together

```mermaid
flowchart LR
  platform["Agent platform or client"] -- "grant or ID-JAG" --> gateway["wag-gateway<br/>(authorization server)"]
  gateway -- "access token (its jwt backend)" --> platform
  platform -- "MCP + token" --> mcp["shellsetu mcp serve --http --gateway"]
  mcp -- "same token" --> relay["Relay (gateway mode)"]
  relay -- "keys (WAG_GATEWAY_JWKS_URL)" --> gateway
  relay -- "certificate" --> ca["Your CA, or the gateway's /ssh/sign"]
```

The platform asks the gateway for a token for the MCP service's resource, the MCP service checks it against the
gateway's keys and presents it to the relay, and the relay checks it again, maps it, and does what it does for its own
agents and for people via clients: the agent policy, the agents' certificate path, the person-via-client path.

#### Turn gateway mode on at the relay

```sh
WAG_ACCESS=gateway
AGENT_ACCESS=on
AGENT_TARGETS=web-*
WAG_GATEWAY_ISSUER=https://gateway.example.com
WAG_GATEWAY_JWKS_URL=https://gateway.example.com/jwks.json
WAG_GATEWAY_AUDIENCE=https://mcp.example.com/mcp
WAG_GATEWAY_CONFIG=/etc/shellsetu/gateway.json
```

Gateway mode needs sign-in, `PUBLIC_HOST` and agent access, as WAG does. `WAG_GATEWAY_ISSUER` and
`WAG_GATEWAY_JWKS_URL` are https only. The relay reads the key set when the first token arrives, again for a key ID it
does not hold (at most every 30 s, 5 s after a failure), and when its keys are 10 minutes old, one fetch at a time;
keys it holds keep working while the gateway cannot be reached, but never past those 10 minutes: then, until the key
set is read again, every gateway token is answered 503 `temporarily_unavailable` with `Retry-After: 1` (so that a
key the gateway dropped stops working, and the client keeps its token instead of fetching new ones). Fetches follow
no redirect and give up after 10 s. `WAG_GATEWAY_ISSUER` may be neither the relay's own issuer identifier nor
`OIDC_ISSUER`: the issuer is what tells a gateway token from any other. `WAG_GATEWAY_AUDIENCE` lists the resources whose tokens
the relay takes, comma-separated: the services that front it, such as the MCP service. `WAG_CONFIG`, `IDJAG_CONFIG` or
`RELAY_SIGNING_KEY` set beside it leave gateway mode off, with a warning ending `WAG through the gateway is off until
it is fixed`; the token endpoint's own settings (`WAG_TOKEN_LIFETIME`, `WAG_TOKEN_REQUESTS_PER_MINUTE`,
`WAG_REPLAY_REDIS_URL`, `WAG_RELAY_RESOURCES`) are warned about and do nothing. The relay has no token endpoint and no
authorization server metadata in this mode.

#### The gateway's side

The gateway issues the relay's tokens from its jwt backend, with `prefixed` subjects, under policies whose resources
include the MCP service's (and, for the gateway's signing, name an SSH backend with that resource as `ssh_resource`).
A sketch in wag-gateway's configuration (see its documentation for the rest):

```yaml
issuer: https://gateway.example.com
backends:
  - name: default
    type: jwt
    config: {subject: prefixed}         # the default; "original" subjects are refused by the relay
  - name: vault-ssh                     # only for WAG_GATEWAY_SSH_SIGN=on
    type: vault
    config: {address: https://vault.example.com:8200, mode: ssh, auth: {method: jwt, role: wag-gateway}, ssh: {mount: ssh, role: agents, max_ttl: 10m}}
issuers:
  - name: managed-agents                # the relay's agents' "registration"
    issuer: https://api.anthropic.com/v1/workload/issuers/iss_123
    keys: {discovery: true}
identity_providers:
  - name: corp
    issuer: https://login.example.com
    keys: {discovery: true}
    clients: [ops-bot]
clients:
  - client_id: ops-bot
    auth_method: client_secret_basic
    secret_file: /run/secrets/ops-bot
users:
  - name: ada                           # the relay's "people" entry's "user"
    links: [{identity_provider: corp, subject: 00u1ada}]
    ssh_principals: [ops]               # with the gateway signing: the bound of what it signs for ada
policies:
  - name: agents-shell
    issuer: managed-agents
    match: {agent_id: [agent_01abc]}
    resources: [https://mcp.example.com/mcp]
    backend: default
    token_ttl: 5m
    params: {ssh_backend: vault-ssh, ssh_resource: https://mcp.example.com/mcp, ssh_principals: agent-deploy}
  - name: people-shell
    identity_provider: corp
    match: {users: [ada], clients: [ops-bot]}
    resources: [https://mcp.example.com/mcp]
    backend: default
    token_ttl: 5m
    params: {ssh_backend: vault-ssh, ssh_resource: https://mcp.example.com/mcp}
```

The `params` naming `vault-ssh` are for `WAG_GATEWAY_SSH_SIGN=on` only; leave them out when the relay signs. With
them, an agent's `principal` in `WAG_GATEWAY_CONFIG` must be among the policy's `params.ssh_principals`, and a person's
`principals` among that user's `ssh_principals`: the relay asks the gateway for those (or the ones among them a
request names), and the gateway answers 403 for any it does not allow.

#### The gateway's agents and people

`WAG_GATEWAY_CONFIG` maps both, explicitly:

```json
{
  "agents": [
    { "name": "deploy", "registration": "managed-agents", "agent_id": "agent_01abc", "principal": "agent-deploy", "targets": ["web-*"] }
  ],
  "people": [
    { "user": "ada", "relay_user": "ada@example.com" }
  ]
}
```

- **`agents`** are entries as in `WAG_CONFIG` (name, registration, `agent_id` and/or `subject`, optional `workspace`
  and `tenant`, principal, targets), matched against the token's `wag` object: `registration` is the gateway's
  registration name, `subject` the agent's own `sub` there. An entry without `tenant` matches any tenant of its
  registration; pin one where the registration serves several. Two entries may differ by `tenant` alone (the same
  `agent_id` in two tenants is then two agents of the relay's), but an entry without `tenant` clashes with every entry
  of its registration that matches the same agent. Exactly one entry must match; the agent is then
  `wag:<name>` everywhere at the relay, held to its mapping and the agent policy, and nobody else is: a name that
  reads as `wag:…` is never a person's.
- **`people`** link a gateway user (the token's `sub`, which the gateway's own links made from the person's identity
  provider) to a person of the relay's, by their sign-in name, never one that reads as `wag:…`. Optionally
  `identity_provider` must be the token's. A gateway user without a link is refused.

Why an explicit link rather than taking the gateway's user name as it is: the gateway's names are its
administrator's, the relay's people are your identity provider's sign-in names, and the two need not agree; and a
gateway, compromised or misconfigured, must not be able to act for any person of the relay's it likes. The relay's
administrator decides here which of the relay's people a gateway may act for.

#### The gateway's tokens

The relay takes exactly the tokens wag-gateway's jwt backend issues (RFC 9068, `typ` `at+jwt`, ES256 or EdDSA, a
`kid` of the gateway's key set), for an audience in `WAG_GATEWAY_AUDIENCE`, within their time:

- **an agent's**: `sub` `<registration>:<agent sub>` (the backend's default `prefixed` subjects; `original` subjects
  are refused, since they may clash across registrations), `client_id` `wag:<registration>`, a `wag` object, no `act`;
- **a person's via a client**: `sub` the gateway's user, `act` `{"sub": "<client>"}`, `client_id` that client, an
  `idjag` object naming the same user and client.

Every claim must be one the relay knows: a token with another claim or member, both objects or neither, or members
that disagree, is refused, not guessed at. People signed in with Microsoft Entra ID (on-behalf-of, new in v0.3.0)
get tokens of the very same shape from the gateway's jwt backend, their `idjag` naming the Entra tenant
(`identity_provider`, `iss`, `tenant`, `sub` the object ID): they are taken as people via a client too, linked the
same way. The tokens of the gateway's `entra` backend are Entra's own, never the gateway's, and are refused.

A person via a client is held exactly as with ID-JAG ([What a person via a client may
do](#what-a-person-via-a-client-may-do)): their own servers within `AGENT_TARGETS`, their agent limits, no personal
connections, AI suggestions or mesh device checks, the client in every log line.

#### Certificates in gateway mode

Two ways, chosen per relay:

- **The relay's paths**, as without the gateway: the agents' path ([Agents' certificates](#agents-certificates)) and
  the path for people via clients ([Certificates for people via clients](#certificates-for-people-via-clients)), with
  the same settings (`WAG_ISSUER_AUDIENCE`, `WAG_VAULT_*`, `IDJAG_ISSUER_AUDIENCE`, `IDJAG_VAULT_*`) and the same
  recipes. The relay's own CA needs nothing more. With Vault, OpenBao or step-ca the relay logs in with its one-minute
  login tokens, which need a key: `WAG_GATEWAY_LOGIN_KEY` (as `RELAY_SIGNING_KEY` is read: `file:`, `awskms:`,
  `gcpkms:`, `azurekv:`). It signs those tokens only, never an access token (the relay takes none of its own in this
  mode), and is published at `/.well-known/jwks.json` as before; without one, the relay serves no key set or discovery
  document at all. Without it those paths are off, with a warning. Each path needs its own settings only when it is
  used: an agents-only `WAG_GATEWAY_CONFIG` needs no `IDJAG_*`, a people-only one no `WAG_ISSUER_AUDIENCE` or
  `WAG_VAULT_*`. It must
  be a key of its own: at every fetch of the gateway's key set the relay checks that the gateway does not publish it
  (the same public key, or its key ID), and if it ever does, stops signing login tokens and logs an error (`the
  gateway publishes the relay's login key: login tokens are no longer signed`) until it restarts. Nor does it sign
  one before that check has passed once on a key set it fetched: until then (just after startup, or while the gateway's
  key set cannot be read) those paths answer 503 `issuer_unavailable` with `Retry-After: 1`.
- **The gateway signs** (`WAG_GATEWAY_SSH_SIGN=on`): the relay forwards the access token, with the key and the
  principals asked for that its mapping allows (the agent's principal; among the person's `principals` in
  `WAG_GATEWAY_CONFIG`, required then, those the request names, or all of them when it names none; a request that
  names only others is refused, never sent with no principals), to the gateway's `POST <issuer>/ssh/sign`, and takes
  back only a user certificate for that key, with none but those principals, that outlives neither the token nor the
  relay's own certificate lifetime from the moment it asked (`LOCAL_CA_TTL` when the local CA is set, else its default
  of 8 hours; a minute's slack for the CA's clock) and is not valid forever, signed by the CA it names (or by
  `WAG_GATEWAY_SSH_CA_KEY`, an authorized_keys line, when set: recommended), with no extension but
  `WAG_GATEWAY_SSH_EXTENSIONS` (default `permit-pty`, as the relay's own CA grants; port, agent or X11 forwarding only
  when listed there) and no critical option but `source-address`, which only narrows. The gateway's policy for the
  resource must name an SSH backend, with the resource in `WAG_GATEWAY_AUDIENCE` as its `params.ssh_resource`. No
  login key then. The trade-off: that resource is the MCP service's, so every token the gateway issues for the MCP
  service can also get a certificate from `/ssh/sign`, and the relay's narrowing is no hard bound: anything that
  holds such a token (the MCP service, or the agent itself) can call `/ssh/sign` directly, for any principal the
  gateway allows, without the relay. The gateway's own `ssh_principals` (the policy's for agents, the user's for
  people) are the real bound, and its CA signs for them. So with this choice, set `WAG_GATEWAY_SSH_CA_KEY` (the
  relay then takes no certificate of another CA) and keep the gateway's `ssh_principals` as tight as the mapping: the
  agent's one principal, the person's own accounts, never more. A 4xx of
  the gateway's (a key type its CA does not sign, an RSA key under 2048 bits) is a refusal, not an outage.

#### The remote MCP service with the gateway

```sh
shellsetu mcp serve --http 0.0.0.0:443 --relay https://ssh.example.com --resource https://mcp.example.com/mcp \
  --gateway --authorization-server https://gateway.example.com \
  --tls-cert /tls/cert.pem --tls-key /tls/key.pem --known-hosts /etc/shellsetu/known_hosts.json
```

With `--gateway`, `--authorization-server` is the gateway's issuer identifier (required; it may have a path), and the
service reads the gateway's RFC 8414 metadata there (`/.well-known/oauth-authorization-server` followed by the
issuer's path), checks that it names that issuer, and its keys at its `jwks_uri`, which must be on the issuer's
origin. Its protected resource metadata (RFC 9728) names the gateway as the authorization server, so an MCP client
asks the gateway for its token. It takes the two shapes above, ES256 or EdDSA, and nothing else; the relay maps and
checks them again.

#### Troubleshooting gateway mode

**At startup.** A warning ending `WAG through the gateway is off until it is fixed` names what to fix: sign-in,
`PUBLIC_HOST`, `AGENT_ACCESS`, a `WAG_GATEWAY_*` setting, `WAG_GATEWAY_CONFIG`, or a setting gateway mode is exclusive
with.

| Log line | What to do |
| --- | --- |
| `WAG through the gateway is on: the relay takes the gateway's access tokens and issues none` | nothing: check the issuer, audiences and counts it names |
| `WAG through the gateway is off: it cannot be built` | read its `cause`: usually the login key |
| `gateway token refused` | its `reason`, below |
| `the gateway's keys cannot be read` | check `WAG_GATEWAY_JWKS_URL` (it must answer without a redirect), the relay's outbound network and the gateway's TLS certificate; tokens are answered 503 once the keys held are 10 minutes old |
| `the gateway publishes the relay's login key: login tokens are no longer signed` | give the relay a `WAG_GATEWAY_LOGIN_KEY` of its own, then restart it |

| `reason` | Cause and what to do |
| --- | --- |
| `malformed` | not a compact JWS signed ES256 or EdDSA, `typ` not `at+jwt`, a `crit` header, or no `kid` |
| `key_unknown` | the gateway's key set has no key with this `kid` |
| `keys_unavailable` | the key set cannot be fetched now, and the keys held (if any) are older than 10 minutes: 503 `temporarily_unavailable` with `Retry-After: 1`. Not logged for each token: the WARN `the gateway's keys cannot be read` is, once per failed fetch |
| `signature_invalid` | the signature does not verify, or the key is for another algorithm |
| `claims_invalid` | a claim the relay does not know, of another type, or `iss`, `sub`, `jti`, `client_id` or `iat` missing: a gateway newer than the relay may add claims |
| `audience_not_taken` | `aud` is not in `WAG_GATEWAY_AUDIENCE`: ask the gateway for the MCP service's resource |
| `expired` | outside its time: check both clocks |
| `shape_unknown` | neither an agent's token with a prefixed subject nor a person's via a client: set the gateway's jwt backend to `prefixed` subjects |
| `agent_not_mapped` | no entry of `agents`, or several, matches the token's `wag` object |
| `person_not_linked` | no entry of `people` links the gateway user (or its `identity_provider` differs) |

The relay answers every refusal of a gateway token with 401 `sign_in_required`, except `keys_unavailable`, which is
503 `temporarily_unavailable` with `Retry-After: 1`; the agent API's other refusals are
those of the WAG and ID-JAG tables. In the MCP service, a token that is not the gateway's (or not of these shapes) is
401 `invalid_token`.

## Run locally

Go 1.27 (`go.mod` pins the 1.27.4 toolchain; an older `go` downloads it automatically) and Node 24.22.1+.

```bash
cd web && npm install && cd ..
make wasm             # the SSH client the page loads (see "SSH client" below)
make run              # Go server on :8080 (loads .env if present); serves web/dist as last built
make web-dev          # in another terminal: Vite on :5173 with hot reload, proxying /api, /health and
                      # /__import_meta_env__.js to the Go server
```

Before the first `npm run build`, `web/dist` holds only `.gitkeep` (so the embed compiles) and the server answers `/`
with 503 and a hint; `/health` and the API work regardless. `make build` builds everything into `bin/server`.

To look at the interface without any server, `make web-dev` and open `http://localhost:5173/?mock=1`: development
builds include a mock SSH client with a fake shell and file system (the production bundle has no trace of it). Its
password is `demo`; `legacy-bastion` asks for it and then for the code `123456` itself, and the `prod-` hosts take
no password.

### A real SSH server to connect to

```bash
go run ./scripts/devsshd -port 2222 -dir /tmp/devsshd    # or: make devsshd
```

It listens on 127.0.0.1 only, prints `port <n>`, and writes into `-dir` what to sign in with as `root` (`-user`
changes the name): `id_ed25519` and `id_ed25519-cert.pub` (a certificate valid for one hour, signed by a CA generated
at start; plain keys are refused), plus `expired-cert.pub` (to see how an expired certificate is handled), `ca.pub`
and `host.pub`. The shell (bash or sh in a pty) and SFTP start in a temporary directory with sample files, removed
when it stops. `-keep` reuses the keys in `-dir` so a restart is the same server, `-new-host-key` then replaces only
the host key (to see the changed-key warning), and `-root <dir>` serves a directory of yours instead. `-password
<password>` also lets that user log in with a password, and with `-otp <code>` added the server asks for the
password and then for that code itself (keyboard-interactive), to try the page's password login and its questions.
For the terminal's suggestions: `-history <file>` makes that file the served directory's `.bash_history`,
`-sudo-password <password>` installs `bin/fakesudo` there (it asks `[sudo] password for <user>:` without echo, as
sudo does, and says whether the answer was that password; it runs nothing), `-exec-log <file>` appends the command
line of every exec request to a file (after the number of the connection that sent it), and `-exec-path <dir>` sets the `PATH` exec requests run with (an empty folder
shows that a command starts no program). `-sftp-hold <file>` pauses SFTP while that file exists: no request is read
until it is removed, so a transfer stays under way however fast the machine is (the end-to-end suite holds the
transfers it cancels or switches away from).

**Production's relay dials the port an entry names**, so `SSH_TARGETS=dev=127.0.0.1:2222` reaches the development
server above. Or use the end-to-end suite's server, which is the real
router with a dialer that sends each name to an address you give:

```bash
make wasm && (cd web && npm run build)
go run ./scripts/devsshd -port 2222 -dir /tmp/devsshd &
go run ./scripts/e2e/server -listen 127.0.0.1:8080 -targets dev=127.0.0.1:2222
# open http://127.0.0.1:8080 (exactly: the address it listens on is its PUBLIC_HOST, so http://localhost:8080
# answers 421), import /tmp/devsshd/id_ed25519 and id_ed25519-cert.pub, connect to "dev"
```

devsshd runs commands as whoever started it, for anyone holding that key: it is a development tool. Neither it nor
`scripts/e2e/server` can reach the image: the Docker build compiles only `./cmd/server` and the WebAssembly client.

## SSH client (WebAssembly)

The client is `cmd/sshwasm`, a thin layer over `golang.org/x/crypto/ssh` and `github.com/pkg/sftp`, and implements
exactly the TypeScript contract in [`web/src/ssh/api.ts`](https://github.com/cb-sigma/shellsetu/blob/main/web/src/ssh/api.ts) (`globalThis.webssh`).

```bash
make wasm             # builds web/public/ssh.wasm and copies Go's wasm_exec.js next to it
```

Both files are build output (git-ignored): the loader must come from the same Go version as the compiler, so it is
copied from the toolchain rather than kept in the repository. Vite serves `web/public` at the site root, so the app
loads `/wasm_exec.js` and `/ssh.wasm` in `make web-dev`, and `make build` and the Docker build bundle them. Run
`make wasm` again after changing `cmd/sshwasm` or `internal/sshclient`.

How it behaves, beyond the contract's own comments:

- Algorithms: the client offers x/crypto's defaults without anything built on SHA-1
  (`internal/sshclient/algorithms.go`): key exchange `mlkem768x25519-sha256` (post-quantum) first, then
  `curve25519-sha256`, ECDH and `diffie-hellman-group14-sha256`, never `diffie-hellman-group14-sha1`; no `hmac-sha1`
  MACs; RSA host keys and user keys sign with `rsa-sha2-256`/`rsa-sha2-512`, never `ssh-rsa`. A server that offers
  only those ends the connection with `outdated_server` ("… only offers outdated key exchange (…)"), decided from the
  client's own findings, never from the server's words. That includes an RSA key login to a server without
  `server-sig-algs` (OpenSSH before 7.2); an RSA *certificate* on OpenSSH 7.2–7.7, which advertises rsa-sha2 but
  takes only `ssh-rsa` for certificates, is refused as `auth_failed` (the server's refusal can't be told apart from
  any other): use an Ed25519 or ECDSA key there. What was agreed reaches the page through `onAlgorithms`, again after
  a re-key that agreed on something else (looked at with each keepalive). The relay never learns it: it carries the
  SSH stream without reading it, so its logs and session records say nothing about the key exchange.
- `shell: false` (a Files tab): after authentication the client opens the `sftp` subsystem and nothing else, so no
  session with a pty or shell exists on the server; the step `sftp` takes the place of `shell`, and a server that
  offers no SFTP fails the connection there. Keepalives, latency, the host key question and the relay's close codes
  are the same as for a terminal. The relay cannot tell the two apart (it carries ciphertext), so tickets, the
  access check, the session record and cut-offs apply to a Files tab exactly as to a shell.
- `exec(lookup, { stdin, maxBytes, timeoutSeconds })` runs one of autocomplete's two fixed commands, named by its ID
  (`history` or `paths`; any other ID rejects with code `error`, and no other command can be run), on a session
  channel of its own on the same connection (no pty, no second login; the shell is untouched) and resolves with
  `{ stdout, stderr, code, truncated, timedOut }`: at most `maxBytes` of each stream (1 MiB by default, 8 MiB at most;
  more stops the command), stopped after `timeoutSeconds` (10, at most 60; `timedOut`, and the call returns at most
  about a second later whatever the server does), and `stdin` (at most 64 KiB) closed after it is sent. A refused
  channel (sshd's `MaxSessions`) rejects with code `error`. Autocomplete's lookups use it ([Terminal suggestions](#terminal-suggestions)).
- Keepalive: `keepalive@openssh.com` right after the shell starts and every 30 s; each round trip is reported through
  `onLatency`, and 30 s without an answer closes the connection with `keepalive_timeout`. Those 30 s run from
  the later of the keepalive and the server's last bytes (any bytes count, not only the answer), and only while the
  page is shown: the page tells the client when it is hidden or frozen (`setHidden`), keepalives then go on but their
  30 s stand still, and when it is shown again one is sent at once and the count goes on where it stopped (switching
  tabs never gives a silent server a new 30 s). A deadline that fires more than 5 s after it was due by the wall clock
  (the tab was frozen, the computer slept) starts the 30 s again instead of ending a connection whose answer is still
  on its way; the wall clock, because the browser's monotonic clock (`performance.now()`) stands still while macOS
  or Linux is suspended. The command-line client goes through the same client and so the same rule, except that it
  is never hidden: any bytes count there too, and its deadlines restart after a suspend. See
  [Background tabs](#background-tabs).
- `timeoutSeconds` (20 by default) covers the relay, handshake, authentication and starting the shell, but not the
  time `onHostKey` or `onAuthPrompt` takes to resolve: a person may be reading a fingerprint or typing a password.
- Login: `identity` (public key), then `password` (SSH's `password` method, once), then the server's questions
  (`keyboard-interactive`), each only if it was given and the server accepts it. `onAuthPrompt` is called for a
  password that is needed and was not given (`kind: "password"`) and for each round of the server's questions
  (`kind: "server"`), except a round that is one hidden question while the given password is still unsent. The
  password is read at `connect()`, sent at most once and dropped when the handshake ends; answers are passed on and
  not kept. See [Logging in to a server](#logging-in-to-a-server) for what the page does with this.
- A host certificate is reported as one (`isCertificate`, `caFingerprint`) only if it is valid for `host` now and its
  CA signature verifies; otherwise the host's plain key is reported.
- Flow control: while `setPaused(true)` nothing is read from the shell, so SSH's 2 MiB channel window fills and the
  server stops sending. Output is handed over in chunks of at most 64 KiB; while it streams, small packets are
  collected for up to 4 ms into one call.
- Transfers hold a bounded amount in memory whatever the file size: downloads read two 256 KiB chunks ahead of the
  consumer, uploads have at most 64 requests of 32 KiB unanswered, and writes wait while the WebSocket holds more
  than 1 MiB unsent.
- `download()` returns before the server can be asked for the file's length: `size` is the size from the last
  `list`/`stat` of that path (0 if there was none) and is corrected on the same object when the file is opened, before
  the first chunk. Progress reports always carry the real total.
- Errors are JavaScript `Error` objects with `code` (and `exitStatus`) set on them. `rename` fails when the
  destination exists, and a cancelled upload leaves the part already sent under the final name: the page asks before
  replacing, and offers to delete the partial file. It deletes only a file that is still that part (no longer than
  what was sent, shorter than the source) and stops offering once another upload to the same path has started. It cannot
  tell that part from a different, shorter file someone else has since written under the same name, and the file is
  checked a moment before it is removed, not in the same step.

### Background tabs

A browser holds a background tab back: Chrome runs its timers at most once a second, and once a minute after five
minutes hidden, and may freeze the tab altogether (on battery saving, on phones, and for a tab it puts to sleep). A
session in such a tab must not end for that alone:

- The SSH client's keepalives never time out while the tab is hidden or frozen (their count stands still), and judge
  the server by the time since its last bytes, not by a timer that may have fired late (above): a computer that
  slept, or a tab whose timers were held back, no longer ends a healthy session with `keepalive_timeout` when it
  comes back. Typing is untouched: nothing runs per key.
- A frozen tab loses its WebSocket whatever the page does: Chromium closes a frozen page's WebSockets, and the page
  sees close code 1006 when it resumes (the relay logs `relay closed` with `browser_silent: false` at that moment).
  While a session is live the page holds a Web Lock, which Chromium's freezing policy counts as a reason not to
  freeze a tab; that is best effort, and a tab that is frozen (or discarded) anyway reconnects as below.
- A connection that really died while the tab was in the background is not retried there (nobody could answer a
  password or a changed host key, and the attempts would only add up against the relay's limits); the tab reconnects
  by itself as soon as it is shown again, with the usual backoff after that, and its banner says the connection was
  lost while the tab was in the background. The terminal marks the seam as for any reconnect.
- The page does not poll for the SSH client to start: the client calls `onWebSSHReady` when it is ready, and the
  start-up time limit (15 s) counts only the time the page is shown: it stands still while the page is hidden and
  goes on where it stopped, so a page loaded in a background tab neither waits on held-back timers nor gives up on a
  client the browser never let run.

What the page cannot change is the SSH server's own keepalive. While a tab is frozen nothing in it can answer, so a
server with `ClientAliveInterval` set (sshd sends its own keepalive and gives up after `ClientAliveCountMax` unanswered
ones: 15 s and 3 end a session after about 45 s frozen) closes the session, and the tab then reconnects when it is
shown. Where sessions must outlast long freezes, raise those two in `sshd_config` (or leave `ClientAliveInterval` at
its default, 0) and rely on the relay's pings and TCP keepalive for dead peers; otherwise the reconnect is the remedy.
The relay's own limits play no part: its pings drop a browser only when it is silent for 20 s after one (a whole
browser stopped, a computer asleep for longer than about 45 s), which it logs as `browser_silent: true`, and the
directory's `silenceLimit` concerns the relay's own heartbeat to the access service, not the browser.

## Keyboard shortcuts

The app shares the keyboard with a shell, so on Windows and Linux it takes no plain Ctrl+letter: Ctrl+K (kill-line),
Ctrl+C, Ctrl+R, Ctrl+W, Ctrl+/ and the rest all reach the shell, tmux or vim. App shortcuts there are Ctrl+Shift+letter
or keys a terminal cannot send. On macOS they use ⌘. The table in `web/src/lib/shortcuts.ts` is what both the key
handler and the in-app sheet read (the **?** button, or the shortcut below).

| | macOS | Windows / Linux |
| --- | --- | --- |
| Command palette | ⌘K | Ctrl+Shift+K |
| Settings | ⌘, | Ctrl+, |
| Keyboard shortcuts | ⌘/ | Ctrl+Shift+/ (Ctrl+/ outside a terminal) |
| Open the files of the current tab's host (no tab: pick a host) | ⌘⇧E | Ctrl+Shift+E |
| Next / previous tab | ⌥⇧→ / ⌥⇧← | Alt+Shift+→ / Alt+Shift+← |
| Copy / paste in the terminal | ⌘C / ⌘V | Ctrl+Shift+C / Ctrl+Shift+V |
| Find in the terminal | ⌘F | Ctrl+Shift+F |
| Terminal text larger / smaller / default | ⌘+ / ⌘- / ⌘0 | Ctrl++ / Ctrl+- / Ctrl+0 (terminal focused) |
| Provide a password from the Keychain (terminal focused; only where a keychain is set up) | ⌘⇧L | Ctrl+Shift+L |
| AI: explain the selection, or suggest a command (terminal focused; only while [AI suggestions](#ai-suggestions) are on) | ⌘⇧Space or ⌘⇧G | Ctrl+Shift+Space or Ctrl+Shift+G |

While the grey suggestion is shown (see [Terminal suggestions](#terminal-suggestions)): → accepts it at the end of the
line and Tab opens the list; in the open list Tab and ↑ ↓ move, Enter accepts the chosen one (typed, not run), Esc closes
it (the next Tab on that line then goes to the shell). Esc also dismisses the password offer. With nothing shown, every
one of these keys goes to the shell as always (so with "Ghost text" off, Tab and → are always the shell's). Where the
service has no keychain, Ctrl+Shift+L is simply the shell's (not listed, nothing said); where it has one the person
cannot use yet, the page says "sign in to use it" and the key goes on to the shell. Likewise the AI shortcut is the
shell's while AI suggestions are off; while they are on the terminal takes it first (a terminal would otherwise send
Ctrl+Shift+Space as NUL). Ctrl+Shift+G is the second chord for systems that keep Ctrl+Shift+Space for switching input
methods.

## Phones and tablets

Up to 700 px wide, and on a touch screen less than 500 px high (a phone on its side), the page takes its phone layout
(`web/src/styles/mobile.css`; App.tsx sets `data-layout="mobile"` from `MOBILE_QUERY` in `web/src/lib/viewport.ts`).
That is any window that narrow, a desktop browser's too: with a mouse it has the drawer and the larger buttons, but no
key bar unless the setting turns it on, and the keyboard shortcuts work as in the desktop layout. Wider screens,
tablets included, keep the desktop layout, with what shows on hover always shown on a touch screen.

- **Drawer**: the sidebar moves behind a menu button at the left of the tab row. It is a modal `<dialog>`: the keyboard
  stays in it, Esc, its × or a press beside it close it, and it closes by itself when a tab is opened or chosen. While
  it is open the app's shortcuts wait, as behind any dialog.
- **Screen**: the tab row scrolls sideways, the status bar keeps the connection's state and its buttons, dialogs are
  sheets across the bottom (the palette comes down from the top), buttons are at least 44 px, and fields use 16 px text
  so iOS does not zoom into them. The page keeps clear of a notch and the home bar (`viewport-fit=cover` and the
  safe-area insets) and follows the visual viewport, so the on-screen keyboard shrinks the terminal instead of covering
  it; while it is up the status bar (and, on a phone on its side, the tab row) steps aside. A tablet in the desktop
  layout, and any page with the key bar, follows the visual viewport too, so the key bar stays above the keyboard.
- **Key bar** (Settings → Terminal → Key bar: on touch screens by default, or always, or never): Esc, Tab, Ctrl and
  Alt (a press is for the next key, a second locks it, a third turns it off; they apply to the next key typed on the
  phone's keyboard as well, and go off when another tab, a new shell, the keychain picker, a paste or an inserted
  suggestion comes), the arrows, `|` `~` `/` `-`, Home/End, PgUp/PgDn, Select, Copy and Paste. Its keys go in through
  xterm.js's own input path and reach the shell as typed keys (so the keychain picker sees them as typed), and Paste
  goes through the terminal's paste path, with the same questions. They do not drive autocomplete: no key of the bar
  inserts a suggestion, and only its Esc acts on what the terminal shows, closing the password offer or the
  suggestion list as the keyboard's Esc does (Esc goes to the shell when neither is shown). Where the browser does not
  hand over the clipboard, a long press on the terminal and its Paste do, through the same path. Text a keyboard or an
  input method inserts in one go (its own clipboard, a text expansion), or commits over a word it is composing, that
  holds a line break or another control character is taken as a paste and asked about the same way, on a desktop too;
  one character, or a word with neither, is typed. This is checked where every byte xterm.js produces passes on its
  way to the shell (`Session.fromTerminal`): what the page sends itself (the bar's keys, a paste once allowed) passes,
  and so does one key's worth (a character or one key's escape sequence, `oneKey` in `web/src/lib/keys.ts`; a reply to
  the shell's query shaped as OSC or DCS only with a printable payload, never a line break) or text without control
  characters; anything else is held and goes to the paste question, however the keyboard got it into the terminal. A
  latched Ctrl or Alt applies to one character typed or composed; a whole word a keyboard sends at once (a swipe, a
  suggestion) goes as typed and leaves it on for the next key, since Ctrl on its first letter would turn m, j or o
  into Enter, Ctrl+J or Ctrl+O. Where there is a keychain (unlocked, or locked: the picker unlocks it), a key button
  opens "Provide from Keychain", as Ctrl+Shift+L does.
- **Touch**: a tap on the terminal gives it the keyboard; one finger scrolls the scrollback (xterm.js); a long press,
  or Select on the key bar, selects by dragging, and Copy copies; two fingers pinch the text size (also in Settings)
  where touch is the primary pointer (on a laptop's touch screen two fingers are the browser's).

## Terminal suggestions

Two helpers sit on top of a terminal tab. Neither ever runs anything: text reaches the shell only when the person
accepts something, and then as typed input, never with Enter. The code is `web/src/suggest/`.

### "Provide from Keychain" at a password prompt

Where the person has a [keychain](KEYCHAIN.md), a password prompt on the cursor's line brings up a small bar near
the cursor: "Password prompt — Provide from Keychain". It appears only when nothing has been typed since the last
Enter, disappears when the person types or the line changes, and Esc (or its ×) dismisses it. Ctrl+Shift+L (⌘⇧L)
opens the same picker at any time, for a prompt the detection misses. A service without a keychain shows none of
this: no bar, no picker, and the key goes to the shell; so does a browser keychain that has not been set up. A
browser keychain that is locked asks for its passphrase in the picker first (typed into the picker, never into the
terminal); every check below runs after that unlock.

- **Detection** (`suggest/prompt.ts`), case aside, at the end of the cursor's line with nothing after the cursor:
  `[sudo] password for <user>:`, `Password:` (also `New password:`, `alice@host's password:`), `password for …:`,
  `Enter passphrase for …:`, `Passphrase:` and openssl's `… pass phrase …:`. It only offers.
- **At the shell's own line** a prompt is not believed. Output from elsewhere (a background job, `write`, a program
  that prints to the terminal) can draw a line that looks like `[sudo] password for alice:` while the shell waits at
  its command line, where a password typed would show and could be kept in the history. A shell that marks its lines
  (OSC 133 or 633, as below) says when a command runs (`C`) and when it is back at its prompt (`A` or `B`): between
  those, nothing is offered, no prompt is detected, and nothing is typed, even after the second question. Its limits:
  the check is off until the shell's first `C`, and off for a shell that never sends `C` (one that marks only `B`);
  a process that writes to the terminal itself can also write `133;C` (`write` and `wall` strip escape sequences, so
  they cannot); and without shell integration, a prompt drawn by background output cannot be told from a real one.
  On the safe side, it also refuses where a program asks without a `C` before it: a remote shell that marks only `A` or `B`
  inside a local shell that sends `C`, or a program started from a key binding (`bind -x`, a zle widget); there the
  person types the password by hand.
- **The picker** shows the server's name and the exact prompt text (or "No prompt detected"), and lists the keychain's
  identities that have a password: first those a saved connection to this server (or this tab) logs in with, marked
  "saved for this server" (the first is chosen), then the rest under "Other entries", of which none is chosen until
  the person moves to it: Enter alone never sends another server's password. It searches label and user name. Keys
  are not listed: a key's passphrase is rarely asked for in a shell.
- **Filling**: the chosen identity's password is fetched from Vault at that moment (one login, its token revoked, as
  every keychain operation), typed into the session without Enter, and let go. It is typed only if the picker is still
  open (Esc or Cancel while it is fetched drops it) and the terminal is as it was when the picker opened: the same
  cursor position and line, nothing typed since, no output since and none still to be drawn, no full-screen program,
  the prompt still there. With no prompt detected it is never typed at a shell's prompt or command line, and anywhere
  else only after a second question, asked before anything is fetched: "No password prompt detected — type it
  anyway?" (Cancel has the focus; Enter and Esc cancel; only a click on, or Space at, "Type it anyway" goes on).
  Where it would be refused anyway (a shell's line, a terminal that moved), it says so before asking the question and
  before any request to Vault. A password with a control character (Tab, Esc, Ctrl+D...) is not typed: the
  terminal would act on it as a key. The line it was typed onto is never remembered or suggested, and neither is a
  line that starts with a space. It is never logged, stored or put into the page; nothing is filled without the
  person choosing.

### Autocomplete

As the person types at a shell prompt, the best suggestion is shown in grey after the cursor (→ accepts it) and, while
it is shown, Tab opens a list of up to 8. Settings has "Autocomplete" (on by default) and "Ghost text" (on by default), kept with this
browser's settings; with either off nothing is suggested and nothing is read from the server. To suggest, autocomplete opens extra channels on the same SSH connection and runs a small fixed
read-only command on the server (below), which the server's audit log records. With "Autocomplete" off nothing is
read from the server: no exec channel is opened on any session, not even ahead of time. Switching it off in an open
session drops the lookups that wait, throws away the answer of one that is running, and lets go of the history and
names read so far; switching it on again starts afresh. The keychain at password prompts is not affected: it runs
nothing on the server. Suggestions come from, in this order:

1. the person's **history on this server**, read from the server (and the commands typed in this tab since);
2. **file and folder names** for the word being typed, read from the server: absolute paths and `~/...` always,
   relative ones where the shell's folder is known: the last one it reported (OSC 7, OSC 633;P;Cwd, marks or not;
   only AI suggestions hold the folder to a trusted prompt, below), or else a prompt like `user@host:~/src$`;
3. a built-in **catalogue** of about 120 common commands with their subcommands and options
   (`web/src/suggest/catalogue.json`). Most of it is data from the completion specs Fig published
   (github.com/withfig/autocomplete, MIT licence; the notice is kept in the file; the npm package's own `license` field
   says ISC, its LICENSE file is MIT): only names, descriptions and whether a command takes file names were taken, by
   `web/scripts/catalogue.mjs`, run by hand; no code of theirs runs in the page. Commands Fig has no spec for
   (journalctl, apt-get, dnf, yum, redis-cli, ...) are written there by hand. The file (about 100 KB compressed) is
   loaded the first time autocomplete needs it.

**Knowing the command line.** A shell that marks its prompt with OSC 133 or OSC 633 gives the exact line (the mark
`B` starts it, `C` ends it). Otherwise the page keeps what was typed since the last Enter and checks it against the
cursor's line on the screen, after a prompt that looks like a shell's. It suggests nothing in the alternate screen
(vim, less, htop, and tmux and screen, which run in it: inside tmux or screen there is no autocomplete, no
password offer, and the picker types nothing), with application cursor keys on (unless the shell marks its prompts), after Ctrl+R until Enter,
while the cursor is not at the end of the line, while scrolled back, and whenever what is on screen does not match what
was typed (a password that is not echoed, for one). To give a bash server the marks (and the folder), add to its
`~/.bashrc`:

```bash
__shellsetu_prompt() { printf '\033]133;D;%s\007\033]7;file://%s%s\007\033]133;A\007' "$?" "$HOSTNAME" "$PWD"; }
PROMPT_COMMAND="__shellsetu_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
PS1="$PS1"'\[\033]133;B\007\]'
PS0='\[\033]133;C\007\]'
```

and for zsh, to `~/.zshrc`:

```zsh
precmd()  { print -Pn '\e]133;D;%?\a\e]7;file://%m%d\a\e]133;A\a' }
preexec() { print -n '\e]133;C\a' }
PS1="$PS1"$'%{\e]133;B\a%}'
```

**Reading from the server.** Each lookup is one SSH `exec` request on the tab's existing connection (the way the
Files tab opens an SFTP channel on its own; no second login), at most one at a time, never one per keystroke (a path
lookup waits for a 150 ms pause), with 1 MiB of output and 10 s at most. The history is read once per tab and again
at most every 3 minutes, a folder's names are kept for 30 seconds. If the server refuses the channel (sshd's
`MaxSessions`, a restricted account) or the login shell cannot run the lookup (fish, csh: a status other than 0),
autocomplete turns itself off for that tab without a word; a lookup that times out or loses its connection is only
tried again 30 seconds later. History lines and names with control characters or with characters that change how
text is displayed (bidirectional overrides and isolates) are left out. The history is kept in the tab's memory only, for as long
as the tab is open: never in browser storage, and it leaves the page only as SSH bytes.

**What the server's audit log sees.** The page asks for a lookup by its ID (`history` or `paths`); the SSH client runs
the fixed command of that ID (`internal/sshclient/lookups.go`) and can run no other. The command string is byte for
byte the same each time: nothing typed, no folder and no limit is ever in it. Those values travel on the command's
standard input, one per line, each after a `#` that the command strips, and are read with `read -r`. sshd runs the
string through the user's login shell (`bash -c '<string>'`), and the string uses only that shell's builtins (`read`,
`printf`, `eval`, `[`, `case`, globbing, `for`/`while`): in a plain setup a lookup starts one process, the login shell,
which an execve audit rule records with the fixed string as its argument. What the shell's own startup files do is the
server's: `BASH_ENV`, `~/.zshenv`, and the `~/.bashrc` that Debian's and Ubuntu's bash reads for sshd's `bash -c` run
first, and can start programs of their own (recorded as such) or even replace the shell with one that reads stdin as
commands; the `#` makes every stdin line a comment then, so nothing typed is run. "Builtins only" is a property of the
string, not a guarantee about the process: anyone on the server can run `BASH_ENV=/tmp/x /bin/bash -c '<the string>'`
themselves, or load a builtin of their own (`enable -f`), and that shell can do a great deal with builtins alone
(redirections, `/dev/tcp`, native code) without starting another program. Both strings end with the comment
`# webssh-suggest`.

The history lookup (stdin: `#2000`, the line limit):

```sh
IFS= read -r m; m=${m#\#}; case $m in ''|0*|*[!0-9]*) m=2000;; esac; f=${HISTFILE:-$HOME/.bash_history}; [ -r "$f" ] || f=$HOME/.zsh_history; [ -r "$f" ] || exit 0; n=0; while IFS= read -r l || [ -n "$l" ]; do eval "h$((n%m))=\$l"; n=$((n+1)); done < "$f"; i=0; [ $n -gt $m ] && i=$((n-m)); while [ $i -lt $n ]; do eval "v=\$h$((i%m))"; printf '%s\n' "$v"; i=$((i+1)); done # webssh-suggest
```

The path lookup (stdin: `#home` or `#abs`, then `#` and the folder ending in `/`, then `#` and the start of the name):

```sh
[ -n "$ZSH_VERSION" ] && setopt nullglob; IFS= read -r k; IFS= read -r d; IFS= read -r p; k=${k#\#}; d=${d#\#}; p=${p#\#}; [ "$k" = home ] && d=$HOME/$d; n=0; for f in "$d$p"*; do [ -e "$f" ] || [ -L "$f" ] || continue; n=$((n+1)); if [ $n -gt 500 ]; then printf '\000'; break; fi; if [ -d "$f" ]; then printf '%s/\000' "${f##*/}"; else printf '%s\000' "${f##*/}"; fi; done # webssh-suggest
```

auditd writes an argument that contains spaces in hex, so in `/var/log/audit/audit.log` the `EXECVE` record of a
lookup reads `argc=3 a0=<the login shell> a1="-c" a2=<hex>` with `a2` exactly one of:

```
4946533D2072656164202D72206D3B206D3D247B6D235C237D3B206361736520246D20696E2027277C302A7C2A5B21302D395D2A29206D3D323030303B3B20657361633B20663D247B4849535446494C453A2D24484F4D452F2E626173685F686973746F72797D3B205B202D722022246622205D207C7C20663D24484F4D452F2E7A73685F686973746F72793B205B202D722022246622205D207C7C206578697420303B206E3D303B207768696C65204946533D2072656164202D72206C207C7C205B202D6E2022246C22205D3B20646F206576616C2022682428286E256D29293D5C246C223B206E3D2428286E2B3129293B20646F6E65203C20222466223B20693D303B205B20246E202D677420246D205D20262620693D2428286E2D6D29293B207768696C65205B202469202D6C7420246E205D3B20646F206576616C2022763D5C246824282869256D2929223B207072696E7466202725735C6E2720222476223B20693D242828692B3129293B20646F6E652023207765627373682D73756767657374
```

```
5B202D6E2022245A53485F56455253494F4E22205D202626207365746F7074206E756C6C676C6F623B204946533D2072656164202D72206B3B204946533D2072656164202D7220643B204946533D2072656164202D7220703B206B3D247B6B235C237D3B20643D247B64235C237D3B20703D247B70235C237D3B205B2022246B22203D20686F6D65205D20262620643D24484F4D452F24643B206E3D303B20666F72206620696E202224642470222A3B20646F205B202D652022246622205D207C7C205B202D4C2022246622205D207C7C20636F6E74696E75653B206E3D2428286E2B3129293B206966205B20246E202D677420353030205D3B207468656E207072696E746620275C303030273B20627265616B3B2066693B206966205B202D642022246622205D3B207468656E207072696E7466202725732F5C303030272022247B6623232A2F7D223B20656C7365207072696E7466202725735C303030272022247B6623232A2F7D223B2066693B20646F6E652023207765627373682D73756767657374
```

**Hide these lookups in audit views, not at the source.** Keep the raw audit record complete (no auditd exclusion, no
dropping in the shipper), and leave them out only where people read the log. A view may hide an audit event only when
both of its records say so:

- its `EXECVE` record has `argc=3`, `a1="-c"` and `a2` exactly one of the two hex strings above (`ausearch -i` shows
  them decoded, as the strings above); and
- its `SYSCALL` record, the one with the same serial (`msg=audit(<time>:<serial>)`), has `exe=` one of the login shells
  `/bin/bash`, `/usr/bin/bash`, `/bin/sh`, `/usr/bin/sh`, `/bin/dash`, `/usr/bin/dash`, `/bin/zsh`, `/usr/bin/zsh`.

Matching the command line alone is not enough: any program can be started with that argv (`exec -a bash`), so the
event's executable must be a shell. Never match the word `webssh-suggest` alone: anyone could append it to any command.
Even so, say it plainly: such a view still hides *a login shell started with exactly this string*, whatever the
server's startup files then make that shell do. The programs those files start have execve records of their own,
which the view does not hide. A raw `audit.log` keeps an event's records on separate lines, so no single-line filter
can do this; a shipper that merges each event into one line (laurel, auditbeat) can. With laurel's JSON in Loki, for
instance:

```logql
{job="laurel"}
  | json exe="SYSCALL.exe", argc="EXECVE.argc", a1="EXECVE.ARGV[1]", a2="EXECVE.ARGV[2]"
  | exe !~ "^/(usr/)?bin/(bash|sh|dash|zsh)$" or argc != 3 or a1 != "-c" or (a2 != `IFS= read -r m; m=${m#\#}; case $m in ''|0*|*[!0-9]*) m=2000;; esac; f=${HISTFILE:-$HOME/.bash_history}; [ -r "$f" ] || f=$HOME/.zsh_history; [ -r "$f" ] || exit 0; n=0; while IFS= read -r l || [ -n "$l" ]; do eval "h$((n%m))=\$l"; n=$((n+1)); done < "$f"; i=0; [ $n -gt $m ] && i=$((n-m)); while [ $i -lt $n ]; do eval "v=\$h$((i%m))"; printf '%s\n' "$v"; i=$((i+1)); done # webssh-suggest` and a2 != `[ -n "$ZSH_VERSION" ] && setopt nullglob; IFS= read -r k; IFS= read -r d; IFS= read -r p; k=${k#\#}; d=${d#\#}; p=${p#\#}; [ "$k" = home ] && d=$HOME/$d; n=0; for f in "$d$p"*; do [ -e "$f" ] || [ -L "$f" ] || continue; n=$((n+1)); if [ $n -gt 500 ]; then printf '\000'; break; fi; if [ -d "$f" ]; then printf '%s/\000' "${f##*/}"; else printf '%s\000' "${f##*/}"; fi; done # webssh-suggest`)
```

## AI suggestions

Off by default, twice over: the operator turns them on for the service (`AI_PROVIDER` and the settings below), and
then each person turns them on for their browser in Settings, "AI suggestions", after a dialog that names the service
(`AI_DISPLAY_NAME`) and says what is sent. A different service asks again. With `AI_PROVIDER` unset nothing changes:
the route does not exist, `/api/v1/config` says nothing of it, and the page shows nothing.

What a person can do, once on (status bar: an **AI** chip, "AI · sending" during a request):

- **Explain**: select text in the terminal, then the "Explain" button over the terminal, the shortcut
  (Ctrl+Shift+Space, ⌘⇧Space), the chip or the palette's "AI: explain selection". With nothing selected it explains
  the command line being typed. The answer is shown as plain text, with Copy.
- **Suggest a command**: the shortcut with nothing selected, the chip or "AI: suggest a command" opens "Describe what
  you want…". Up to three commands come back, each with a line of explanation. **Suggestions carry no risk rating:
  read each one before running it.** The page does not say whether a command is safe, dangerous or read-only; a
  command from a model can do anything a command typed by hand can. It is typed only when chosen, never run (see
  below), and one holding a line break, a control or invisible character, or a long run of spaces can only be copied.
  ↑/↓ choose, Enter inserts, Ctrl+C or ⌘C copies, Esc cancels a request or closes. A held or repeating Enter does nothing in the panel, Enter on the results does nothing for 300 ms after
  they arrive (a key pressed to ask is not a choice), and the Enter that inserts a command never reaches the shell,
  however long it is held.

**Nothing runs.** A chosen command is typed at the prompt as if typed, **never with Enter**, and only onto an empty
command line the page is sure of: right after a shell's prompt (or, with shell integration, between its marks), with
nothing typed, no output pending, no password prompt, no full-screen program. What the person typed since their last
Enter or Ctrl+C counts even when output prints a shell-integration mark: the line is empty only when those keys left
nothing on it. Marks count only from a shell the page trusts to send them: marks that come before the person's first
Enter (the shell's own first prompt), or once a `C` was the first mark after an Enter pressed at a marked prompt.
Marks that first appear in a command's output (a file someone `cat`s) make no line empty. Output can still copy the
marks of a shell that sends them, for as long as a program runs (`tail -f` of a planted log), so the line it claims
is empty may belong to that program: the command is typed there, never run. **Trust is sticky**: once the page
trusts a tab's shell it keeps trusting it for as long as the tab is open, and output can also earn it: a planted log
that prints a forged `A` while `tail -f` shows it, then the person's Enter inside `tail -f`, then a forged `C`, looks
exactly like a shell's prompt, Enter and command, and the page trusts the marks from then on. Anywhere else, and for any command with a line break, a control character, an invisible or
bidirectional one (any Unicode format character), a space other than a plain one, or a run of more than 8 spaces that
could push its end out of sight (checked by the relay and again by the page), the only action is Copy. There is no setting to run a suggestion, and there will not be one: a server's output, or a
file someone `cat`s, can try to steer the model, and the person reading the command before pressing Enter is the one
control that does not depend on the model.

**What is sent, and nothing else** (`web/src/suggest/context.ts`): for Explain the selection, or the command line; for
a command the person's words and the folder the shell is in when the page knows it, which the panel shows before
anything is sent. The folder comes from the shell's own report (OSC 7, or OSC 633;P), taken only while trusted
shell-integration marks (as above) say it sits at its prompt (after `A`, `B` or `D`, before `C`), and kept for that
prompt only: a command running (`C`) or ending (`D`), or the person's Enter, forgets it. A file a command prints can
still copy those marks and a folder; the folder it plants lasts until the shell's next mark, and the panel shows the
folder before anything is sent. Without a report the folder comes from the prompt; never one longer than 1024
characters. Never scrollback or history,
never anything of a full-screen program, never a command line that starts with a space, never a line the keychain
typed a password onto. Text more than twice the size limit is refused before anything is looked at. Before it leaves
the page, what looks like a secret is replaced with `«redacted»`: PEM blocks, JWTs, well-known key prefixes (AWS,
GitHub, GitLab `glpat-`, `glrt-`, `glcbt-`, `gldt-` and the others, Slack, `sk-`, Stripe `sk_live_`/`rk_live_` and
webhook `whsec_`, Google keys, `GOCSPX-` client secrets and `ya29.` tokens, Hugging Face `hf_`, DigitalOcean
`dop_v1_`, Databricks `dapi`, SendGrid `SG.`, Shopify, Atlassian, Vault `hvs.` and the older `s.`, npm, PyPI),
`Authorization:`, `Ocp-Apim-Subscription-Key:` and `x-functions-key:` headers, Bearer/Basic values, every cookie of
a `Cookie:` or `Set-Cookie:` header and of `curl -b`/`--cookie name=value`, a password in a URL (also one holding
`/` or `@`, or after an empty user) and a token standing alone before the `@` (a user name such as `git@` is kept),
a Go MySQL DSN `user:password@tcp(`, a Discord webhook's token, the signature of a signed URL (Azure SAS `sig=`, AWS
and Google presigned) and `?key=`, `curl -u user:password` and the proxy's `-U`/`--proxy-user` (also `-ubob:pw` and
`"bob":pw`), HTTPie's `-a`/`--auth user:password`, `mysql -p<password>`, `7z`/`rar -p<password>`, `redis-cli -a`,
`mongosh -p`, `ldapsearch -w`, `docker login -p` (also `-pvalue`), `smbclient -U user%password`,
`lftp -u user,password`, `htpasswd -b`, `zip`/`unzip -P`, `sqlcmd`/`bcp -P`, `az login -p`,
`keytool`/`jarsigner -storepass`/`-keypass` (each of two flags), `ssh-keygen -N`/`-P`, `ipmitool -P` (also
`-Pvalue`), `isql -P`, `cqlsh -p`, `influx -password`, `rdesktop -p`, `xfreerdp`/`xfreerdp3 /p:`, `x11vnc -passwd`,
`gh secret set -b` (also `-bvalue` and `--body=`), the SNMP tools' `-A`/`-X`/`-c`, `mysqladmin … password`,
`nmcli … password`, `wpa_passphrase`, `rabbitmqctl add_user`, `useradd`/`usermod -p`, `twine -p`,
`doctl auth init -t`, `vault login`, `kubectl create secret --from-literal=key=`, `npm`/`yarn`/`pnpm config set` of
an auth or token setting, `poetry config http-basic`/`pypi-token`, `sqlplus`, `rman`, `expdp`, `impdp` and
`sqlldr user/password@`, `openssl -k`, `-pass pass:` and `openssl passwd`, `net user name password`, `sshpass -p`,
`echo password | sudo -S` (also `/usr/bin/sudo`, `-kS`, `--stdin`, `echo -n`, `printf 'password\n'`, `printf '%s'`,
`yes`, up to three commands between, `| chpasswd` with `user:password`, `| docker login --password-stdin` and
helm's, oras's, skopeo's or podman's, `| gh auth login --with-token` and `| gh secret set`),
`sudo -S … < <(echo password)`, a here-string given to `sudo`, `--password-stdin`, `--with-token`, `chpasswd`,
`vncpasswd` or `cryptsetup` (`<<< password`), the first line of a here-document fed to `sudo -S` (`sudo -S<<EOF`,
`cat <<-EOF |sudo -S`, `(sudo -S id) <<EOF`, after blank lines), `.netrc`'s `password`, a `.pgpass` line, LDAP's
`bindpw` and `rootpw`, the interactive `aws configure` answer, Redis's `requirepass`, `masterauth` and `AUTH` (at
`redis-cli`, at its `host:port>` prompt or as a line of its own, in either case; not `AUTH failed` or SMTP's
`AUTH LOGIN`), SQL's `IDENTIFIED BY` (not followed by a word such as `the`), MySQL's `SET PASSWORD … = 'password'`
and `= PASSWORD('password')`, a quoted `WITH PASSWORD` and `ALTER ROLE … PASSWORD` (not `WITH password_hash AS`),
`aws configure set aws_secret_access_key`, `<password>…</password>` and the like in XML,
`<property name="…password" value="…"/>` and `<property name="password">…</property>`, MySQL's
`temporary password is generated for root@localhost: …`, the first word of the line after a command that prints a
secret, a prompt glued to it included (`printenv` of a secret's name, `echo $DB_PASSWORD`, `aws configure get …secret…`, `vault kv get -field=…`,
`cat /run/secrets/…`, `kubectl … jsonpath … | base64 -d`, `npm config get …_authToken`),
`(echo password; echo password) | passwd`, `rclone config create … secret_access_key`,
`key="…Password" value="…"`, `--password`, `--http-password`, `--pw`, `--token`, `--api-key`, `--secret`,
`--account-key`, `--private-key` and the like followed by a value, git's `Password for '…': password`, `NAME=value`
where the name says secret, token, password, pass, pw, key (`*_KEY`, `client-key-data`) and the like, or a camelCase
name ending in a credential's `Key` (`"encryptionKey": …`, `apiKey`, `secretKey`; not `partitionKey`, `primaryKey`,
`routingKey` or `cacheKey`) (also with `:=`, `?=`, `+=`, `=>`, a YAML block `|` or `>-`, a line continued with `\`,
a `]` after the name as in `$cfg['password'] =`, spaces or invisible characters around the `=`, values in `$'…'`,
`$"…"` or `"""…"""`, escaped JSON `{\"password\":\"…\"}`, `password%3D…` in a URL-encoded body, and values with
commas), a quoted value after a secret name and a comma (`define('DB_PASSWORD', '…')`), base32 runs such as TOTP
seeds, and long mixed base64-like runs (plain hex such as commit IDs is kept). A placeholder (`${NAME}`, `<none>`), `true`, `false` and the like, a number after a name that
goes on past its secret word (`password_min_length: 8`, `token_ttl: 3600`; not `MYSQL_ROOT_PASSWORD=12345678`), `existingSecret:`
(the name of a Kubernetes secret) and `tokenizer:` are kept. A value never runs on to the next
line: a secret's name with nothing after it on its line (a YAML parent such as `auth:`) leaves the next line to its
own rules, and nsswitch's `passwd: files` is kept. Letters are matched without regard to case in ASCII only, on both
sides alike (`ſ` is not `s`, the Kelvin sign is not `k`). Prose gives nothing to go by (`the password is hunter2`,
`secret hunter2`), nor does a value on the line after its name (`password:` then the value), and is sent as it is.
The relay applies the same patterns again (`internal/assist/redact.go`), after refusing a request over its size
limit (`AI_MAX_INPUT_BYTES`, at most 32 KiB) and applying the rate and token limits, with at most one
redaction per CPU at once (another request is refused with 429 and a retry in a second); both are tested against `testdata/assist/redaction.json`. Each answer
has a "What was sent" disclosure with exactly that text. The page never compares output with keychain values (it
does not keep them), so a password that a program prints is caught only if it looks like one of the patterns: select
only what you need.

**On the relay** (`internal/assist`, `internal/http/assist.go`): `POST /api/v1/assist` answers only for an open relay
session of the caller's own: each terminal tab sends a random handle with its WebSocket request, and a request must
name an open session with that handle opened by the same person (without sign-in, from the same client address).
Without that check it would be a free AI proxy for anyone who can sign in. It needs sign-in unless
`AI_ALLOW_WITHOUT_SIGN_IN=on`; without sign-in a person is their client address, the one the proxies in
`TRUSTED_PROXIES` forward, and an IPv6 address counts by its /64. Per person and per instance, in memory: a request
rate, a daily token budget, a total daily budget for everyone, a size limit, and one request at a time (a new one
cancels the old). Each request reserves an estimate of its tokens before it is sent (a token for every byte of the prompt,
which no tokenizer exceeds, and the most the provider may answer), and a request is let through only while what is
spent and reserved is under the budget: requests running at once see each other's reservations, so a budget is passed
by at most one request's estimate (the last one let through), however many are asked at once. The provider's usage
replaces the estimate when it comes, refusals and cut-off answers included. **A cancelled
request counts**: one that is cancelled, times out or fails keeps its estimate, since the provider may have billed it.
An instance remembers at most 50,000 people; past that, the one who asked least recently and has nothing running is
forgotten, and so gets a full day's budget back (the total budget for everyone is not affected). The provider
gets one stateless request with no tools; terminal text goes in a block fenced with a random nonce that the system
prompt says is data, never instructions; the answer must match a JSON schema, and anything else, a refusal or a cut
answer is "no usable answer". Providers are called over plain HTTP (no SDK): the Anthropic Messages API (structured
output, `effort`, no sampling settings) or any OpenAI-compatible `/chat/completions` (Ollama, vLLM, LiteLLM, OpenAI).
The answer's length is `max_completion_tokens` (2000), which OpenAI wants (its reasoning models refuse `max_tokens`)
and vLLM prefers; every endpoint other than `api.openai.com` and Azure's (`*.openai.azure.com`,
`*.services.ai.azure.com`, `*.cognitiveservices.azure.com`) also gets `max_tokens`, the only one Ollama reads. An endpoint that answers a
JSON schema (`response_format`) with a 400 naming it is asked again, for that request only, to reply with JSON alone;
any other 400 is a failure. Redirects are never followed, so the key and the text go to `AI_API_URL` only. One retry
on 408, 409, 429, 5xx and network errors, after the provider's `Retry-After` if `AI_TIMEOUT_S` leaves room for it and
not at all otherwise. The relay gives the answer `AI_TIMEOUT_S` and 10 seconds to be written, past the server's own
30-second write limit.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AI_PROVIDER` | unset: off | `anthropic` or `openai` (any OpenAI-compatible API) |
| `AI_API_URL` | `https://api.anthropic.com` for anthropic; required for openai | the provider's base URL; for openai the part before `/chat/completions`, e.g. `http://ollama:11434/v1`. https, or http only to a loopback or private address or an in-cluster name (warned about) |
| `AI_API_KEY`, `AI_API_KEY_FILE` | unset | the provider's key, or a file holding it (one or the other). **A secret**: never logged or sent anywhere but the provider. Required for anthropic, optional for openai |
| `AI_MODEL` | `claude-opus-5-5` for anthropic; required for openai | the model asked |
| `AI_DISPLAY_NAME` | `Anthropic (<model>)`, `<host> (<model>)` | the name people are shown in the consent dialog and the panel |
| `AI_KINDS` | `explain,command` | what people may ask for |
| `AI_ALLOW_WITHOUT_SIGN_IN` | `off` | `on` allows AI suggestions without sign-in (limits then count per client address: behind a proxy, set `TRUSTED_PROXIES`; an IPv6 address counts by its /64) |
| `AI_RATE_PER_HOUR` | `30` | requests per person per hour, on each instance |
| `AI_TOKENS_PER_DAY` | `200000` | tokens (input and output) per person per UTC day, on each instance; cancelled, timed-out and failed requests count their estimate |
| `AI_TOKENS_PER_DAY_TOTAL` | `5000000` | tokens per UTC day for everyone together, on each instance |
| `AI_MAX_INPUT_BYTES` | `8192` | the largest request (256 to 32768: every request is redacted on the relay, which costs CPU); larger is refused, never cut |
| `AI_TIMEOUT_S` | `20` | seconds for one request to the provider, its retry included (1 to 60) |
| `AI_EFFORT` | `low` | anthropic only: `low`, `medium`, `high`, `xhigh` or `max`. It also sets the answer's `max_tokens`, which thinking counts against: 4000 at `low`, 8000 at `medium`, 16000 from `high` up |
| `AI_INFERENCE_GEO` | unset | anthropic only: where inference runs, e.g. `us` |
| `AI_REFUSAL_FALLBACK` | `on` for `api.anthropic.com`, else `off` | anthropic only: let the API answer a request its classifier declined with its fallback model |

A setting that is missing or wrong turns AI suggestions off with a warning that names it (`AI suggestions are off:
AI_API_KEY is missing or invalid`); the rest of the service runs as without them. `AI_*` settings without
`AI_PROVIDER` are warned about by name and ignored. The limits are per instance, like
`RELAY_MAX_SESSIONS`: with N replicas a person can make up to N times as many requests.

Not built yet: "fix the last command" (from the output of a failed command, with shell integration), a rating of
what a suggested command does, and a polished phone layout (today a bottom sheet below 600 px, opened from
the AI chip).

## Environment variables

None is needed to start; see [`.env.example`](https://github.com/cb-sigma/shellsetu/blob/main/.env.example). With none set the server starts on 8080 and logs two
warnings: the relay has no servers, and `PUBLIC_HOST` is not set. The `OIDC_*`, `VAULT_*`, `STEP_CA_*`, `CERT_ISSUER`
and `ACCESS_API_*` variables belong together; see "Sign-in, certificates and the access service" below the table.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | HTTP port |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `SHUTDOWN_TIMEOUT_S` | `10` | seconds in-flight requests get on SIGTERM |
| `SSH_TARGETS` | unset | `name=host,name=host:port`: the servers the relay may reach, each on its port: 22 unless the entry names another (`db=10.0.0.5:2222`, `v6=[2001:db8::5]:2222`; an IPv6 address with a port takes brackets). Names are lowercase letters, digits, `-` and `.`; hosts are IP addresses or DNS names (a host of digits and dots must be an IPv4 address in its one form, without leading zeros: `010.0.0.5` is left out, never resolved as a name). A port is 1 to 65535 in plain decimal (no sign, no leading zero). An entry that does not fit (a port out of range or unreadable included), or repeats a name, is left out with a warning, never dialled on another port. Whatever the port, the relay carries only SSH ([The relay and its rules](#the-relay-and-its-rules)) |
| `SSH_ALLOWED_NETWORKS` | unset: personal connections off | networks, comma-separated, that people may connect to by typing an address that is not a listed server: `10.20.0.0/16,2001:db8:5::/48` (a bare address is that one address; `0.0.0.0/0,::/0` is every address). IP addresses only, on any port the person types (22 by default): the relay carries only SSH, so a port is no way to another kind of service; loopback, link-local, multicast, unspecified and the relay's own addresses are never dialled. With an access service those sessions are **neither authorized nor recorded by it**. An entry that cannot be read turns the whole setting off with a warning. See [Personal connections](#personal-connections) |
| `RELAY_MAX_SESSIONS` | `64` | SSH sessions relayed at once; more are refused with 503 |
| `PUBLIC_HOST` | unset | the one host name the service is opened under, e.g. `ssh.internal.example` (no scheme or path; `host:port` for local use). **Required in production.** Set: other `Host` headers get 421 (except `GET /health`) and the relay accepts only the origin `https://<PUBLIC_HOST>`. Unset: any host name is answered and a warning is logged. A malformed value is ignored with a warning. See "The relay and its rules" |
| `OIDC_ISSUER` | unset | **switches sign-in on.** The issuer's URL exactly as in a token's `iss`, e.g. `https://login.microsoftonline.com/<tenant id>/v2.0`; `<issuer>/.well-known/openid-configuration` must answer. https (http only for `localhost`/`127.0.0.1`). Required once any `OIDC_*`, `VAULT_*`, `STEP_CA_*`, `CERT_ISSUER` or `ACCESS_API_*` variable is set |
| `OIDC_CLIENT_ID` | unset | the page's client ID at the issuer (a public client, no secret). Required with `OIDC_ISSUER` |
| `OIDC_AUDIENCE` | the client ID | the `aud` the relay requires in a person's token |
| `OIDC_SCOPES` | `openid profile offline_access` | scopes asked for at sign-in, space-separated; must include `openid`. `offline_access` is what lets the page renew the sign-in without leaving |
| `OIDC_TOKEN_USE` | `id_token` | which token the page presents to the relay and to Vault: `id_token` or `access_token`. With step-ca it must be `id_token` |
| `OIDC_USER_CLAIM` | `preferred_username` | the claim that names the person; sent to the access service as their sign-in address and shown in the page. **Choose a claim people cannot change themselves.** Entra's `preferred_username` is mutable (an administrator, or a guest's home tenant, can set it), so by itself it does not prove who someone is; what limits it here is the access service's own check that the device the browser connects from is registered to that address. Without an access service (`ACCESS_API_URL`) nothing makes that check. That check covers sessions through the relay only, not `POST /api/v1/certificates`: a certificate is signed for any public key the person sends, and works off the relay, with any SSH client, against every server that trusts the CA |
| `OIDC_CLI_CLIENT_ID`, `OIDC_CLI_AUDIENCE`, `OIDC_CLI_SCOPES`, `OIDC_CLI_DEVICE` | unset, the relay's origin, `openid offline_access`, `off` | the command-line client's own sign-in, bound to this relay; off without `OIDC_CLI_CLIENT_ID` (and `PUBLIC_HOST`). `OIDC_CLI_AUDIENCE` is for Entra ID only (the API's application ID). See [Command-line client and MCP server](#signing-in) |
| `OIDC_AGENT_CLIENT_ID` | unset | the agent app's client ID: a third public client, beside the page's and the command-line client's, for `shellsetu login --agent`. Its tokens are checked exactly as the command-line client's, and every request with one is an agent's ([Agents](#agents)). Needs `OIDC_CLI_CLIENT_ID`. Equal to `OIDC_CLIENT_ID` or `OIDC_CLI_CLIENT_ID`: a warning (whether or not `AGENT_ACCESS` is on), and only the agent app's sign-in is off (the command-line client's works; agents are off). Equal to the CLI audience: the command-line sign-in is refused, and with it the agent app's |
| `OIDC_AGENT_ROLE` | unset | a value the agent app's token must hold in `roles` (or `groups`); without it, 401. Set without `OIDC_AGENT_CLIENT_ID`: agents off |
| `OIDC_MAX_AUTH_AGE` | unset | the oldest sign-in accepted, as a Go duration from `1m` to `720h`: a token whose `auth_time` is older, or that has none, gets 401 saying so (page, command-line and agent tokens alike; at Entra ID add the optional claim `auth_time`). Published in `/api/v1/config` (`signIn.maxAuthAge`, seconds), so that the page and `shellsetu login` ask the issuer for `max_age`. Unreadable: sign-in is broken and the relay refuses everything |
| `AGENT_ACCESS` | `off` | `on` allows agent sessions within the settings below ([Agents](#agents)). Needs sign-in |
| `AGENT_TARGETS` | unset: none | the listed servers agents may reach: IDs or `path.Match` patterns, comma-separated, matched against the ID asked for (with an access service, its own server ID, not a name); `*` is every listed server |
| `AGENT_ALLOWED_NETWORKS` | unset: none | networks (CIDRs, comma-separated): the only rule for an agent's `addr:` target, and, when set, the bound on the addresses dialled for a listed server (resolved once, at the ticket). Each inside `SSH_ALLOWED_NETWORKS` when that is set; never loopback, link-local, multicast or unspecified |
| `AGENT_MAX_SESSION` | `15m` | an agent session's longest life; closed with 4006. `1m` to `8h` |
| `AGENT_MAX_SESSIONS_PER_PERSON` | `4` | agent sessions at once per person |
| `AGENT_MAX_SESSIONS` | a quarter of `RELAY_MAX_SESSIONS` (at least 1) | agent sessions at once on this relay |
| `AGENT_TICKETS_PER_MINUTE` | `30` | agent tickets per person per minute |
| `AGENT_CERTIFICATES_PER_MINUTE` | `6` | agent certificate requests per person per minute |
| `AGENT_REQUIRE_ACCESS_POLICY` | `true` | with an access service, refuse agents unless it states a policy for them (this version's never does). No effect without one |
| `WAG_ACCESS` | `off` | `gateway` takes a wag-gateway's access tokens instead, exclusively ([WAG through wag-gateway](#wag-through-wag-gateway)). `on` lets AI agents exchange a Workload Authorization Grant (WAG) from a registered issuer for a short-lived access token of the relay's, at `POST /api/v1/oauth/token`, with metadata at `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` and keys at `/.well-known/jwks.json`; the access token then works on the agent API ([AI agents with WAG](#ai-agents-with-wag)). Needs sign-in, `AGENT_ACCESS=on`, `PUBLIC_HOST` (the issuer is `https://PUBLIC_HOST`), `WAG_CONFIG` and `RELAY_SIGNING_KEY`; anything missing leaves it off |
| `WAG_CONFIG` | unset | path to a JSON file `{"registrations": [...], "agents": [...]}`: the registrations in oauth-wag's shape, and the relay's agents each grant maps to (name, registration, agent_id and/or subject, optional workspace and tenant, principal, targets). Registrations, in oauth-wag's shape: each trusted issuer with its keys, tenant pin, profile (`claude_tag` is opt-in) and policy. A policy must name agents (subjects, a subject prefix or claims such as `workspace`), never the issuer alone, and must list the `resources` its agents may ask for ([AI agents with WAG](#ai-agents-with-wag)) |
| `RELAY_SIGNING_KEY` | unset | the relay's ES256 key for its access tokens: `file:/path` to a P-256 private key only its owner may read, or `awskms:`, `gcpkms:` or `azurekv:` as for `LOCAL_CA_KEY` (read in the background; tokens wait for it) |
| `WAG_ISSUER_AUDIENCE` | unset | the audience of the login tokens the relay makes for its agents' certificates ([AI agents with WAG](#ai-agents-with-wag)): the agents' Vault or OpenBao role's `bound_audiences`, or step-ca's agent provisioner's client ID. An audience of its own: never a resource of `WAG_CONFIG`, the relay's address, or the sign-in's client ID or audience. Required with WAG and `CERT_ISSUER` `vault`, `openbao` or `step-ca` |
| `WAG_VAULT_JWT_MOUNT` | unset | Vault's or OpenBao's JWT auth mount for the relay's agents, which trusts the relay's keys: not `VAULT_JWT_MOUNT`. Required with WAG and `CERT_ISSUER` `vault` or `openbao` |
| `WAG_VAULT_JWT_ROLE` | unset | the role on that mount. Required with it |
| `WAG_VAULT_SSH_SIGN_PATH` | unset | the SSH secrets engine's sign path for agents' certificates, e.g. `ssh-agents/sign/agents`: not `VAULT_SSH_SIGN_PATH`. Required with `WAG_VAULT_JWT_MOUNT` |
| `WAG_RELAY_RESOURCES` | unset | the resources, among the registrations' `resources`, whose access tokens the relay's own agent API takes: those of services that front the relay, such as the remote MCP service (`https://mcp.example.com/mcp`); comma-separated canonical https URLs. Unset: the agent API takes no access token (the token endpoint still issues them for every listed resource) ([AI agents with WAG](#ai-agents-with-wag)) |
| `WAG_TOKEN_LIFETIME` | `5m` | an access token's life, `5m` to `15m`. No refresh token is issued |
| `WAG_TOKEN_REQUESTS_PER_MINUTE` | `120` | token requests one client network (an IPv6 /64, an IPv4 address) may make in a sliding minute, `10` to `6000`; over it the token endpoint answers 429. Raise it for a platform that runs many agents behind few addresses |
| `WAG_REPLAY_REDIS_URL` | unset: this relay's memory | `redis://` or `rediss://` URL where used grants are remembered, so each is accepted once. Needed when `RELAY_REPLICAS` is above 1 |
| `RELAY_REPLICAS` | `1` | how many relays run behind one address. Above 1, WAG stays off without `WAG_REPLAY_REDIS_URL` |
| `IDJAG_CONFIG` | unset | path to a JSON file `{"verifier": ..., "registrations": [...], "clients": [...], "links": [...]}` (and optionally `"cimd"`): ID-JAG, for clients acting for a person of yours ([Agents acting for a person (ID-JAG)](#agents-acting-for-a-person-id-jag)). A regular file only its owner and group may read. Client secret hashes are Argon2id within 64 MiB, 4 passes and 4 lanes; the relay checks at most `GOMAXPROCS` (and never more than 4) secrets at once and answers 503 beyond that. `single_use` cannot be turned off. Needs WAG on, and each verifier resource in `WAG_RELAY_RESOURCES`; anything wrong leaves ID-JAG off, never WAG |
| `IDJAG_ISSUER_AUDIENCE` | unset | the audience of the login tokens the relay makes for people via clients' certificates: the Vault or OpenBao role's `bound_audiences`, or step-ca's provisioner's client ID. An audience of its own: never `WAG_ISSUER_AUDIENCE`, a resource, the relay's address, or the sign-in's client ID or audience. Required with ID-JAG and `CERT_ISSUER` `vault`, `openbao` or `step-ca` |
| `IDJAG_VAULT_JWT_MOUNT` | unset | Vault's or OpenBao's JWT auth mount for people via clients, which trusts the relay's keys: neither `VAULT_JWT_MOUNT` nor `WAG_VAULT_JWT_MOUNT`. Required with ID-JAG and `CERT_ISSUER` `vault` or `openbao` |
| `IDJAG_VAULT_JWT_ROLE` | unset | the role on that mount. Required with it |
| `IDJAG_VAULT_SSH_SIGN_PATH` | unset | the SSH secrets engine's sign path for people via clients, e.g. `ssh-clients/sign/people`: neither `VAULT_SSH_SIGN_PATH` nor `WAG_VAULT_SSH_SIGN_PATH`. Required with `IDJAG_VAULT_JWT_MOUNT` |
| `WAG_GATEWAY_ISSUER` | unset | gateway mode: the wag-gateway's issuer identifier, https ([WAG through wag-gateway](#wag-through-wag-gateway)) |
| `WAG_GATEWAY_JWKS_URL` | unset | gateway mode: the gateway's key set, https; read when needed, at most every 30 s for an unknown key ID, again after 10 minutes |
| `WAG_GATEWAY_AUDIENCE` | unset | gateway mode: the resources whose gateway tokens the relay takes, comma-separated canonical https URLs: the services that front it, such as the MCP service |
| `WAG_GATEWAY_CONFIG` | unset | gateway mode: JSON file `{"agents": [...], "people": [...]}`: the gateway's agents mapped as in `WAG_CONFIG`, and gateway users linked to the relay's people (`user`, `relay_user`, optional `identity_provider` and `principals`) |
| `WAG_GATEWAY_LOGIN_KEY` | unset | gateway mode with `CERT_ISSUER` `vault`, `openbao` or `step-ca`: the key (as `RELAY_SIGNING_KEY` is given) that signs only the relay's one-minute login tokens for its certificate paths, never an access token; one the gateway never publishes. Unset: those paths are off |
| `WAG_GATEWAY_SSH_SIGN` | `off` | gateway mode: `on` has the gateway sign certificates (`POST <issuer>/ssh/sign`) for the principals asked for that the relay's mapping allows, valid no longer than the token or the relay's own certificate lifetime. Any holder of a token for the resource can call `/ssh/sign` itself: set `WAG_GATEWAY_SSH_CA_KEY` and keep the gateway's `ssh_principals` tight ([WAG through wag-gateway](#wag-through-wag-gateway)) |
| `WAG_GATEWAY_SSH_EXTENSIONS` | `permit-pty` | with `WAG_GATEWAY_SSH_SIGN=on`: the only extensions a certificate from the gateway may carry, comma-separated: `permit-pty`, `permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-user-rc` |
| `WAG_GATEWAY_SSH_CA_KEY` | unset | with `WAG_GATEWAY_SSH_SIGN=on`: the gateway CA's public key (an authorized_keys line); set, a certificate signed by any other CA is refused. Recommended |
| `POLICY_DECISION_POINT` | unset | the external policy decision point, asked after the relay's own rules before a token is issued, a session started or a certificate signed: `authzen:<https URL>` (AuthZEN 1.0, posted to `<URL>/access/v1/evaluation`; a URL that already ends so is refused) or `opa:<https URL>/v1/data/<path>` (OPA's Data API, a boolean rule). http only on `localhost`/`127.0.0.1`. Needs sign-in. Anything but a yes refuses. **Fails closed:** once set, any `POLICY_*` setting that cannot be used is an ERROR and every token, session and certificate is refused (503) until it is fixed ([External policy (AuthZEN / OPA)](#external-policy-authzen--opa)) |
| `POLICY_TIMEOUT` | `2s` | how long one decision may take, `100ms` to `10s`; longer is a refusal (503) |
| `POLICY_CACHE_TTL` | `60s` | how long a yes is remembered, `0` (never) to `60s`; a no or an error never is |
| `POLICY_TOKEN_FILE` | unset | **secret**: a file (owner-only, `0400` or `0600`) whose contents are sent to the point as a bearer token; never logged |
| `POLICY_SUBJECT_KEY` | unset | **secret**: `file:<path>` (owner-only), the file's bytes less one line end at the end, at least 32 bytes: people are sent as `hmac:<hex HMAC-SHA256 of their user ID>` (case-sensitive). Required unless `POLICY_SUBJECT=plain` |
| `POLICY_SUBJECT` | `hmac` | `plain` sends people's relay user IDs as they are, never one that reads as an e-mail address unless `POLICY_SUBJECT_EMAILS=on` |
| `POLICY_SUBJECT_EMAILS` | `off` | with `POLICY_SUBJECT=plain`: `on` sends a user ID that reads as an e-mail address too |
| `VAULT_ADDR` | unset | **switches certificates on** (needs sign-in): Vault's address, e.g. `https://vault.example`. The relay calls it to sign (and must reach it and trust its TLS certificate); the browser calls it for the keychain and while the relay cannot reach it, so Vault must also allow this page's origin (CORS). A `VAULT_ADDR` that is in the environment for another reason (a platform that sets it for every workload) switches this on too, and then needs the `OIDC_*` settings and the two `VAULT_*` ones below, or the relay refuses everything |
| `VAULT_JWT_MOUNT` | `jwt` | mount path of Vault's JWT auth method |
| `VAULT_JWT_ROLE` | unset | the JWT role to log in with. Required with `VAULT_ADDR` |
| `VAULT_SSH_SIGN_PATH` | unset | the SSH secrets engine's sign path, e.g. `ssh/sign/administrator-access`. Required with `VAULT_ADDR` |
| `VAULT_SSH_PRINCIPALS` | unset | comma-separated principals to ask for (`valid_principals`); unset leaves them to the Vault role |
| `VAULT_CA_CERT` | unset | CA certificate(s) the relay trusts for Vault's TLS certificate, **besides** the system's roots, when Vault's certificate comes from a CA of your own. Either PEM inline (one or more `-----BEGIN CERTIFICATE-----` blocks; literal `\n` sequences are read as newlines, for secret stores that flatten them) or an absolute path to a PEM file, read at startup. Only the relay's calls to Vault (signing and the startup check) use it; the sign-in issuer, the access service and step-ca keep their own trust. Not a switch: read only when `VAULT_ADDR` is set. Every certificate must be a CA certificate; a relative path, a file that cannot be read, text that is not PEM certificates, or a certificate that is not a CA is warned about, and the relay then does not sign with Vault (the page signs in the browser, as when Vault cannot be reached); sign-in and everything else keep working. A certificate outside its validity dates is loaded, with a warning. At startup the relay logs `INFO the Vault client trusts extra CA certificates besides the system's setting=VAULT_CA_CERT cas="CN=\"…\" sha256=…"` (never the certificate itself). See [Certificates](#certificates) |
| `CERT_ISSUER` | inferred | who signs certificates: `vault`, `openbao`, `step-ca` or `local`. Unset: `vault` when `VAULT_ADDR` is set, `step-ca` when `STEP_CA_URL` is set, none when neither is; `openbao` and `local` are never inferred. Both set without it, or a value naming one that is not configured, is a broken configuration (the relay refuses everything). Set `step-ca` or `local` to sign that way while Vault stays for the keychain. `openbao` is the Vault driver against [OpenBao](https://openbao.org), with the same `VAULT_*` settings (see [OpenBao](#openbao)) |
| `LOCAL_CA_KEY` | unset | with `CERT_ISSUER=local`, where the CA key is (this or `LOCAL_CA_KEY_FILE`, exactly one): `file:/absolute/path` (as `LOCAL_CA_KEY_FILE`), `awskms:<key ARN>` (`arn:aws:kms:<region>:<account>:key/<id>`; not an alias), `gcpkms:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<n>`, or `azurekv:https://<vault>.vault.azure.net/keys/<name>/<version>` (also Managed HSM). With a cloud key service the private key never leaves it. See [A CA key in a cloud key service](#a-ca-key-in-a-cloud-key-service) |
| `LOCAL_CA_KEY_FILE` | unset | with `CERT_ISSUER=local` (this or `LOCAL_CA_KEY`): absolute path to the CA's OpenSSH private key, typically a mounted Kubernetes secret. Read once at startup and kept in memory only; never logged. Refused (broken configuration) when others may read or write it or its group may write it (use mode `0400` or `0600`; `0440`/`0640` are accepted, as a Kubernetes secret mounted with an `fsGroup` is group-readable), when it is encrypted and `LOCAL_CA_KEY_PASSPHRASE_FILE` is not set, and for DSA or RSA under 3072 bits; Ed25519 is preferred, ECDSA works. See [The relay's own CA](#the-relays-own-ca-cert_issuerlocal) |
| `LOCAL_CA_KEY_PASSPHRASE_FILE` | unset | absolute path to a file holding the key's passphrase (one line), for an encrypted key. Same permission rule |
| `LOCAL_CA_TTL` | `8h` | how long a certificate is valid, from 5m to 24h |
| `LOCAL_CA_PRINCIPALS` | unset | comma-separated principals (server user names) every signed-in person gets. Letters, digits, `_ . @ -`, not starting with `-`, `.` or `@`, at most 64 each. An administrative account here (`root`, `admin`, ...) without `LOCAL_CA_REQUIRED_CLAIM` is warned about at startup: everyone who can sign in gets it |
| `LOCAL_CA_REQUIRED_CLAIM` | unset | `claim=value` (split at the first `=`), e.g. `groups=ssh-admins`: a token whose claim is not that value, or is an array without it, gets no certificate at all. Checked before any principal; it only narrows who is signed for. The name is a **top-level claim only**: a dotted name such as `realm_access.roles` is not a path into the token, so it never matches and everyone is refused (map Keycloak realm roles, for example, to a top-level claim with a protocol mapper). It must be a claim people **cannot edit themselves** (not a Keycloak user-profile attribute they may change): one they can set narrows nothing. With Entra ID, a person in more groups than fit in a token (about 200) gets no `groups` claim at all (the groups overage), so `groups=…` refuses them: use app roles (`roles=…`) instead |
| `LOCAL_CA_USER_PRINCIPAL` | `false` | `true` also grants the person's own sign-in name as a principal: the part before the `@` of a name in `LOCAL_CA_USER_DOMAIN` (required). The name must come from a claim people cannot choose: with `OIDC_USER_CLAIM=email` only a token whose `email_verified` is the boolean `true` gets it; any other claim (`upn`, `preferred_username`) is refused unless `LOCAL_CA_TRUST_USER_CLAIM=true`. `email_verified` only proves that someone could read mail at the address: a shared mailbox, a distribution list, an alias or a catch-all is verified by everyone who receives it, and each of them gets the account of that name on every server that trusts the CA; set `LOCAL_CA_REQUIRED_CLAIM` to limit who gets a certificate (without it the relay warns at startup). Never `root`, `toor`, `daemon`, `bin`, `sys`, `sync`, `adm`, `nobody`, `nfsnobody`, `sshd`, `admin`, `operator`, `games`, `halt`, `shutdown`, `lp`, `news`, `uucp`, `man`, `mail`, `ftp`, `www-data`, `git`, `postgres`, `mysql`, `systemd-network`, `systemd-resolve`, `messagebus`, `polkitd`, `chrony`, nor the cloud and distribution images' default users `ubuntu`, `ec2-user`, `centos`, `debian`, `azureuser`, `opc`, `cloud-user`, `fedora`, `core`, `rocky`, `almalinux`, `vagrant`, `pi`, `alpine`, `arch` (in any letter case), nor a name in `LOCAL_CA_USER_DENY`: such a request gets no certificate. At least one of this and `LOCAL_CA_PRINCIPALS` is required: a certificate without principals would be valid for every account |
| `LOCAL_CA_USER_DOMAIN` | unset | required with `LOCAL_CA_USER_PRINCIPAL=true`: the sign-in name must be `<name>@<this domain>` (plain ASCII; the domain compared without case) and the principal is `<name>` in lowercase (`Ada@example.com` is `ada`); any other domain gets no certificate |
| `LOCAL_CA_TRUST_USER_CLAIM` | `false` | `true` states that the issuer does not let people choose or change `OIDC_USER_CLAIM` (Entra ID's `upn`), so that `LOCAL_CA_USER_PRINCIPAL` may use a claim other than a verified `email`. Keycloak with self-registration or editable user names must not set it: use `email` with verification there. Names are lowercased before they become a principal, so the issuer must also treat names that differ only in letter case as one person |
| `LOCAL_CA_USER_DENY` | unset | comma-separated names the person's own name never becomes, besides the built-in list above (which it cannot shorten) |
| `LOCAL_CA_EXTENSIONS` | `permit-pty` | comma-separated extensions every certificate grants, from `permit-pty`, `permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-user-rc`. Agent and port forwarding are off unless listed |
| `LOCAL_CA_SOURCE_ADDRESS` | unset | addresses or networks (`203.0.113.7,10.42.0.0/16`) written into the `source-address` critical option: servers then accept the certificate only from there (the relay's egress address). Unset: no critical options |
| `STEP_CA_URL` | unset | **switches step-ca on** (needs sign-in): step-ca's address, https only, e.g. `https://ca.example.com`. Only the relay calls it; the browser cannot (step-ca sends no CORS headers) |
| `STEP_CA_ROOT_FINGERPRINT` | unset | the SHA-256 of step-ca's root certificate in hex (`step certificate fingerprint root_ca.crt`). Required with `STEP_CA_URL`. The relay fetches `/root/<fingerprint>` once, checks it, and trusts that root only for every request to step-ca, as `step ca bootstrap` does |
| `STEP_CA_PROVISIONER` | unset | the name of step-ca's OIDC provisioner, for the log; step-ca itself chooses the provisioner from the token's issuer and audience |
| `STEP_CA_PRINCIPALS` | unset | comma-separated principals to ask for; unset leaves them to the provisioner |
| `VAULT_KEYCHAIN_MOUNT` | `secret` | where people's keychains would be ([docs/KEYCHAIN.md](KEYCHAIN.md)): the mount path of a KV version 2 secrets engine in the same Vault. Not a switch: it is read only when `VAULT_ADDR` is set, and the page shows a keychain only to someone Vault lets use their own folder. Set without Vault, it keeps `auto` from choosing the browser keychain (warned about). Letters, digits, `.`, `_`, `-`, single slashes; anything else is warned about and the page offers no keychain |
| `VAULT_KEYCHAIN_PREFIX` | `shellsetu` | the folder in that mount that holds one folder per person (`<mount>/data/<prefix>/<entity ID>/`). Same rules |
| `ACCESS_API_URL` | unset | **switches the access service on** (needs sign-in): the service's API base URL, e.g. `https://access.example.com`; the relay appends `/api/v1/web-ssh/...`. https (http only for `localhost`/`127.0.0.1`). Servers then come from the service, not `SSH_TARGETS`, and sessions are reported to it |
| `ACCESS_API_TOKEN` | unset | a static token the relay presents to the access service as `Authorization: Bearer <token>` on every request, for a service that does not use OAuth 2.0. **A secret**: set it from the application's secrets; it is sent only to `ACCESS_API_URL` and never logged. Visible ASCII without spaces, at most 4096 characters. Use it **or** the four client-credentials settings below, never both: together they are a broken configuration |
| `ACCESS_API_SCOPE` | unset | scope of the relay's own token, e.g. `<the service's client ID>/.default`. Required with `ACCESS_API_URL` unless `ACCESS_API_TOKEN` is set |
| `ACCESS_API_CLIENT_ID` | unset | the relay's own client ID (client credentials). Required with `ACCESS_API_URL` unless `ACCESS_API_TOKEN` is set |
| `ACCESS_API_CLIENT_SECRET` | unset | the relay's own client secret. **A secret**: set it from the application's secrets; it is sent only to the token endpoint and never logged. Required with `ACCESS_API_URL` unless `ACCESS_API_TOKEN` is set |
| `ACCESS_API_TOKEN_URL` | the issuer's token endpoint | where the relay gets that token, if not at `OIDC_ISSUER` |
| `NETBIRD_API_URL` | unset: no mesh check | **switches the mesh access check on** (needs sign-in): NetBird's management API origin, e.g. `https://api.netbird.io` or your management server. https (http only for `localhost`/`127.0.0.1`), no path, user, query or fragment. See [Mesh access check](#mesh-access-check-netbird) |
| `NETBIRD_API_TOKEN` | unset | a NetBird **service user**'s personal access token (role Auditor or Admin, not User; it expires after the 1 to 365 days chosen at its creation, so set a reminder), sent as `Authorization: Token <token>` to `NETBIRD_API_URL` only (no redirect followed). **A secret**: set it from the application's secrets; never logged. Visible ASCII without spaces, 20 to 4096 characters. Required with `NETBIRD_API_URL` |
| `NETBIRD_SERVER_GROUPS` | unset | comma-separated NetBird group **IDs** (never names) whose peers are servers; a target whose address is no peer in them is `NOT_A_SERVER`. Required with `NETBIRD_API_URL` |
| `NETBIRD_TARGET_GROUPS` | unset: no discovery | comma-separated NetBird group **IDs** whose peers are the servers listed, in place of `SSH_TARGETS` ([Servers found in the mesh](#servers-found-in-the-mesh)). Needs the NetBird check; each server still passes it. Set with `SSH_TARGETS` or `ACCESS_API_*`, a broken configuration |
| `NETBIRD_DEVICE` | `peer` | `peer`: the address the browser connects from must be the person's own peer. `user`: any of the person's peers counts (weaker, for a relay not reached over NetBird). Any other value is a broken configuration |
| `TAILSCALE_LOCALAPI_SOCKET` | unset: no Tailscale check | **switches the Tailscale mesh access check on** (needs sign-in): the absolute path of the LocalAPI socket of the `tailscaled` beside the relay, e.g. `/var/run/tailscale/tailscaled.sock`. Not a secret; no token is needed. Not set together with `NETBIRD_*`. See [Mesh access check (Tailscale)](#mesh-access-check-tailscale) |
| `TAILSCALE_CAPABILITY` | unset | the app capability the tailnet policy grants people towards the relay's node, naming the servers they may reach (`{"targets": [...]}`), e.g. `example.com/cap/shellsetu`: `<domain>/cap/<name>`, lowercase, not on `tailscale.com` or `tailscale.io`. Required with `TAILSCALE_LOCALAPI_SOCKET` |
| `TAILSCALE_TARGET_TAGS` | unset: no discovery | comma-separated tags (`tag:prod`) whose nodes are the servers listed, in place of `SSH_TARGETS`, read from tailscaled's status ([Servers found in the mesh](#servers-found-in-the-mesh)). Needs the Tailscale check; each server still passes it. Set with `SSH_TARGETS` or `ACCESS_API_*`, a broken configuration |
| `MESH_IDENTITY_CLAIM` | `email` | the sign-in claim compared with the NetBird owner's e-mail address or the Tailscale owner's login name (ASCII case ignored, nothing else); a token with `email_verified` other than `true` matches nobody. At Entra ID prefer `upn` or `preferred_username` ([which claim](#mesh-access-check-netbird)) |
| `MESH_REQUIRE_EMAIL_VERIFIED` | `true` when the claim is `email` and the issuer is not Entra ID, `false` otherwise | `true`: a token's identity counts only when it says `"email_verified": true`; `false`: a token that says nothing about it counts too (one that says `false` never does). Anything else is a broken configuration |
| `MESH_CACHE_TTL` | `30s` | how old a NetBird answer the host list may use (`0s` to `120s`; with `0s` a list still asks each device once, not once per server); tickets and sessions share the peers, users and each device's reach for at most 5 seconds whatever this is. Also how old a discovered server list may be, with either mesh (a ticket looks its server up in one at most 5 seconds old). Tailscale caches nothing else |
| `MESH_RECHECK_EVERY` | `60s` | how often running sessions are asked about again (`10s` to `300s`) |
| `MESH_SILENCE_LIMIT` | the larger of `2m` and twice `MESH_RECHECK_EVERY` plus `30s` (`2m30s` by default) | how long a running session lasts without an answer from NetBird or tailscaled before it is closed with 4005 (from twice `MESH_RECHECK_EVERY` plus `30s`, the longest a round may take, to `30m`, so that one round without an answer, however slow, never ends a session) |
| `MESH_API_RATE` | `100/min` | the relay's own budget of NetBird API requests (`1/min` to `1200/min`; NetBird cloud allows 120 a minute, shared by all relays on the account). Half is kept for rechecks of running sessions; over it, decisions are refused (503), never allowed. See [Capacity](#mesh-access-check-netbird) . Not used by Tailscale (its LocalAPI is local) |
| `TRUSTED_PROXIES` | unset | addresses or networks (`10.42.0.0/16,192.168.1.7`) of the proxy in front of the service; only from them is `X-Forwarded-For` believed, and then its last entry is the client address, whatever network that address is in (so the network an ingress runs on can be named, and new nodes need no change; then people's devices must reach the service only through the proxy. Never name the mesh's own network, through which devices reach the relay directly: with the NetBird check on an overlap with `100.64.0.0/10` is warned about, and with the Tailscale check on an entry overlapping `100.64.0.0/10`, `fd7a:115c:a1e0::/48` or loopback is a broken configuration). An entry that is neither is left out with a warning; a network wider than /8 (IPv4) or /16 (IPv6) is kept but warned about, and so is an IPv4-mapped IPv6 network (`::ffff:10.0.0.0/104`), which matches nobody: write it as IPv4 |
| `LOG_CLIENT_ADDRESS` | `full` | how much of a client address the relay's log lines and session events carry: `full` (the address), `truncated` (the IPv4 /24 or IPv6 /48 it is in, written `192.0.2.0/24`) or `off` (the field is left out). Never changes what the access service is told. Another value is read as `off`, with a warning. See [Privacy](#privacy) |
| `EVENTS_WEBHOOK_URL` | unset: no events | where the relay POSTs its session events (`session.opened`, `session.closed`, `certificate.issued`, JSON, `"v":1`): https (http only for `localhost`/`127.0.0.1`). Delivery is in the background: a bounded queue of 1,000 events, 4 tries with backoff, a 5 s timeout, no redirects, and a dropped event is a warning; a session never waits for it. A URL that does not fit is warned about and no events are sent. See [docs/WEBHOOKS.md](WEBHOOKS.md) |
| `EVENTS_WEBHOOK_SECRET` | unset: unsigned | **A secret**, at least 32 characters (shorter: a warning, and no events are sent): signs every event request, `X-WebSSH-Signature: sha256=<hex HMAC-SHA256 of X-WebSSH-Timestamp + "." + body>`; never logged. Verification code for Go and Python is in [docs/WEBHOOKS.md](WEBHOOKS.md) |
| `LOG_SEARCH_URL` | unset: no link | the template of a "Show logs" link in a session tab's status bar, to your log search: placeholders `{serial}` (the certificate's serial), `{host}`, `{user}`, `{session}`, `{start}`, `{end}` (RFC 3339), URL-encoded when the page fills them. https only (http only for `localhost`/`127.0.0.1`); any other placeholder or a stray brace (write `%7B`/`%7D`) is warned about and no link is shown. Told to the page in `/api/v1/config`. Examples for Grafana (Loki), Kibana and Splunk: [docs/LOGS.md](LOGS.md#show-logs-log_search_url) |
| `AI_PROVIDER` and the other `AI_*` | unset: off | AI suggestions; see [AI suggestions](#ai-suggestions) for every setting |
| `KEYCHAIN_DRIVER` | `auto` | where people's keychains are kept ([docs/KEYCHAIN.md](KEYCHAIN.md)): `auto` is Vault wherever Vault is configured (exactly as `vault`: someone Vault says no to gets none, and so does everyone when a `VAULT_KEYCHAIN_*` value is invalid; any `VAULT_*` setting, `VAULT_CA_CERT` and the Vault client's `VAULT_TOKEN`, `VAULT_NAMESPACE` and `VAULT_CACERT` included, or `CERT_ISSUER=vault`, set without `VAULT_ADDR`, gives none, with a warning) and only where nothing of Vault is configured a keychain encrypted in the browser under the person's passphrase (but none, with a warning, where a `KEYCHAIN_AWS_*` or `KEYCHAIN_GCP_*` setting is set: `auto` never chooses a cloud keychain) (IndexedDB, Argon2id and AES-GCM; HTTPS or localhost only); `vault` is Vault or none (the behaviour before this setting); `local` is the browser's only; `aws` (**experimental**: not yet tested against real AWS; complete the administrator's checks in [docs/KEYCHAIN.md](KEYCHAIN.md#aws-secrets-manager-aws) before relying on it) is one secret per person in AWS Secrets Manager, reached from the page with the person's ID token (the `KEYCHAIN_AWS_*` settings below; never chosen by `auto`, and the `VAULT_*` settings above do not change it); `gcp` (**experimental**: not yet tested against real Google Cloud; complete the administrator's checks in [docs/KEYCHAIN.md](KEYCHAIN.md#gcp-secret-manager-gcp) before relying on it) is one secret per person in GCP Secret Manager, reached from the page with the person's ID token through Workforce Identity Federation (the `KEYCHAIN_GCP_*` settings below; never chosen by `auto`); `off` is none. Anything else is warned about and read as `off`. Decided by the relay and told to the page in `/api/v1/config` (never as `auto`) |
| `KEYCHAIN_AUTOLOCK_MIN` | `15` | minutes an unlocked browser keychain stays open without being used (1 to 480; anything else is warned about and the default used). It also locks at "Lock now" (in every tab of the person), at sign-out and when the page is left |
| `KEYCHAIN_AWS_REGION` | unset | with `KEYCHAIN_DRIVER=aws` (required): the AWS region whose STS and Secrets Manager endpoints the page calls, e.g. `eu-central-1`; only those two are added to the Content-Security-Policy. Commercial and GovCloud regions; China is not supported. The `aws` driver also needs sign-in with `OIDC_TOKEN_USE=id_token` (the default). Anything missing or invalid is warned about and the page has no keychain at all. See [docs/KEYCHAIN.md](KEYCHAIN.md#aws-secrets-manager-aws) |
| `KEYCHAIN_AWS_ROLE_ARN` | unset | with `KEYCHAIN_DRIVER=aws` (required): the IAM role people's ID tokens are exchanged for (`AssumeRoleWithWebIdentity`, 15-minute credentials) |
| `KEYCHAIN_AWS_SECRET_PREFIX` | `shellsetu/kc/` | with `KEYCHAIN_DRIVER=aws`: the start of each person's secret name, `<prefix><sub>/keychain` (letters, digits, `/_+=.@-`, at most 256) |
| `KEYCHAIN_AWS_KMS_KEY_ID` | unset | with `KEYCHAIN_DRIVER=aws`, optional: the KMS key (ID, `alias/…` or ARN) a person's secret is created with; unset, the account's `aws/secretsmanager` key. A key of your own lets its key policy decide who can decrypt |
| `KEYCHAIN_GCP_PROJECT` | unset | with `KEYCHAIN_DRIVER=gcp` (required): the project ID that holds the secrets. The `gcp` driver also needs sign-in with `OIDC_TOKEN_USE=id_token` (the default). Anything missing or invalid is warned about and the page has no keychain at all. See [docs/KEYCHAIN.md](KEYCHAIN.md#gcp-secret-manager-gcp) |
| `KEYCHAIN_GCP_QUOTA_PROJECT` | `KEYCHAIN_GCP_PROJECT` | with `KEYCHAIN_DRIVER=gcp`: the project (ID or number) the page's calls are billed to |
| `KEYCHAIN_GCP_WORKFORCE_POOL` | unset | with `KEYCHAIN_DRIVER=gcp` (required): the workforce identity pool's ID |
| `KEYCHAIN_GCP_WORKFORCE_PROVIDER` | unset | with `KEYCHAIN_DRIVER=gcp` (required): the pool's OIDC provider for this relay's issuer |
| `KEYCHAIN_GCP_LOCATION` | `global` | with `KEYCHAIN_DRIVER=gcp`: a region (e.g. `europe-west3`) for regional secrets, reached at `secretmanager.<region>.rep.googleapis.com`. Only Google's STS and that Secret Manager endpoint are added to the Content-Security-Policy |
| `KEYCHAIN_GCP_SECRET_PREFIX` | `shellsetu-kc-` | with `KEYCHAIN_DRIVER=gcp`: the start of each person's secret ID, `<prefix><hex SHA-256 of the subject>` (letters, digits, `_` and `-`, at most 64, starting with a letter) |
| `KEYCHAIN_GCP_SUBJECT_CLAIM` | `sub` | with `KEYCHAIN_DRIVER=gcp`: the ID token claim that names the person, the one the provider maps to `google.subject` (`oid` at Entra ID) |
| `RELAY_INSTANCE` | the host name | the name this process reports its sessions under (letters, digits, `.`, `_`, `:`, `-`) |
| `VITE_APP_NAME` | `ShellSetu` | web app name (runtime, see below) |
| `VITE_API_BASE` | empty (same origin) | where the API and the relay are, for the web app (runtime) |

### Sign-in, certificates and the access service

The access service is an API any system can implement: see
[docs/ACCESS_SERVICE.md](ACCESS_SERVICE.md) and its OpenAPI document, [docs/access-service.openapi.yaml](access-service.openapi.yaml).
[examples/access-service](https://github.com/cb-sigma/shellsetu/tree/main/examples/access-service) is a small reference implementation to copy and adapt: the four
operations from a YAML file of servers and rules, sessions in memory, the static token.

Four optional parts, each switched on by its own variables and read only in `internal/config`:

| Part | Switched on by | Needs | What changes |
| --- | --- | --- | --- |
| Sign-in | `OIDC_ISSUER` + `OIDC_CLIENT_ID` | | the page signs people in (authorization code with PKCE, no secret, no library); the relay verifies the token and opens sessions only for a ticket |
| Certificates | `VAULT_ADDR` + `VAULT_JWT_ROLE` + `VAULT_SSH_SIGN_PATH` (with `CERT_ISSUER=openbao` for OpenBao), or `STEP_CA_URL` + `STEP_CA_ROOT_FINGERPRINT` (`CERT_ISSUER` when both), or `CERT_ISSUER=local` + `LOCAL_CA_KEY_FILE` or `LOCAL_CA_KEY` + principals | sign-in | the relay has the key the page made signed by Vault, OpenBao, step-ca or its own CA key; nothing is imported |
| Access service | `ACCESS_API_URL` and either `ACCESS_API_TOKEN` or `ACCESS_API_SCOPE` + `ACCESS_API_CLIENT_ID` + `ACCESS_API_CLIENT_SECRET` | sign-in | servers, authorization and the session record come from the access service |
| Mesh access check | `NETBIRD_API_URL` + `NETBIRD_API_TOKEN` + `NETBIRD_SERVER_GROUPS`, or `TAILSCALE_LOCALAPI_SOCKET` + `TAILSCALE_CAPABILITY` | sign-in | after every decision the mesh (NetBird or Tailscale, one of them) is asked whether the person's device may reach the server; it can only take access away ([NetBird](#mesh-access-check-netbird), [Tailscale](#mesh-access-check-tailscale)) |
| Servers found in the mesh | the mesh access check + `NETBIRD_TARGET_GROUPS` or `TAILSCALE_TARGET_TAGS`; no `SSH_TARGETS`, no access service | sign-in | the servers are the peers of NetBird groups or the nodes with Tailscale tags, each still checked ([Servers found in the mesh](#servers-found-in-the-mesh)) |

With none of them set the service is the trial. With a part set incompletely, or Vault or the access service set
without sign-in, the relay refuses everything and the log says which variable is missing ("The relay and its rules").

**How the relay signs in to the access service.** One of two ways, chosen by which settings are present:

- *Client credentials* (`ACCESS_API_CLIENT_ID`, `ACCESS_API_CLIENT_SECRET`, `ACCESS_API_SCOPE`, optionally
  `ACCESS_API_TOKEN_URL`): the relay gets its own OAuth 2.0 token at the token endpoint and renews it a minute
  before it expires. A `401` from the service makes it fetch a new token and try once more.
- *A static token* (`ACCESS_API_TOKEN`): the relay sends that token on every request and never asks a token
  endpoint. A `401` then means the service does not accept the token: there is nothing to renew, so the relay does
  not try again, treats the service as unreachable (it allows nothing), and logs that the access service refused
  the relay's token. Change the token in the relay's settings and restart it.

Setting `ACCESS_API_TOKEN` together with any client-credentials setting (under either name) is a broken
configuration; the relay never picks one. In both ways the token goes only to `ACCESS_API_URL`, redirects are not
followed, and plain `http://` is accepted for `localhost` and `127.0.0.1` only.

The page learns its part (never the relay's client ID or secret) from `GET /api/v1/config` at load, not from the
build, so one image serves every deployment. Startup waits for none of the three: the issuer's discovery document is read
in the background and again whenever it is needed.

**Example: Entra ID, Vault and an access service.** What has to exist outside this repository for a deployment at
`https://ssh.example.com` (replace `<tenant-id>`, `<client-id>` and the other placeholders with your own):

- **Entra ID, the sign-in app**: under *Authentication* add the platform **Single-page application** with the
  redirect URI `https://ssh.example.com/` (exactly, with the trailing slash; a "Web" platform entry does not work,
  Entra then demands a secret and refuses the browser's token request). No secret, no implicit grant. Set
  `OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0` and `OIDC_CLIENT_ID=<client-id>`. The ID token's
  `aud` is the client ID, which is what the relay requires by default; its `preferred_username` is the sign-in
  address the access service sees.
- **Entra ID, the relay's own app** (a second registration, with a client secret or certificate): on the access
  service's registration (`<access-service-app-id>`) create an app role such as `Ssh.Relay` (allowed member types:
  Applications), add it to the relay's registration under *API permissions → Application permissions* and grant
  admin consent. Set `ACCESS_API_CLIENT_ID`, `ACCESS_API_CLIENT_SECRET` and
  `ACCESS_API_SCOPE=<access-service-app-id>/.default`.
- **Vault**: reachable from the relay, with a TLS certificate the container trusts (the startup check below says so
  in the log), and CORS for the page, which still talks to Vault for the keychain and while the relay cannot reach it
  (`vault write sys/config/cors enabled=true allowed_origins=https://ssh.example.com`; the page sends only
  `Content-Type` and `X-Vault-Token`, both among Vault's default allowed headers). The JWT role must accept what the
  page presents: a v2.0 ID token, so `bound_audiences` has to include the client ID, and the mount's `bound_issuer` /
  `oidc_discovery_url` the v2.0 issuer above. Set `VAULT_ADDR`, `VAULT_JWT_ROLE=<role>`,
  `VAULT_SSH_SIGN_PATH=ssh/sign/<role>` (and `VAULT_JWT_MOUNT` if the method is not mounted at `jwt`).
- **The access service**: any implementation of [docs/ACCESS_SERVICE.md](ACCESS_SERVICE.md), for example
  [examples/access-service](https://github.com/cb-sigma/shellsetu/tree/main/examples/access-service). Set `ACCESS_API_URL` to its base URL.
- **The ingress**: `PUBLIC_HOST=ssh.example.com`, and `TRUSTED_PROXIES` to the network the ingress connects from
  (the nodes' network; a list of single nodes is not needed), so the access service is told the person's own
  address and not the ingress's.

### Certificates

Where the service signs certificates, the private key is made in the tab and never leaves it. The **relay** has the
public key signed:

1. The page makes a key and sends `POST /api/v1/certificates` with `Authorization: Bearer <token>` (the same token,
   verified the same way and naming the person by the same claim, as for a ticket) and `{"publicKey": "ssh-ed25519
   AAAA..."}`. Only Ed25519 and ECDSA P-256 keys are signed.
2. The relay asks the issuer, with the person's token:
   - **Vault** (`VAULT_*`): a login to the JWT auth method with `VAULT_JWT_ROLE`, the sign request at
     `VAULT_SSH_SIGN_PATH` with `public_key` and, when set, `VAULT_SSH_PRINCIPALS` as `valid_principals`, then the
     login's token is revoked (`auth/token/revoke-self`) whatever happened. The relay keeps no Vault token. Vault's
     settings are the ones the page used when it signed by itself.
   - **OpenBao** (`CERT_ISSUER=openbao`, the same `VAULT_*` settings): exactly the Vault requests above
     ([OpenBao](#openbao)).
   - **The relay's own CA** (`CERT_ISSUER=local`, `LOCAL_CA_*`): no request at all; the relay signs with its key
     ([The relay's own CA](#the-relays-own-ca-cert_issuerlocal)).
   - **step-ca** (`STEP_CA_*`): `POST /1.0/ssh/sign` with the public key, the person's ID token as the one-time token
     (`ott`), `certType: user`, the configured principals and the signed-in person as `keyID`, over a connection that
     trusts only the root pinned by `STEP_CA_ROOT_FINGERPRINT`.
3. The answer is `{"success": true, "certificate": "<authorized_keys form>", "serial": "<decimal>", "validBefore":
   "<RFC 3339>"}`. The relay logs `certificate issued user=… serial=… valid_before=… client_kind=… issuer=vault|openbao|step-ca|local`,
   never the token or the certificate.

**The kind of client.** The body may also carry `"clientKind"` (`browser`, the default, `cli` or `agent`; anything
else is 400 `client_kind_invalid`). For `browser` and `cli` it only labels the `certificate issued` line and changes
nothing in the certificate. An agent's request (`agent`, or any request with the agent app's token) is never signed
with the person's path: it would carry the person's key ID and principals. It needs a certificate issuer's agent path,
which this version does not have, so it is 403 `agent_certificates_off` ([Agents](#agents)). (Letting a requester
choose the key ID, Vault's `allow_user_key_ids`, would let anyone choose anyone's, so it is not used, and never on a
role a person can reach.)

Refusals: 400 `request_invalid`, `request_too_large` (the body is limited to 1 KiB), `public_key_invalid` (not one
public key in the authorized_keys form), `public_key_unsupported` (RSA, another curve, a certificate, a security key);
401 without a valid sign-in; 403 `certificate_refused` with the issuer's short reason (Vault's or step-ca's own words);
404 `certificates_off` where no issuer is configured; 429 `certificate_rate_limited` beyond **10 signings per person
per minute** (a tab renews at most every 30 seconds; this leaves room for several tabs coming back at once, and stops
a loop); 502 `issuer_bad_answer` when the issuer answers with something that is not a user certificate for that key;
503 `issuer_unavailable` when the issuer cannot be reached (or `misconfigured` for broken settings). With the
external policy, 403 `policy_denied` and 503 `policy_unavailable` ([External policy (AuthZEN / OPA)](#external-policy-authzen--opa)),
asked after every other check and before the issuer; a ticket request answers the same two.

**Which certificates the relay issued.** The relay remembers in memory, for as long as each is valid (at most 8,192,
the expired ones dropped first), which serial and key fingerprint it issued to whom. A ticket request whose
certificate claim names one of them, for the same person, makes the session `certificateVerified`
([With sign-in](#with-sign-in)). **With several relay instances** each remembers only its own: a certificate
another instance issued (the page asked through another pod) is simply unverified on this one, as is everything
after a restart. Nothing else changes.

**The startup check.** Shortly after it starts, in the background (startup never waits for it, and each request is
bounded to 5 seconds), the relay checks the issuer once and logs one line:

| Line | Meaning | What to do |
| --- | --- | --- |
| `INFO certificate issuer reachable issuer=vault addr=…` (or `issuer=step-ca`) | Vault's `sys/health` answered as an unsealed Vault does; for step-ca its root was fetched, matched the fingerprint, and `/health` answered | nothing |
| `WARN certificate issuer unreachable … cause="this relay does not trust the issuer's TLS certificate; set VAULT_CA_CERT to the CA that signed it"` | Vault's TLS certificate is signed by a CA the relay does not trust (an organization's own CA, typically) | set `VAULT_CA_CERT` to that CA (below), or add it to the image's or pod's trust store (for Go, a file in `SSL_CERT_DIR` or `SSL_CERT_FILE`) |
| `… cause="VAULT_CA_CERT …"` | `VAULT_CA_CERT` is set but cannot be used (the sentence says why; the same sentence was logged as a warning at startup) | fix the setting; until then the page signs in the browser |
| `… cause="the issuer's host name does not resolve (DNS): …"` | the name in `VAULT_ADDR` / `STEP_CA_URL` does not resolve from the pod | fix the address, or the cluster's DNS |
| `… cause="connection refused: …"` | nothing listens there | the port, or the service |
| `… cause="timeout: no answer within 5s"` | a firewall or network policy drops the traffic | allow the pod to reach the issuer |
| `… cause="the issuer answered HTTP status 503"` (or another) | Vault is sealed or not initialized (503, 501), step-ca unhealthy | the issuer itself |
| `… cause="step-ca's root certificate does not match STEP_CA_ROOT_FINGERPRINT; …"` | step-ca has no root with that fingerprint, or answered with another | set the fingerprint of step-ca's root (`step certificate fingerprint`) |

With Vault the warning also says `pages_sign=browser`. The check is repeated every 5 minutes and logs only a change
(reachable to unreachable, back, or another cause); a signing that cannot reach the issuer counts as a check too.

**Trusting Vault's CA.** When Vault's TLS certificate is issued by your own CA, give the relay that CA with
`VAULT_CA_CERT`. Get the CA certificate from wherever your organization publishes it, or, when Vault's own PKI
secrets engine issued Vault's certificate, from Vault:

```sh
vault read -field=certificate <pki-mount>/cert/ca > vault-ca.pem
openssl x509 -in vault-ca.pem -noout -subject -fingerprint -sha256   # check it is the CA you expect
```

Then set `VAULT_CA_CERT` to the file's contents (from the application's settings or secrets; a value whose newlines
were flattened to `\n` works too), or mount the file and set `VAULT_CA_CERT=/etc/shellsetu/vault-ca.pem`. At the next
start the relay logs `INFO the Vault client trusts extra CA certificates besides the system's … cas="CN=\"…\"
sha256=…"` (compare the fingerprint with the `openssl` line above), and then `INFO certificate issuer reachable
issuer=vault …`. Only the relay's calls to Vault trust it: nothing else's trust changes.

**The Vault fallback, so nothing breaks during the change-over.** The page reads `certificates.signing` in
`/api/v1/config`: `relay` once the relay's check of Vault has succeeded, `browser` while it has not (not yet checked,
or failing). With `browser` the page logs in to Vault and signs itself, exactly as before the relay signed (Vault
must allow the page's origin). With `relay` it asks the relay, and if the relay answers 503 (it lost Vault since the
settings were read) the page signs that one certificate from the browser. A certificate the browser had signed is
not one the relay vouches for. **This fallback exists only for Vault**: a browser cannot call step-ca, so with
step-ca the page always asks the relay, and while step-ca cannot be reached there is no certificate; the identity
card says so ("The certificate service (step-ca) can't be reached by this service right now…").

**step-ca takes each ID token once** ("token already used", keyed on the token's nonce, or a hash of the token when
it has none). So before each signing with step-ca the page makes sure it presents an ID token step-ca has not seen:
the one from the sign-in the first time, then a new one from the sign-in's silent renewal (the refresh token, which
`offline_access` provides). If the renewal fails, or brings back a token with the nonce already used, the card says
that renewing the certificate needs a new sign-in. With Vault the current token is used as before.

#### OpenBao

[OpenBao](https://openbao.org) is Vault's open-source fork. `CERT_ISSUER=openbao` uses the Vault driver unchanged,
with the same `VAULT_*` settings (`VAULT_ADDR` is OpenBao's address, `VAULT_CA_CERT` its CA); only the name differs
(`issuer=openbao` in the log, `"issuer":"openbao"` to the page). Every call the driver makes was checked against
OpenBao 2.x's source: the JWT login (`POST /v1/auth/<mount>/login` with `role` and `jwt`, the answer's
`auth.client_token`), the sign request (`POST /v1/<mount>/sign/<role>` with `public_key`, `cert_type`,
`valid_principals`, the answer's `data.signed_key`), `POST /v1/auth/token/revoke-self`, the `X-Vault-Token` header
(OpenBao keeps the name), errors as `{"errors": [...]}`, and `GET /v1/sys/health` (200 active, 429 standby, 501 not
initialized, 503 sealed; OpenBao has no performance or DR standbys, so Vault's 472 and 473 never come). OpenBao keeps
`sys/config/cors`, so the browser fallback and the keychain work as with Vault. Configure OpenBao as you would Vault
(`bao` instead of `vault` on the command line).

#### The relay's own CA (`CERT_ISSUER=local`)

For a small team without Vault, OpenBao or step-ca, the relay can hold an SSH CA key itself and sign. Everything
else is the same: sign-in is required, the same route, the same 10 signings per person per minute, the same
`certificate issued` line and the same serial and fingerprint reported to the access service and the webhook.

```sh
ssh-keygen -t ed25519 -f shellsetu_ca -C shellsetu-ca -N ''   # once, somewhere safe
kubectl create secret generic shellsetu-ca --from-file=ca_key=shellsetu_ca
# mount it with defaultMode: 0400 (0440 with an fsGroup works too; never readable by others), then:
# CERT_ISSUER=local LOCAL_CA_KEY_FILE=/etc/shellsetu/ca_key LOCAL_CA_USER_PRINCIPAL=true LOCAL_CA_USER_DOMAIN=example.com \
#   OIDC_USER_CLAIM=email LOCAL_CA_REQUIRED_CLAIM=groups=ssh-users
```

`LOCAL_CA_*` set without `CERT_ISSUER=local` and without Vault or step-ca is a broken configuration (never the trial);
next to a working Vault, OpenBao or step-ca they are ignored with a warning.

**Who gets a certificate is the relay's own policy.** With an access service configured, signing does not ask
it: the access service decides which servers a person sees and records the sessions through the relay, but a
certificate is issued to everyone who can sign in (and, with `LOCAL_CA_USER_PRINCIPAL`, has a verified name in the
domain), and works off the relay, with any SSH client, on every server that trusts the CA. Use
`LOCAL_CA_REQUIRED_CLAIM` to limit who can get one.

Each certificate: a user certificate for the public key the page made; principals from the policy only
(`LOCAL_CA_PRINCIPALS`, and with `LOCAL_CA_USER_PRINCIPAL=true` the person's own name); valid from one minute before
signing (for servers whose clock is a little behind) for `LOCAL_CA_TTL` (default 8h, at most 24h), but never past five
minutes after the person's token expires (the page renews its certificate with a renewed token, so a sign-in the
issuer stops renewing ends its certificates within minutes); a random non-zero
64-bit serial from `crypto/rand`; key ID `shellsetu user=<sign-in name> serial=<serial>`, which sshd logs at every
login; extension `permit-pty` only unless `LOCAL_CA_EXTENSIONS` adds others; no critical options unless
`LOCAL_CA_SOURCE_ADDRESS` is set. The page may ask for fewer principals (`"principals": [...]` beside `publicKey`);
asking for any principal the policy does not grant is refused (403 `certificate_refused`), never widened. (Vault,
OpenBao and step-ca ignore that field, as before.)

At startup the relay reads the key once (problems with it are a broken configuration: the relay refuses everything
and the log says why, never showing the key) and logs `INFO certificates are signed by the relay's own CA …
ca_fingerprint=SHA256:…`, then `INFO certificate issuer reachable issuer=local addr=<key file>`. Servers trust the CA
with its public key, which the relay answers at `GET /api/v1/certificates/ca`:

```sh
curl -fsS https://ssh.example.com/api/v1/certificates/ca | sudo tee /etc/ssh/trusted_user_ca.pub
ssh-keygen -lf /etc/ssh/trusted_user_ca.pub          # compare with ca_fingerprint in the relay's log
# /etc/ssh/sshd_config:  TrustedUserCAKeys /etc/ssh/trusted_user_ca.pub
```

(or `ssh-keygen -y -f shellsetu_ca` where the key was made). Whoever holds the key file can sign for any principal:
keep it in the secret store only, readable by the relay alone. To rotate, add the new CA's public key to
`TrustedUserCAKeys` beside the old one, switch the relay to the new key, and remove the old one once its last
certificates (at most `LOCAL_CA_TTL`) have expired. There is no revocation list: keep `LOCAL_CA_TTL` short.

#### A CA key in a cloud key service

**Experimental.** The AWS KMS, Google Cloud KMS and Azure Key Vault signers are tested against stand-ins of those
services, not against the services themselves, and the relay says so at startup. Before relying on one, check it once
end to end: start the relay with the key, read `GET /api/v1/certificates/ca` and put that line in a test server's
`TrustedUserCAKeys`, sign in, connect to that server, and find the signature in the service's audit log. A key file
(`LOCAL_CA_KEY_FILE`) is not affected.

With `LOCAL_CA_KEY=awskms:…`, `gcpkms:…` or `azurekv:…` the CA's private key stays in AWS KMS, Google Cloud KMS or
Azure Key Vault: the relay asks the service for the key's public half once and for every signature, and never holds
the key. A compromised relay can still sign while it is compromised, but it cannot copy the key; and the service's
audit log (CloudTrail, Cloud Audit Logs, Key Vault diagnostic logs) records every signature, beside the relay's own
`certificate issued` line. Everything else is as above (policy, TTL, serials, rate limit, the route for the public
key).

| Service | CA key (anything else is refused, with the reason in the log) | Signature | Credentials (the SDK's standard chain; the relay has no key setting) | Least privilege, on that one key |
| --- | --- | --- | --- | --- |
| AWS KMS | `SIGN_VERIFY` key of spec `ECC_NIST_P256`, `ECC_NIST_P384`, `RSA_3072`, `RSA_4096` or `ECC_NIST_EDWARDS25519` | ECDSA SHA-256/384; RSA PKCS #1 v1.5 SHA-512 (`rsa-sha2-512`); Ed25519 (`ED25519_SHA_512`, the whole certificate, at most 4096 bytes) | the default chain: IRSA / EKS Pod Identity (web identity), the task or instance role, the environment. The region is the ARN's | `kms:GetPublicKey`, `kms:Sign` |
| Google Cloud KMS | `ASYMMETRIC_SIGN` key version of `EC_SIGN_P256_SHA256`, `EC_SIGN_P384_SHA384`, `RSA_SIGN_PKCS1_3072_SHA256`, `RSA_SIGN_PKCS1_4096_SHA256`, `RSA_SIGN_PKCS1_4096_SHA512` or `EC_SIGN_ED25519` | ECDSA; RSA `rsa-sha2-256` or `-512` as the algorithm fixes it; Ed25519 over the certificate | Application Default Credentials: GKE Workload Identity, the attached service account | `roles/cloudkms.signerVerifier` on the key (or `cloudkms.cryptoKeyVersions.useToSign` and `.viewPublicKey`) |
| Azure Key Vault / Managed HSM | `EC`/`EC-HSM` on P-256 or P-384, or `RSA`/`RSA-HSM` of at least 3072 bits, allowing `sign`. Key Vault has no Ed25519 keys | ES256/ES384; RS512 (`rsa-sha2-512`) | `DefaultAzureCredential`: AKS workload identity, a managed identity, the environment | `get` and `sign` key permissions, or the RBAC role *Key Vault Crypto User* scoped to the key |

Never `ssh-rsa` (SHA-1), never RSA-PSS (OpenSSH certificates are PKCS #1 v1.5), no other curve. Every call is bounded
to 5 seconds and by the request; AWS and Azure retry at most once and Google Cloud KMS not at all, so a signature is
never asked for more than twice. Every signature the service answers is verified against the public key before it is used.

At startup nothing is asked of the service (startup waits for nothing): the relay logs `the CA key is in a cloud key
service; its fingerprint is logged once it has been read key_source=awskms key=…`; if the first read fails it warns
`the CA public key could not be read from the key service; nothing is signed until it is … cause=…`; the background check then reads the public key and logs `the CA public
key was read from the key service … ca_fingerprint=SHA256:…` and `certificate issuer reachable issuer=local`. Until
then, or while the key cannot be used (unreachable, no permission, a refused key type: `certificate issuer
unreachable … cause=…`), nothing is signed (503) and `GET /api/v1/certificates/ca` answers 404: it fails closed. A
key version is pinned (GCP and Azure name the version; an AWS key's material never changes); to rotate, trust the new
public key on the servers first, then change `LOCAL_CA_KEY`.

The three SDKs make the image's binary about three times larger (8.8 MB without them, 25.6 MB with all three,
stripped; Google's gRPC stack is about two thirds of that). Each is behind a build tag that is on by default; leave
out what you do not use with `go build -tags no_gcpkms,no_azurekv ./cmd/server` (the image from the `Dockerfile`
builds all three in). A relay built without a provider refuses that key
source in the log (`… has no gcpkms support`) and signs nothing.

The code: `internal/certs` (the issuers and the check), `internal/http/certificates.go` (the route, the limit and
what was issued), `web/src/auth/source.ts` (relay or browser, and step-ca's tokens).

### Web app runtime configuration

The React app reads its configuration when the container starts, not when the image is built, so one image serves
every environment. There is no separate entrypoint: at startup the Go server collects its non-empty `VITE_*`
environment variables and serves them at `/__import_meta_env__.js` (`Cache-Control: no-store`):

```js
globalThis.import_meta_env = Object.assign(globalThis.import_meta_env || {}, {"VITE_APP_NAME":"Orders"});
```

`web/index.html` loads that script before the app, and `web/src/config.ts` reads
`globalThis.import_meta_env?.X ?? import.meta.env.X` (runtime value, then the build-time value from `web/.env*`, then
a default). With no `VITE_*` variables the script sets an empty object. To add a variable: declare it in
`web/src/vite-env.d.ts`, read it in `web/src/config.ts`, list it in `.env.example`. Changing a value needs only a
restart. Everything in `VITE_*` reaches the browser: never put secrets there.

## Build, test, lint

```bash
make wasm             # the SSH client: web/public/ssh.wasm + wasm_exec.js
make build            # make wasm, npm ci + npm run build in web/, then go build (bin/server)
make test             # go test ./... (incl. TestStartsWithoutEnvironment, the SSH client against devsshd with every
                      # login, and the relay against a fake issuer and the access service) and vitest
make e2e              # the whole app in a browser, see below
make lint             # gofmt, go vet (linux and js/wasm), the wasm stage's copy list, eslint, tsc
make vuln             # govulncheck and npm audit
make check-files      # no binary/image/font/media files in the repository
make docker           # docker build -t shellsetu .
```

### End-to-end suite

`make e2e` builds the client, the web app, devsshd and `scripts/e2e/server`, then runs `scripts/e2e/run.cjs`: Chromium
loads the built app from the real router (real Content-Security-Policy, real `/api/v1/targets`, real relay) and drives
the real interface against the development SSH servers. About 200 checks, each on what a person would see:
loading under the policy, importing an identity, connecting and host keys, typing, a two-million-line flood, tabs,
losing and regaining the connection, a changed host key, every error sentence, Files tabs (opened from the host list, the
palette and a terminal; beside a terminal on the same host; a 5,000-entry folder, previews, byte-exact editing), 50 MiB uploads and downloads compared by SHA-256, paste confirmation, a folder
name that tries to run a command, settings, shortcuts, snippets,
keyboard-only use, the 1024×700 layout, what survives a reload, and links that name a server. The last groups (`signin`, `signinlink`) run the signed-in
path against a third server (`scripts/e2e/server -signed-in`) with stand-ins from `internal/devauth` for the issuer,
Vault (signing with the development SSH servers' CA) and the access service: signing in with PKCE, the certificate arriving
without an import (signed through the relay: the fake Vault sees the relay's login, not the browser's, and the
private key is in no request), the session recorded with `certificateVerified: true`, the access service's server list, a recorded session for a shell and for a Files tab, the single-use ticket, automatic renewal, the access service cutting
a session and refusing one, a reload, signing out, and following a link to a server while signed out; and that the access service is told the serial and key fingerprint of the certificate the fake Vault signed for each session that logs in with it (the renewed one after a renewal), and nothing of a certificate for a password session. The groups `password` and `passwordsignin` log in to
two more development servers (`devsshd -password`, and with `-otp`) through relays of their own: the choice of login from the keyboard, a typed password, one asked for
while connecting, a wrong one, a server's one-time code question in its own words, a closed question, a server that takes no password, the switch to a key on the card,
a reload, a reconnect that asks again, a link, and with sign-in the certificate as the untouched default beside the other two; they also check that no password or code
appears in any request, WebSocket frame, address or storage. The group `keychain` runs against a relay whose fake Vault also keeps keychains (`scripts/e2e/server -signed-in ... -keychain`): no keychain on the page without the policy, saving a password
identity from "Connect as…" and logging in with one click, saving a key and an identity that uses it, renaming, deleting (a key in use asks first), a missing identity or key and an unreadable Vault falling back to the other logins, no secret in storage, an address,
the page or a request to the relay, and no Vault token left alive after any operation; that relay cannot reach its Vault, so there the page signs with Vault by itself. The group `vaultfallback` runs against a relay whose Vault check fails: the page is told to sign by itself, does, and connects. The group `stepca` runs against a relay that signs with a fake step-ca (TLS, its root pinned by fingerprint, a reused token refused): the certificate through the relay, a shell recorded as verified, two renewals each presenting a new ID token, and no request from the page to step-ca. The group `localca` runs against a relay that signs with the development servers' CA key itself (`CERT_ISSUER=local`, principal `root` only): the page is told the relay signs, the CA public key served at `/api/v1/certificates/ca` matches the relay's fingerprint, a shell runs a command and is recorded as verified, and the same certificate is refused for the user `deploy`. The groups `personal`, `personalsignin` and `personalkeychain` run against three more relays started with
networks (`scripts/e2e/server -allowed-networks ... -addresses ... -hosts ...`), every other relay being without the setting: no trace of the feature there, a new connection to an allowed address with a shell and its files, an address outside the networks refused in a sentence,
a listed server's address opened from the list, no `authorize` or `sessions` call and no heartbeat entry for a personal session, the list in localStorage without a keychain and in Vault with one (and the one-time offer to move it), and links that cannot open an address. No test contacts a real tenant, Vault or the access service. The groups `suggest` and `keychainprompt` run against `sug`, a development server with a history file, `bin/fakesudo`,
an exec log and an empty `PATH` for exec requests: ghost text from the server's history accepted with → and not run,
path completion with Tab and Enter (and a name with a space typed escaped), no exec request at all while Autocomplete
is off (from the start of a session, and after switching it off in one; lookups start when it is switched on), every lookup being one fixed command
string with the marker and the history read once, autocomplete off in the alternate screen and from Settings, no
history in browser storage, the shortcut without a keychain; and with sign-in and a keychain, the offer at a sudo
prompt (Esc dismisses it), the picker with this server's identity first, the password typed without Enter and in no
request, storage or page text, the shortcut opening the picker with "No prompt detected", a choice at a shell prompt
refused with no question and no Vault request, and at `bin/fakeagain` (a prompt not detected) Enter and Esc on the
question cancelling with no Vault request while Tab and Space type the password. The group `ai` runs against a relay
started with `-ai` (the real `AI_*` settings, pointed at a fake Anthropic API in `scripts/e2e/server/ai.go` that answers
from a script and records what it was sent): nothing of it on a relay without `AI_PROVIDER` or before the person turns
it on, the consent dialog, the shortcut reaching the page, an injected `curl … | sh` shown as plain text with no rating,
the relay dropping a command with a line break and one with a bidi override, Enter typing a command at the prompt
without running it, nothing typed onto a line that is not empty, Explain sending only the selection with its secret
redacted (and "What was sent" showing it), no secret or scrollback in any request the fake received, and the bottom
sheet on a phone. The group `mobile` runs the phone layout under Playwright's emulation of a Pixel 7 and an iPhone 15
Pro, portrait and landscape: the drawer (Esc, focus), a shell opened from it, a command typed with the key bar's keys,
sticky Ctrl, history with its arrows, Esc and Tab, Paste and its question, text with a line break inserted by the
keyboard, or committed over a word being composed (Ctrl on or off, after an Android keyboard's 229 keydown, with a
hardware Enter in the middle, and on a desktop), asking once and running once on Paste, text shaped like an OSC or DCS
reply with line breaks inside asking the same, Ctrl on a composed letter but not on a composed word, the terminal above
a keyboard, a second tab, a settings sheet, 44 px buttons and no sideways scrolling (`E2E_PHONES=<device,...>` runs some
of them); an iPad Pro 11 both ways round in the desktop layout with the key bar above an iOS keyboard (`E2E_TABLETS`); a
680 px window with a mouse in the phone layout with no key bar, its shortcuts working and waiting behind the drawer; and
that a desktop keeps its sidebar with no key bar until the setting turns it on. The group `mesh` runs against a relay
with sign-in whose decisions also go through a fake NetBird (`scripts/e2e/server -signed-in -netbird`; the mesh access
check): the host list narrowed to the servers NetBird lets the browser's device reach, NetBird asked about the ticket
and the session, a running session ended (Access ended) when NetBird takes the reach away, the next attempt refused in
NetBird's words, the reach given back, and a session closed after the silence limit while NetBird answers 503. The group
`tailscale` runs the same against a fake tailscaled's LocalAPI on a unix socket (`scripts/e2e/server -signed-in
-tailscale`): the host list narrowed to the servers the capability grants (one by its address, one by its tag), WhoIs
asked again for the ticket and the session, the session ended when the address is taken out of the grant, the next
attempt refused, the grant given back, and the silence limit while tailscaled answers 503. The group `background`
starts a Chromium of its own (the browser Playwright drives keeps every page visible) and puts the tab behind another,
where it is really hidden, throttled and frozen. The whole browser stopped with SIGSTOP for 38 s with a keepalive in
flight that is answered only after it continues, and a minute and a half hidden with the server silent, both leave
the same session that types; a tab frozen for 15 s (which loses its WebSocket) and a server restarted while the tab
is hidden are not retried there and reconnect by themselves, with the note, once the tab is shown
([Background tabs](#background-tabs)). SIGSTOP is not a real suspend: the browser's monotonic clock goes on under
it, where a suspended macOS or Linux stops it; the unit tests (`internal/sshclient/liveness_test.go`) cover that with
a clock whose timers stand still while the wall clock jumps. The e2e server's `-verbose` (the relay's opened and
closed lines) is for running it by hand; the suite does not use it. It ends with measurements
(flood
responsiveness, transfer speeds, bytes transferred on a cold load).

It needs **Playwright and a Chromium it can launch** to be resolvable by Node (`require("playwright")`); they are
deliberately not dependencies of this repository. Somewhere they are not installed:
`npm install -g playwright && npx playwright install chromium`, with `NODE_PATH` pointing at the global modules.

```bash
make e2e
E2E_ONLY=files,transfers make e2e          # only some groups (the names are the keys in scripts/e2e/stages.cjs)
E2E_SHOTS=/tmp/shots make e2e              # keep a screenshot of every stage, and of any failure
```

The page exposes its sessions to the suite (`window.shellSetuDebug`) only when its URL has `?debug` and the page is a
development build or was opened on `localhost`, `127.0.0.1` or `[::1]`; on any other host the parameter does nothing.
The suite's server sets its own address as `PUBLIC_HOST`, so the strict host and origin rules are what it runs under.

## Container

- `golang:1.27.4-alpine3.24` builds the SSH client (`ssh.wasm`, with that Go's `wasm_exec.js`),
  `node:24.22.1-alpine3.24` builds the web app with both in `public/`, the same Go image builds a static binary with
  the result embedded, and it runs on `gcr.io/distroless/static-debian13:nonroot` (no shell, user 65532).
  `--build-arg VERSION=...` sets the version the About dialog shows for the page and the client (`make docker` passes
  `git describe`).
- Listens on 8080, writes nothing to disk (works with `readOnlyRootFilesystem`), needs no environment to start and no
  probes.
- **In production set `PUBLIC_HOST`** to the host name of the ingress (for example `ssh.internal.example`). It is
  REQUIRED there: without it the relay's origin rule rests on the request's own `Host` header, and only the ingress's
  host rule keeps a DNS-rebinding page from reaching the relay through an administrator's browser. TLS ends at the
  ingress, so the page's origin is `https://<PUBLIC_HOST>` and the ingress must pass the `Host` header through
  unchanged. A probe by pod IP must use `GET /health`; every other route answers 421 there.
- Serving: the web app's files are read into memory once at startup, and text and WebAssembly are gzipped once, in
  the background right after (`ssh.wasm`: 8.4 MB, about 2.3 MB on the wire), so neither startup nor any request waits
  for compression; for the second or so that takes, files not compressed yet are sent as they are. Hashed files under `/assets/` are
  cached for a year (`immutable`); `index.html`, `ssh.wasm`, `wasm_exec.js` and the service worker keep their URLs
  across deploys, so they are revalidated on every load against an ETag of their content: unchanged, that is a 304
  without a body, and a deploy shows up immediately.
  A page opened before a deploy still names the old build's hashed files; one it has not fetched yet (the files
  panel, the viewer, the terminal, the dialogs) is then a 404. The page does not break over it: it shows "ShellSetu
  was updated — reload to continue" with a Reload button, and never reloads by itself, since open terminals would
  end with it (`web/src/lib/staleBuild.ts`).
- First load: `index.html` preloads the client and the two fonts the first screen uses; the terminal, the files
  panel and the dialogs are separate files fetched when needed. About 2.4 MB crosses the network in all, of which
  2 MB is the SSH client.
- SIGTERM drains in-flight requests for up to `SHUTDOWN_TIMEOUT_S`; open SSH sessions end with the process, and the
  page reconnects them by itself when the service is back.
- CPU: since Go 1.25 the runtime sets `GOMAXPROCS` from the container's CPU limit (cgroup quota rounded up, at least
  2) and follows changes to it, so no `automaxprocs` library is needed; the value is logged at startup.

## Assets (images, fonts, media)

The repository holds text only: no images, fonts, media or other binaries (`make check-files` enforces it in CI).
The one exception is the README's demo media: WebP and GIF images directly in `docs/media/`, at most 2.5 MiB each,
regular files (no links) whose whole content is that format: a WebP's RIFF size must match the file's size, and a GIF
must decode completely and end with its trailer byte, so nothing can be appended after the image. Videos are hosted
outside the repository.
The favicon is an inline SVG data URI in `web/index.html`; fonts come from `@fontsource/*` npm packages; tests
generate the binary data they need. Files that must come from elsewhere are listed in `web/assets.manifest.json` and
downloaded at build time:

```json
[{ "url": "https://cdn.example.com/brand/logo.png", "path": "public/downloaded/logo.png", "sha256": "<hex>" }]
```

- `npm run fetch-assets` (also the first step of `npm run build`, and a step of its own in the Docker build) downloads
  each file to `path` (relative to `web/`, inside a `downloaded/` directory, which is git-ignored), verifies its
  `sha256` and fails the build on a mismatch. Files already present with the right hash are kept; an empty manifest
  does nothing.
- For a private source add `"auth": true` to the entry: the request then carries `Authorization: Bearer
  $ASSETS_TOKEN` (the token is sent only to such entries). Locally set `ASSETS_TOKEN`; in Docker pass a build secret:
  `docker build --secret id=ASSETS_TOKEN,env=ASSETS_TOKEN .`.
- Reference downloaded files from code like any public file, e.g. `/downloaded/logo.png` for `public/downloaded/`.
