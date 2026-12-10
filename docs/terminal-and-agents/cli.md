# Command-line client

`shellsetu` does on a person's own machine what the page does in the browser: it signs in with your identity
provider, has your CA sign a key made in memory, asks the relay for a ticket exactly as the page does, and runs SSH
over the relay's WebSocket. The relay holds it to the same rules, the access service and mesh decide as for the page,
and every session lands in the same records, labelled `cli`.

```mermaid
flowchart LR
  term["your terminal:<br/>shellsetu ssh web-1"] -- "WebSocket, no Origin,<br/>single-use ticket" --> relay["ShellSetu relay"]
  relay -- "TCP, SSH only" --> sshd["sshd"]
  term -. "sign-in (PKCE, loopback)" .-> idp["Identity provider"]
```

The SSH client is the same Go code the page runs as WebAssembly, here as a native binary. The private key is made in
the process's memory and never written anywhere.

## Install

Download the archive for your system from the
[GitHub release](https://github.com/cb-sigma/shellsetu/releases/tag/v0.2.0). Builds exist for Linux, macOS and
Windows on amd64 and arm64, with a `checksums.txt`.

=== "Linux / macOS"

    ```sh
    VERSION=0.2.0
    OS=linux        # or darwin
    ARCH=amd64      # or arm64
    curl -fsSLO "https://github.com/cb-sigma/shellsetu/releases/download/v${VERSION}/shellsetu_${VERSION}_${OS}_${ARCH}.tar.gz"
    curl -fsSLO "https://github.com/cb-sigma/shellsetu/releases/download/v${VERSION}/checksums.txt"
    sha256sum --ignore-missing -c checksums.txt     # macOS: shasum -a 256 --ignore-missing -c checksums.txt
    tar -xzf "shellsetu_${VERSION}_${OS}_${ARCH}.tar.gz" shellsetu
    sudo install -m 0755 shellsetu /usr/local/bin/shellsetu
    shellsetu version
    ```

=== "Windows (PowerShell)"

    ```powershell
    $Version = "0.2.0"
    Invoke-WebRequest "https://github.com/cb-sigma/shellsetu/releases/download/v$Version/shellsetu_${Version}_windows_amd64.zip" -OutFile shellsetu.zip
    Expand-Archive shellsetu.zip -DestinationPath "$env:LOCALAPPDATA\shellsetu"
    & "$env:LOCALAPPDATA\shellsetu\shellsetu.exe" version
    ```

    Add that folder to your `PATH`, and compare the zip's SHA-256 (`Get-FileHash shellsetu.zip`) with
    `checksums.txt` from the same release.

=== "go install"

    With Go 1.27 or newer (the binary then reports its version as `dev`):

    ```sh
    go install github.com/cb-sigma/shellsetu/cmd/shellsetu@v0.2.0
    ```

=== "From source"

    ```sh
    git clone https://github.com/cb-sigma/shellsetu.git && cd shellsetu
    make cli          # bin/shellsetu-<os>-<arch>[.exe] for all six platforms
    ```

## Turn it on at the relay

**The command-line sign-in is off until the relay's administrator turns it on.** It uses a public client of its own,
whose tokens are bound to this relay's origin, so that a look-alike server cannot replay a person's token at the real
relay.

```sh
PUBLIC_HOST=ssh.example.com                  # required: the origin is https://<PUBLIC_HOST>
OIDC_CLI_CLIENT_ID=shellsetu-cli             # a separate public client at your issuer, never OIDC_CLIENT_ID
# OIDC_CLI_AUDIENCE=<API application ID>     # Entra ID only, and required there
# OIDC_CLI_SCOPES="openid offline_access"    # the default; bare scope names only
# OIDC_CLI_DEVICE=on                         # allows shellsetu login --device (off by default)
```

What the issuer needs is on each identity provider's page: [Entra ID](../integrations/identity/entra-id.md#command-line-and-agent-sign-in),
[Okta](../integrations/identity/okta.md#command-line-and-agent-sign-in),
[Keycloak](../integrations/identity/keycloak.md#command-line-and-agent-sign-in), and
[others](../integrations/identity/other-providers.md). In short: a second public client with a loopback redirect
(`http://127.0.0.1/callback`, any port), and JWT access tokens whose `aud` is exactly `https://ssh.example.com`.

If you sign certificates with Vault, add the CLI audience to the JWT role and bind the authorized party; see
[Vault](../integrations/ssh-ca/vault.md#for-the-command-line). A setting that would undo the binding is warned about
and leaves the command line off; the page is not affected.

## Sign in

```sh
shellsetu login --server https://ssh.example.com            # opens the browser; the first time, asks you to trust the server
shellsetu login --server https://ssh.example.com --device   # a code to enter elsewhere, only where the server allows it
shellsetu logout                                            # --forget-server also forgets that you trusted it
```

- **The first sign-in to a server is confirmed**: shellsetu shows the relay's origin and the sign-in service's host
  and asks `[y/N]` (`--trust-server` where there is no terminal). It then **pins** the issuer, the client ID, the
  resource and the scopes, and refuses any later change until `shellsetu logout --forget-server`.
- **An organisation's list of servers** (`relays.json` in the configuration directory) replaces that question; with it
  in place, a server it does not list is refused.
- **Browser sign-in**: the authorization code flow with PKCE and a loopback redirect on `127.0.0.1`. It gives up after
  5 minutes; `--no-browser` only prints the address.
- **Device sign-in** (`--device`): prints the address and the code, and polls until you approve, decline, or the code
  expires (at most 15 minutes). Prefer the browser sign-in: a device code can be phished.
- **Tokens are kept** in the OS keychain (macOS Keychain, Windows Credential Manager, the Secret Service on Linux), or,
  where there is none, in a file only you can read under the configuration directory. `SHELLSETU_TOKEN_STORE=file`
  always uses the file. No token is ever printed or logged.
- **Every token is checked before it is kept**: it must be a JWT bound to this relay's origin and to the CLI client.

The server is remembered from the last login; `--server` or `SHELLSETU_SERVER` choose another.

## Connect

```sh
shellsetu ls                                   # NAME, ID, HOST: the servers you may open
shellsetu ssh web-1                            # an interactive shell
shellsetu ssh admin@web-1 -- uptime            # a command: its output, its exit status
shellsetu ssh -t web-1 -- top                  # a command with a terminal
shellsetu ssh web-1:2222                       # a listed server on a port of your choosing (or -p 2222 web-1)
shellsetu ssh --identity ~/.ssh/id_ed25519 web-1
shellsetu ssh --password web-1                 # a password and the server's questions, typed here, not shown
shellsetu ssh 192.0.2.10:2222                  # a connection of your own (where SSH_ALLOWED_NETWORKS allows it)
shellsetu forget-host web-1                    # after an expected host key change
```

- **A server** is its name, ID or address in the list (letter case aside). The user is `root` unless `-l user` or
  `user@server` says otherwise.
- **What `ssh` does**: makes an Ed25519 key in memory; has the relay sign it; asks for a ticket with the certificate's
  serial and fingerprint and `clientKind: "cli"`; opens the WebSocket and runs SSH over it.
- **Where the relay signs no certificates**, `--identity <file>` logs in with your own key (and `<file>-cert.pub` when
  it is there), and `--password` with a password. A relay without sign-in needs no login: `ls` works, and `ssh` with
  `--identity` or `--password`.
- **Host keys** are trusted per server name (and per `[name]:port` on another port). A new key is shown and asked
  about; `--accept-new-host-key` trusts it without asking. A changed key is always refused.
- **Exit status**: the command's own; 255 when the connection failed or was lost; 1 for shellsetu's own failures; 2 for
  a mistake on the command line.

Every command and flag is listed in the [CLI reference](../reference/cli.md).

## Check it works

1. `shellsetu login --server https://ssh.example.com` says where it kept the tokens.
2. `shellsetu ls` lists the same servers as the page.
3. `shellsetu ssh web-1 -- hostname` prints the server's name.
4. The relay's log (without an access service) has `relay opened … client_kind=cli`; an access service is sent
   `clientKind: "cli"`.

## Troubleshooting

| Message or symptom | Cause and fix |
| --- | --- |
| `shellsetu login` refuses: the server has no command-line sign-in | `OIDC_CLI_CLIENT_ID` is not set, or a warning at the relay's startup says why it is off |
| "the sign-in service issued a token that is not bound to <origin> (opaque or for another audience)" | the issuer's API/audience is not exactly the origin, or the token has two audiences; see your identity provider's page |
| The server's settings changed since you trusted it | shellsetu pinned the issuer, client, resource and scopes: if the change is expected, `shellsetu logout --forget-server` and sign in again |
| "This server's relay does not sign certificates; …" | use `--identity` or `--password` |
| A host key changed | if expected, `shellsetu forget-host <server>` |

## Limits

- `shellsetu cp` is not built: use `shellsetu ssh web-1 -- cat file > file`, or the MCP server's file tools.
- A person's tokens are kept so each command does not sign in again; anyone who can run programs as that user can use
  them. On a shared machine, `shellsetu logout` after use.
- Providers that cannot bind a token to the relay's origin (Google, Dex without resource support) leave the command
  line off.
