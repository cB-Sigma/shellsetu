# CLI reference

`shellsetu`, the command-line client and MCP server. Install and set-up are on [Command-line client](../terminal-and-agents/cli.md)
and [AI agents](../terminal-and-agents/ai-agents.md).

```text
shellsetu login --server https://ssh.example.com [--device] [--agent]
shellsetu logout [--server URL]
shellsetu ls [--server URL]
shellsetu ssh [options] <server> [-- command...]
shellsetu forget-host [--server URL] <server>
shellsetu mcp [--server URL] --allow <patterns> [--read-only] [--user name] [--identity file]
shellsetu version
```

`shellsetu <command> -h` shows a command's options. The server is remembered from the last login; `--server` or
`SHELLSETU_SERVER` choose another.

## `login`

| Flag | Meaning |
| --- | --- |
| `--server URL` | the ShellSetu server, e.g. `https://ssh.example.com` |
| `--device` | sign in on another device (device code), for a machine without a browser; only where the server allows it (`OIDC_CLI_DEVICE=on`) |
| `--no-browser` | print the sign-in address instead of opening the browser |
| `--trust-server` | at the first sign-in to a server, trust it without being asked (where there is no terminal) |
| `--agent` | sign in with the server's agent app, for `shellsetu mcp` (only where the server has one: `OIDC_AGENT_CLIENT_ID`) |

## `logout`

| Flag | Meaning |
| --- | --- |
| `--server URL` | the server |
| `--forget-server` | also forget what was trusted about the server at the first sign-in |

Removes the tokens (the person's and the agent app's) from the keychain and the file alike.

## `ls`

Lists the servers you may open: `NAME`, `ID`, `HOST` (`host:port` when the port is not 22).

## `ssh`

```sh
shellsetu ssh [options] <server> [-- command...]
```

| Flag | Meaning |
| --- | --- |
| `-l user` | the user to log in as (default `root`; also `user@server`) |
| `-p port` | the port to connect to, instead of the server's own (also `server:port`) |
| `-t` | give the command a terminal (a shell always has one) |
| `--identity file` | log in with this private key of your own (and `<file>-cert.pub` when there is one) instead of a certificate from the server |
| `--password` | log in with a password and whatever else the server asks (typed on the terminal, not shown) |
| `--accept-new-host-key` | trust a server's host key the first time without asking (a changed key is still refused) |
| `-v` | say each connection step |

`<server>` is a listed server's name, ID or address (`host:port` when its port is not 22), or, where the relay allows
connections of your own, an IP address with an optional port: `192.0.2.10`, `192.0.2.10:2222`, `[2001:db8::10]:2222`.

## `forget-host`

Removes a trusted host key, when a change is expected. Takes the name the key is kept under: the server's name,
`[name]:port` on a port other than 22, or for a connection of your own its ID (`addr:192.0.2.10`,
`addr:192.0.2.10:2222`).

## `mcp`

Serves the Model Context Protocol on standard input and output.

| Flag | Meaning |
| --- | --- |
| `--server URL` | the server |
| `--allow patterns` | servers agents may use: names or IDs, with `*`, `?` and `[…]`, comma-separated or given again. Default: none |
| `--read-only` | refuse `write_file`, and `run_command` except a few read-only commands (a convenience, not a security boundary) |
| `--user name` | the user to log in to servers as (default `root`) |
| `--identity file` | a private key file to log in with (not passphrase-protected); the agent is then whoever that key logs in as |
| `--accept-new-host-keys` | trust the host key of a server not seen before |
| `--config file` | a JSON file with `server`, `allow`, `readOnly`, `user`, `identity` and `acceptNewHostKeys`; flags given override it |

## `version`

Prints `shellsetu <version> (<Go version>, <os>/<arch>)`.

## Environment

| Variable | Meaning |
| --- | --- |
| `SHELLSETU_SERVER` | the server, instead of the last one signed in to |
| `SHELLSETU_CONFIG_DIR` | the configuration directory; default `shellsetu` in the user's configuration directory (`~/.config/shellsetu`, `~/Library/Application Support/shellsetu`, `%AppData%\shellsetu`). Refused on Windows |
| `SHELLSETU_TOKEN_STORE` | `file`: keep tokens in `sessions/<hash>.json` (mode 0600) instead of the OS keychain |

## Files

In the configuration directory: `trusted.json` (what was pinned at the first sign-in to each server),
`relays.json` (an organisation's list of servers, optional), `sessions/` (tokens, where there is no OS keychain) and
`known_hosts/<hash>.json` (host keys, one file per relay).

## Exit status

| Status | Meaning |
| --- | --- |
| the command's | `ssh` with a command |
| 0 | success |
| 1 | shellsetu's own failure |
| 2 | a mistake on the command line |
| 255 | the connection failed or was lost |
| 128 + n | ended by signal n |
