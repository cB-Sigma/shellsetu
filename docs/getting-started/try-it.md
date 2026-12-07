# Try it

The trial needs no settings beyond the servers it may reach. There is no sign-in: people import a private key they
already have (with its certificate, if your servers use one) or log in with a password.

!!! warning "The trial has no sign-in"
    Anyone who can reach the page can use the relay to reach the SSH ports of the servers you list. Your servers'
    own SSH authentication still decides who gets in, but run the trial only where the intended people can reach it,
    or [set up sign-in](set-it-up.md).

## With Docker

Name the servers the relay may reach as `name=host` or `name=host:port`, comma-separated:

```sh
docker run --rm -p 8080:8080 \
  -e PUBLIC_HOST=localhost:8080 \
  -e SSH_TARGETS=web-1=192.0.2.10,db-1=192.0.2.20:2222 \
  ghcr.io/cb-sigma/shellsetu:0.1.0
```

Replace the addresses with servers the container can reach. Then:

1. Open <http://localhost:8080>.
2. Import a private key (drop the file, choose it, or paste it), with its certificate if your servers want one, or
   choose to log in with a password.
3. Click a server. Accept its host key the first time. You get a terminal tab; the folder button beside the server
   opens a Files tab (SFTP) instead.

The key stays in the tab's memory only: it is never sent to the relay, never written to browser storage, and a
reload forgets it.

??? info "What the settings do"
    - `SSH_TARGETS` is the list of servers. Names are lowercase letters, digits, `-` and `.`; hosts are IP addresses
      or DNS names; the port is 22 unless you give one. An entry that does not fit is left out with a warning.
    - `PUBLIC_HOST` is the one host name the page is opened under. With it set, other `Host` headers get 421, and the
      relay accepts only that page's origin. For `localhost` and `127.0.0.1` plain `http://` is accepted, which is
      what makes this local trial work. In production it is required; see the
      [production checklist](production-checklist.md).

    Every other setting is optional. With none of them set the relay still starts; it logs a warning that it has no
    servers. See [Settings](../reference/settings.md).

## From source, with a development SSH server

If you have no server handy, the repository has a development SSH server that writes a key and a certificate to log
in with. You need Go 1.27 and Node 24.22.1 or newer.

```sh
git clone https://github.com/cb-sigma/shellsetu.git
cd shellsetu
make build                                          # SSH client, web app, then bin/server
go run ./scripts/devsshd -port 2222 -dir /tmp/devsshd &
SSH_TARGETS=dev=127.0.0.1:2222 ./bin/server         # open http://127.0.0.1:8080
```

Import `/tmp/devsshd/id_ed25519` and `/tmp/devsshd/id_ed25519-cert.pub` in the page and connect to `dev`.

!!! note
    devsshd listens on 127.0.0.1 only and runs commands as whoever started it, for anyone holding that key. It is a
    development tool and is never part of the container image.

## Check it works

- The page lists your servers in the sidebar.
- A click on a server opens a terminal; the status bar shows the latency, and marks the session **Post-quantum** or
  **Classical** depending on the key exchange your server agreed to.
- The container's log has a `relay opened` line when the session starts and `relay closed` when it ends:

    ```json
    {"time":"…","level":"INFO","msg":"relay opened","target":"web-1","sessions":1,…}
    ```

If a server does not come up, the tab's card says why in a sentence. The common cases:

| What you see | Likely cause |
| --- | --- |
| The server's SSH port could not be reached (4001) | the container cannot reach that host and port |
| That port does not answer as an SSH server (4007) | something other than sshd listens there |
| The page answers 421 | you opened it under a host name other than `PUBLIC_HOST` |

## Next

The trial is how ShellSetu starts, not where it stops. [Set it up](set-it-up.md) walks you through sign-in,
certificates, the server list and logs.
