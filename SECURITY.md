# Security Policy

## Supported versions

Security fixes are made on the latest release line. Please upgrade to the newest version before reporting.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report privately through GitHub: on the repository page, open **Security**, then **Report a vulnerability**, or go straight to <https://github.com/cb-sigma/shellsetu/security/advisories/new>.

Include what you found, how to reproduce it, the version (the page's About dialog, or `shellsetu version` for the command-line client), how the relay was configured (which settings were set, never their secret values), and the impact you expect. You can expect an acknowledgement within a few working days. Once a fix is ready, a release and an advisory are published, with credit to you unless you prefer otherwise.

## Scope and design notes

ShellSetu is a browser SSH client and the relay that carries its connections. The SSH protocol runs in the browser (Go compiled to WebAssembly); the relay only copies bytes between a WebSocket and a server it is allowed to dial. Its rules are the product's security ([the guide, "The relay and its rules"](docs/GUIDE.md#the-relay-and-its-rules)):

- It dials only servers an administrator named (`SSH_TARGETS`, an access service or a mesh), plus, only where `SSH_ALLOWED_NETWORKS` names networks, addresses inside them. Loopback, link-local, multicast and its own addresses are never dialled, and names are resolved and pinned.
- It carries only SSH, whatever the port: nothing beyond the client's identification line reaches a port that does not answer as SSH.
- It answers only its own page (`PUBLIC_HOST`), caps sessions, and sends a strict Content-Security-Policy.
- With sign-in it verifies the token itself; the token never travels in a URL (the WebSocket takes a single-use ticket).
- It signs certificates from a public key and the person's token. It never receives a private key, and it logs neither tokens nor certificates.

Private keys, passphrases and passwords stay in the browser tab's memory. The one exception is the keychain, which the person asks for: Vault, a cloud secret store, or the browser's IndexedDB under a key wrapped by their passphrase ([docs/KEYCHAIN.md](docs/KEYCHAIN.md)). The command-line client keeps its sign-in tokens only in the OS keychain or a file only the user can read.

Things that are particularly interesting to hear about:

- any way to make the relay connect to a host or port it should not, or to carry anything but SSH,
- any path by which a private key, passphrase, password, token or certificate leaves the tab, is stored, or is logged,
- bypasses of sign-in, of the access service's or the mesh's decision, or of the single-use WebSocket ticket,
- cross-site scripting or terminal escape sequences that reach outside the terminal,
- a configuration that is meant to fail closed but falls back to something wider.

Out of scope: the security of the SSH servers you connect to, of your identity provider, Vault or access service, and findings that need an administrator to configure the relay against the documentation's advice.
