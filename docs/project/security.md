# Security

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Report privately through GitHub: on the repository page,
open **Security**, then **Report a vulnerability**, or go straight to
[github.com/cb-sigma/shellsetu/security/advisories/new](https://github.com/cb-sigma/shellsetu/security/advisories/new).

Include what you found, how to reproduce it, the version, how the relay was configured (which settings were set,
never their secret values), and the impact you expect. Security fixes are made on the latest release line.

The full policy, including what is in and out of scope, is
[SECURITY.md](https://github.com/cb-sigma/shellsetu/blob/main/SECURITY.md).

## Especially interesting

- any way to make the relay connect to a host or port it should not, or to carry anything but SSH;
- any path by which a private key, passphrase, password, token or certificate leaves the tab, is stored, or is logged;
- bypasses of sign-in, of the access service's or the mesh's decision, or of the single-use WebSocket ticket;
- cross-site scripting, or terminal escape sequences that reach outside the terminal;
- a configuration meant to fail closed that falls back to something wider.

## How ShellSetu is built to be secure

See the [security model](../how-it-works/security-model.md).
