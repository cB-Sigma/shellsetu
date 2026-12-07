# Security model

The relay's rules are the product's security. This page lists what ShellSetu will and will not do, and what is left
to your other systems. The full detail is in the guide's
[The relay and its rules](../GUIDE.md#the-relay-and-its-rules).

## What is protected, and where

| Asset | Where it lives | Who can see it |
| --- | --- | --- |
| The SSH session (keystrokes, output, files) | encrypted end to end between the client and sshd | the client and the server only; the relay sees ciphertext |
| The private key | made in the tab (or the CLI process) in memory; never sent, never stored | the tab only. A reload makes a new one |
| An imported key, passphrase or password | the tab's memory; a password only for one login attempt | the tab only, unless the person saves it in their [keychain](../integrations/keychain.md) |
| Sign-in tokens | the tab's memory; for the CLI, the OS keychain or a file only the user can read | the tab, the relay (to verify), and your CA (to sign) |
| The certificate | the tab's memory | the relay keeps only its serial, key fingerprint, owner and expiry, in memory |

## The relay's rules

**Named servers only.** A request names a target; the address comes from the configuration (`SSH_TARGETS`), the
access service's answer, or the mesh, never from the request. An unknown name is refused before the WebSocket opens.
The one exception, off unless you set `SSH_ALLOWED_NETWORKS`, is a personal connection to an IP address inside the
networks you name.

**Never this machine.** On a port the person chose and for personal connections, loopback, link-local (where cloud
metadata services live), multicast, broadcast, unspecified and the relay's own addresses are never dialled. Host
names are resolved once and the session dials only the addresses kept.

**Only SSH, whatever the port.** After dialling, nothing is copied either way until both sides have shown that they
speak SSH: the client's identification line, then the server's identification line and the start of its first
binary packet, a KEXINIT. Every port the relay dials receives the client's identification line and nothing else
until the server answers as SSH. A port where a database or web server listens is closed with 4007, and nothing it
sent reaches the browser. So the relay is no tunnel to other services.

**This service's own page only.** With `PUBLIC_HOST` set, the `Host` header must be that name and the `Origin` header
absent or exactly `https://<PUBLIC_HOST>`. Every route except `GET /health` answers 421 to another host name, which
stops a DNS-rebinding page. A request without any `Origin` header (the CLI, curl) is let through and held to
everything else; a foreign origin, including `Origin: null`, never is.

**Bounded.** At `RELAY_MAX_SESSIONS` (default 64) further sessions are refused with 503. The relay pings the browser
every 25 seconds and drops one that does not answer within 20; messages are binary and at most 1 MiB. Personal
connections and ports of the person's choosing are rate-limited to 30 a minute per person.

**A strict Content-Security-Policy.** The page runs only its own files and talks only to this server (and, with
sign-in, the issuer and Vault). No inline or remote script; no framing.

## With sign-in

- **The relay verifies the token itself**: the RS256 signature against the issuer's keys, the issuer, the audience,
  the validity (60 seconds of clock difference) and that it names a person. An issuer that cannot be reached with
  nothing cached is 503, never "let in".
- **A ticket, not a token, opens the WebSocket.** The page POSTs for a ticket with the token in the `Authorization`
  header. A ticket is 32 random bytes that work once, for 30 seconds, for that server on that port, from the same
  client address. Tokens never travel in a URL, and request logs never include the query.
- **Certificates are signed by the relay**, from a public key and the person's token. It never receives a private
  key. With Vault it revokes its login's token whatever happened, and it logs neither token nor certificate.
- **The access service decides twice**: at `authorize` before the ticket, and at `sessions` before any byte is
  carried. A session it does not record, or tells the relay to cut, is closed.
- **The mesh can only take access away**, and it is asked again while a session runs.
- **Incomplete settings fail closed.** Any part set up halfway makes the relay refuse everything with 503
  `misconfigured`; it never falls back to the trial's open relay.

## Clients and claims

Some things the relay is told, it cannot check, and it says so:

- **Which certificate a session logs in with** is the client's claim (`certificateSerial`,
  `certificateFingerprint`). The SSH connection is encrypted, so the relay cannot see which certificate was presented.
  The server's own log is the evidence; these fields are how to find the line. When the relay signed that
  certificate for the same person, it adds `certificateVerified: true`.
- **Which kind of client opened a session** (`browser`, `cli`, `agent`) is the client's claim, and it may narrow,
  never widen. With an agent app (`OIDC_AGENT_CLIENT_ID`), an agent is known by its credential instead. See
  [AI agents](../terminal-and-agents/ai-agents.md).

## What is not the relay's job

- **What a person may do on a server.** That is the server account and its sudo rules. A certificate's principals
  decide which accounts it opens.
- **Revoking a certificate.** Certificates are short-lived instead. A certificate, once signed, works off the relay,
  with any SSH client, on every server that trusts the CA. The access service and mesh checks cover sessions through
  the relay only: to make them binding, let only the relay reach port 22 or bind certificates to the relay's address
  (see [Make ShellSetu the only way in](../getting-started/prepare-your-servers.md#make-shellsetu-the-only-way-in)).
- **Recording session content.** The relay cannot see it. Use the server's own audit (auditd) for that; see
  [Logs and SIEM](../integrations/logs-siem.md).
- **The security of your identity provider, CA, access service and SSH servers.**

## Reporting a vulnerability

Report privately through GitHub Security Advisories; see [Security](../project/security.md).
