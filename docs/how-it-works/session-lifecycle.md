# Session lifecycle

This is one session from click to close, with sign-in, a certificate issuer, an access service and a mesh check
all switched on. Without one of them its steps are simply skipped: the trial is only the WebSocket and the SSH gate.

```mermaid
sequenceDiagram
  autonumber
  actor P as Person
  participant T as Browser tab (ssh.wasm)
  participant I as Identity provider
  participant R as ShellSetu relay
  participant C as CA (Vault / step-ca / own key)
  participant A as Access service
  participant M as Mesh (Tailscale / NetBird)
  participant S as sshd

  P->>T: open https://ssh.example.com
  T->>I: authorization code + PKCE
  I-->>T: ID token (kept in memory)
  T->>R: GET /api/v1/targets (Bearer token)
  R->>A: POST /targets
  R->>M: which servers may this device reach?
  R-->>T: the person's servers
  Note over T: makes an Ed25519 key in the tab
  T->>R: POST /api/v1/certificates {publicKey} (Bearer token)
  R->>M: is this the person's device?
  R->>C: sign the public key for this person
  C-->>R: certificate
  R-->>T: certificate, serial, validBefore
  P->>T: click web-1
  T->>R: POST /api/v1/relay/tickets {target, certificateSerial, certificateFingerprint}
  R->>A: POST /authorize
  A-->>R: allowed, host, port
  R->>M: may this device reach web-1?
  R-->>T: single-use ticket (30 s)
  T->>R: WebSocket /api/v1/relay?target=web-1&ticket=…
  R->>M: asked again as the session opens
  R->>S: TCP connect
  Note over R,S: SSH gate: client line, then server line + KEXINIT
  R->>A: POST /sessions (decides again)
  A-->>R: state OPEN, host
  Note over R: logs "relay opened", sends session.opened
  T-->>S: SSH handshake and login with the certificate (encrypted end to end)
  loop every 20 s
    R->>A: POST /sessions/heartbeat (open, closed)
    A-->>R: disconnect: [...]
  end
  loop every MESH_RECHECK_EVERY (60 s)
    R->>M: still allowed?
  end
  P->>T: exit
  Note over R: logs "relay closed", sends session.closed, reports the end in the next heartbeat
```

## The steps

**Sign-in.** The page sends the person to the issuer with the authorization code flow and PKCE (S256), as a public
client. The tokens come back to the tab and stay in its memory. sessionStorage holds only the PKCE verifier, state
and nonce while the browser is away, and afterwards a flag that the tab was signed in.

**The host list.** `GET /api/v1/targets` with the token. With an access service, its `targets` answer; otherwise
`SSH_TARGETS` or the mesh's discovery. A mesh check leaves out servers the device may not reach.

**The certificate.** The SSH client makes an Ed25519 key in the tab, and the page sends only the public half with the
token. The relay has the CA sign it and logs `certificate issued`. The certificate is renewed with a new key a fifth
of its lifetime before it expires (at least 30 seconds, at most 5 minutes before).

**The ticket.** A browser cannot set headers on a WebSocket, and a token must never be in a URL. So the page asks for
a ticket with the token, and the relay asks `authorize`. With a certificate, the page also says its serial and key
fingerprint, which the relay keeps with the ticket. The ticket works once, for 30 seconds, for that server on that
port, from the same client address.

**The WebSocket.** The relay redeems the ticket, asks the mesh again, and dials the address `authorize` answered.

**The SSH gate.** Nothing is copied until both sides have shown they speak SSH. A port that answers with something
else is closed with 4007; a port that stays silent for 20 seconds with 4009.

**Recording.** Before any byte is carried, the relay reports the session to the access service, which decides once
more. Refused: closed with 4004. Not answered: 4005. Then the relay logs `relay opened` and sends the
`session.opened` event.

**The SSH login.** Inside the encrypted connection, between the tab and sshd. The relay has no part in it. sshd logs
the certificate's key fingerprint and serial.

**While it runs.** Every 20 seconds a heartbeat lists the open and ended sessions; any session the access service
lists in `disconnect` is closed with 4004. If no heartbeat is answered for 2 minutes, the relay closes its sessions
with 4005. The mesh is asked again every `MESH_RECHECK_EVERY`; a "no" closes the session with 4004.

**The end.** `relay closed` (duration, bytes each way), `session.closed`, and the end in the next heartbeat. On
SIGTERM the relay closes its sessions with 1001 and reports them as `RELAY_SHUTDOWN`.

## Close codes

The page tells these apart and explains each.

| Code | Meaning |
| --- | --- |
| 4001 | the server's SSH port could not be reached |
| 4002 | the connection to the server ended |
| 4003 | the browser stopped answering the relay's pings |
| 4004 | the access service or the mesh ended or refused the session |
| 4005 | the access service or the mesh could not be asked |
| 4006 | an agent's session reached `AGENT_MAX_SESSION` |
| 4007 | the port does not answer as an SSH server |
| 4008 | the client did not start with an SSH identification line |
| 4009 | the SSH handshake did not start within 20 seconds |
| 1001 | the relay is stopping |

The page reconnects by itself, with backoff, when the path drops. It does not reconnect after 4004 or 4005.

## Reconnects and background tabs

A reload forgets the key and the certificate; the page makes a new key and has it signed. Tabs come back as
placeholders and reconnect. A password is never kept: a reconnect asks again. A tab that the browser froze in the
background loses its WebSocket and reconnects once it is shown again.
