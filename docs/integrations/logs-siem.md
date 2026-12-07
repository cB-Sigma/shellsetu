# Logs and SIEM

You already collect container output and sshd's log into Loki, Elasticsearch, Splunk or another SIEM. ShellSetu adds
to it, and does not replace it: the relay writes JSON lines to standard output, the certificate serial ties each relay
session to the login on the server, and a "Show logs" link opens your search at that serial.

## What it gives you

- **An audit log** of every session, ticket, certificate and refusal, as JSON lines whose messages and fields are a
  documented contract.
- **One thread through every record**: the certificate serial is in the relay's log, the webhook, the access service's
  record and sshd's login line.
- **A "Show logs" link** in each session tab's status bar, to your log search, filled with that session's serial,
  host, user and times.
- With auditd on the servers, **what happened inside the session**, found by the same login.

```mermaid
flowchart LR
  relay["Relay stdout:<br/>relay opened … cert_serial=4242"] --> store[("Your log store / SIEM")]
  sshd["sshd: Accepted publickey …<br/>(serial 4242)"] --> store
  audit["auditd / laurel:<br/>commands in that login"] --> store
  hook["Webhook:<br/>session.opened, certificate.issued"] --> store
  store --> link["Show logs link<br/>{serial}, {host}, {start}, {end}"]
```

## The relay's log format

One JSON object per line on standard output. Every line has `time` (RFC 3339 with nanoseconds), `level` (`DEBUG`,
`INFO`, `WARN`, `ERROR`) and `msg`; the fields follow. `LOG_LEVEL` (default `info`) drops the levels under it.

```json
{"time":"2026-12-04T09:58:03.511Z","level":"INFO","msg":"relay opened","target":"web-1","sessions":3,"user":"ada@example.com","client":"192.0.2.77","cert_serial":"4242","cert_fingerprint":"SHA256:mVPwvezndPv/ARoIadVY98vAC0g+P/5633yTC4d/wXE","cert_verified":true}
```

**The list of messages and fields is a contract.** A test (`internal/logcontract`) fails when a documented message or
field changes, or when the code logs a fixed message at `INFO` or above that is not documented. New fields may be
added; a field is never renamed or given another type without the document changing.

The lines to alert on first:

| `msg` | Level | When | Key fields |
| --- | --- | --- | --- |
| `relay opened` | INFO | a session's server answered as SSH and the session was recorded | `target`, `port`, `session`, `user`, `client`, `cert_serial`, `cert_fingerprint`, `cert_verified`, `client_kind`, `credential_kind` |
| `relay closed` | INFO | a session ended | `target`, `duration_ms`, `bytes_to_server`, `bytes_to_browser`, `browser_silent` |
| `relay refused` | INFO | a request was not carried | `reason` (`origin`, `ticket`, `address`, `listed`, `listed_hidden`, `port_not_allowed`, `personal_limit`, `not_ssh_server`, `ssh_timeout`, `server_closed`, `not_ssh_client`, `ended`), `target`, `user` |
| `relay target unreachable` | WARN | a server's port could not be reached | `target`, `port`, `err` |
| `certificate issued` | INFO | the relay had a certificate signed | `user`, `serial`, `valid_before`, `client_kind`, `issuer` |
| `certificate issuer unreachable` | WARN | the CA cannot be reached (with step-ca, nobody gets a certificate) | `issuer`, `addr`, `cause` |
| `access refused` | INFO | the access service said no | `reason` |
| `mesh refused` | INFO | the mesh said no | `provider`, `reason`, `target`, `user` |
| `agent refused` | INFO | the agent policy refused | `reason`, `subject`, `user` |
| `webhook event dropped` | WARN | an event could not be delivered | `event`, `event_id`, `reason`, `attempts` |

**With an access service**, `relay opened` names the session ID it holds and no person: the access service is the
record. **Without one** (and for personal connections), `relay opened` names the user, the client address and the
certificate, because the log is then the only record. Keep it.

The full list of every line and field, with which are personal data, is [LOGS.md](../LOGS.md).

### Personal data

`user`, `client` and `subject` name or locate a person. `LOG_CLIENT_ADDRESS` writes less:

| Value | A client address is written as |
| --- | --- |
| `full` (default) | `client=192.0.2.77` |
| `truncated` | the IPv4 /24 or IPv6 /48: `client=192.0.2.0/24` |
| `off` | not at all |

It applies to the log and the webhook's events; it never changes what the access service is told. Retention, access
and legal basis are yours to decide.

## Shipping the logs

ShellSetu needs no shipper of its own. Collect:

1. **The relay's standard output**, as you collect any container's (for example a Grafana Alloy, Promtail, Fluent
   Bit, Vector or Filebeat agent on the nodes). The lines are JSON already: parse them as JSON, and keep `msg` and
   `cert_serial` as searchable fields.
2. **sshd's log** from every server (journald or `/var/log/auth.log` / `/var/log/secure`). sshd logs a certificate
   login as:

    ```
    Accepted publickey for <user> from <relay address> port <port> ssh2: ED25519-CERT SHA256:<fingerprint> ID <key id> (serial <serial>) CA ED25519 SHA256:<CA fingerprint>
    ```

3. **auditd**, if you record commands (below).

The examples on this page label the relay's lines `app="web-ssh"` and sshd's `job="sshd"` in Loki. Use your own labels.

## auditd and laurel

The relay cannot see inside a session; your servers can. An execve audit rule records every program a login starts,
and the login hangs on the session the certificate opened:

```sh
# /etc/audit/rules.d/exec.rules (example)
-a always,exit -F arch=b64 -S execve -k exec
-a always,exit -F arch=b32 -S execve -k exec
```

A raw `audit.log` keeps an event's records on separate lines. [laurel](https://github.com/threathunters-io/laurel)
(or auditbeat) merges each event into one JSON line, which a log store can search and a view can filter.

**Autocomplete's lookups.** The terminal's autocomplete runs two fixed read-only commands on the server (history and
path lookups), which an execve rule records. **Keep the raw record complete** and hide them only in views, and only
when both of an event's records say so: the `EXECVE` record is `argc=3`, `a1="-c"` and `a2` exactly one of the two
fixed strings, **and** the `SYSCALL` record's `exe` is a login shell. Never match the word `webssh-suggest` alone:
anyone could append it to any command. With laurel's JSON in Loki:

```logql
{job="laurel"}
  | json exe="SYSCALL.exe", argc="EXECVE.argc", a1="EXECVE.ARGV[1]", a2="EXECVE.ARGV[2]"
  | exe !~ "^/(usr/)?bin/(bash|sh|dash|zsh)$" or argc != 3 or a1 != "-c" or (a2 != `<history lookup>` and a2 != `<path lookup>`)
```

The two exact strings, and their hex form as auditd writes them, are in the guide's
[Autocomplete](../GUIDE.md#autocomplete) section. People can switch autocomplete off in Settings, and then nothing is
run on the server.

## "Show logs": `LOG_SEARCH_URL`

Set `LOG_SEARCH_URL` to a URL template. The page fills these placeholders for the tab's connection, URL-encoded:

| Placeholder | Filled with |
| --- | --- |
| `{serial}` | the serial of the certificate the connection logged in with; empty for a password, a key without a certificate, or a keychain identity |
| `{host}` | the server's address, as in the host list |
| `{user}` | the signed-in person; empty without sign-in |
| `{session}` | the relay's session ID; **empty in the page today** |
| `{start}` | when the connection came up, RFC 3339 UTC with milliseconds |
| `{end}` | when the link was clicked |

Rules, checked at startup and by the page: https only (http only for `localhost` and `127.0.0.1`); no user or
password; only these placeholders, in lower case; no other brace (write `%7B` or `%7D`); no placeholder in the scheme
or host; at most 4096 characters. A template that breaks one is warned about and no link is shown.

!!! warning "The template is public"
    `/api/v1/config` answers it to anyone who can open the page. Never put a token or an API key in it; let the log
    tool's own sign-in protect the logs. And a filled link carries `{user}` into browser history and the tool's access
    logs: leave it out where that matters; `{serial}` is usually enough.

=== "Grafana (Loki)"

    LogQL `{job="sshd"} |= "(serial {serial})"` between `{start}` and `{end}`, with the JSON of `panes`
    percent-encoded. Replace `loki-uid` with your data source's UID and `job` with your label:

    ```
    https://grafana.example.com/explore?schemaVersion=1&orgId=1&panes=%7B%22ws%22:%7B%22datasource%22:%22loki-uid%22,%22queries%22:%5B%7B%22refId%22:%22A%22,%22datasource%22:%7B%22type%22:%22loki%22,%22uid%22:%22loki-uid%22%7D,%22expr%22:%22%7Bjob%3D%5C%22sshd%5C%22%7D%20%7C%3D%20%5C%22(serial%20{serial})%5C%22%22%7D%5D,%22range%22:%7B%22from%22:%22{start}%22,%22to%22:%22{end}%22%7D%7D%7D
    ```

    The relay's own lines for the same session: `{app="web-ssh"} | json | cert_serial="{serial}"`.

=== "Kibana"

    KQL on the sshd message, the time range in `_g`:

    ```
    https://kibana.example.com/app/discover#/?_g=(time:(from:'{start}',to:'{end}'))&_a=(query:(language:kuery,query:'process.name:sshd%20and%20message:%22serial%20{serial}%22'))
    ```

=== "Splunk"

    Splunk's `earliest` and `latest` do not take RFC 3339, so the template bounds the search relatively:

    ```
    https://splunk.example.com/en-US/app/search/search?q=search%20sourcetype%3Dsshd%20%22(serial%20{serial})%22%20OR%20%22{host}%22&earliest=-24h&latest=now
    ```

Another tool? See [Plug in your own log search](../byo/log-search.md).

## Check it works

1. Open a session with a certificate. In your log store, find `relay opened` (or `certificate issued`) and note the
   serial.
2. Search sshd's log for `(serial <that serial>)`: the login is there.
3. With `LOG_SEARCH_URL` set, the session tab's status bar has **Show logs**, and it opens that search.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| No **Show logs** link | `LOG_SEARCH_URL` broke a rule (the startup warning says which), or the connection has no certificate (`{serial}` empty is still shown; check the template) |
| `relay opened` has no `user` | an access service is configured: its record names the person, keyed by `session` |
| sshd's log has no serial | the login did not use a certificate (a password or a plain key) |
| The relay's `from` in sshd's log is the relay | expected: the relay dials the server. The person is found through the serial |

## Limits

- The relay never sees session content; only the server can record it.
- The certificate fields in the relay's log are what the client said; the server's log is the evidence.
  `cert_verified=true` means this relay issued that certificate to the same person.
