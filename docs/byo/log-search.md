# Plug in your own log search

Whatever log tool you already search in, ShellSetu can link to it. `LOG_SEARCH_URL` is a URL template; the page fills
it for each session tab and shows it as **Show logs** in the status bar. If your tool can open a search from a URL,
it works.

## The contract

| Placeholder | Filled with |
| --- | --- |
| `{serial}` | the serial of the certificate the connection logged in with (canonical decimal); empty for a password, a key without a certificate, or a keychain identity |
| `{host}` | the server's address, as in the host list |
| `{user}` | the signed-in person; empty without sign-in |
| `{session}` | the relay's session ID; **empty in the page today** (kept for templates shared with other tools) |
| `{start}` | when the connection came up, RFC 3339 UTC with milliseconds (`2026-12-04T09:58:03.511Z`) |
| `{end}` | when the link was clicked, same form |

Each value is URL-encoded with `encodeURIComponent`, and `!`, `'`, `(`, `)` and `*` as well (Kibana's rison reads them
as syntax).

Rules, checked at startup and again by the page; a template that breaks one is warned about and no link is shown:

- https only (http only for `localhost` and `127.0.0.1`); no user or password in the URL;
- only the placeholders above, in lower case; no other brace: write a literal `{` or `}` as `%7B` or `%7D`;
- no placeholder in the scheme or host, so a session can never choose where the link goes;
- at most 4096 characters.

## Build a template

1. **Find what to search for.** sshd logs every certificate login with `(serial <serial>)`; the relay logs
   `cert_serial`. The serial is unique per CA (if your CA numbers its certificates), so it finds one session.
2. **Open a search in your tool by hand**, for one known serial and time range, and copy the URL from the address bar.
3. **Replace** the serial with `{serial}`, the times with `{start}` and `{end}` (if your tool takes RFC 3339), and
   percent-encode every `{` and `}` that belongs to the tool itself (JSON in a URL, for example).
4. **Set it** and restart:

    ```sh
    LOG_SEARCH_URL='https://logs.example.com/search?q=%22(serial%20{serial})%22&from={start}&to={end}'
    ```

5. **Read the startup log**: a template that does not fit is warned about with the reason.

Worked templates for Grafana (Loki), Kibana and Splunk are on [Logs and SIEM](../integrations/logs-siem.md#show-logs-log_search_url).

## Keep it safe

- **The template is public**: `/api/v1/config` answers it to anyone who can open the page. Never put a token or an API
  key in it; let your log tool's own sign-in protect the logs.
- **A filled link is personal data**: `{user}` (and `{host}`, `{serial}`) end up in browser history and in the tool's
  access logs. Leave `{user}` out where that matters.

## Check it works

1. `curl -fsS https://ssh.example.com/api/v1/config` shows `"logSearchUrl":"…"`.
2. Open a session with a certificate: **Show logs** is in the status bar, and opens your tool at that serial.

## In Backstage

The Backstage frontend has its own template, `shellsetu.sessionTrailUrl`, for a "Logs" link on each recorded session,
with `{from}` and `{to}` in Unix milliseconds. See [Backstage](../integrations/backstage.md#the-frontend).
