# Deep links: opening a server from another site

Another site (a server inventory, a CMDB, an incident page, a monitoring dashboard) can send a person straight to a
terminal or the files of one server here. This document is the contract such a site builds its links against. It
describes what `web/src/lib/openLink.ts` (parsing and matching) and `openFromLink` in `web/src/ui.ts` do today. The
tests in `web/src/lib/openLink.test.ts` ("the documented deep-link contract") pin the parsing and matching examples
below, so a change there that would break links already out there fails the build. What `openFromLink` does with
the match (removing the parameters, bringing an open tab to the front, the "not found" message) is not covered by a
unit test.

## Format

```
https://<PUBLIC_HOST>/?open=<candidates>&kind=terminal|files
```

| Parameter | Required | Meaning |
| --- | --- | --- |
| `open` | yes | What the other site knows the server by: a comma-separated list of **candidates** (its name, its addresses, its ID in the access service or in `SSH_TARGETS`). URL-encode the value; `,` may be sent as `%2C`. |
| `kind` | no | `files` opens the file browser. `terminal`, any other value, or no value opens a terminal. Letter case and surrounding spaces do not matter. |

Examples:

```
https://ssh.example.com/?open=web-1
https://ssh.example.com/?open=web-1,10.20.0.14,srv-0042
https://ssh.example.com/?open=web-1,10.20.0.14,srv-0042&kind=files
```

Only the path `/` is meant; the page is the same under any path, but `/` is what the contract promises.

## How candidates are read

- Only the **first** `open` and the **first** `kind` parameter are read. Every other parameter in the query is
  ignored (and kept in the address; the page removes only `open` and `kind`).
- `open` is split at commas. Each candidate is trimmed of surrounding white space; empty ones and repeats (letter
  case aside) are dropped.
- At most **20** candidates are looked at; the rest are ignored. A candidate longer than **255** characters, or one
  with a control character or an invisible one (zero-width spaces, bidirectional overrides, and the like), is left
  out.
- A server whose name contains a comma cannot be named by its name (the comma separates candidates); use its
  address or ID.
- If no candidate is left, the link is ignored as if there were none.

## How a server is chosen

The page searches **the signed-in person's own host list**, the list `GET /api/v1/targets` gave it (from the access
service, or `SSH_TARGETS` without one), in the order the list has:

- A server matches when its `name`, its `host` (the address the relay dials; `host:port` for a server on another
  port than 22, as the host list shows it) or its `id` equals one of the
  candidates, compared as whole values with letter case and surrounding spaces ignored. There are no prefixes,
  patterns or wildcards: `web` does not match `web-1`, `10.20.0.1` does not match `10.20.0.14`.
- The **first server of the list** that any candidate names is opened, not the server the first candidate names.
  Put several identifiers of the same server in one link (name, every address, ID): whichever one this deployment
  knows it by will match. Do not put several different servers in one link.
- If a tab of that kind on that server is already open (or comes back after a reload), it is brought to the front
  instead of opening a second one.

Opening goes through exactly the steps a click on the server's name does: sign-in, the identity, the ticket and the
access service's check, the host key question. A link skips none of them.

## When nothing matches

A server the person may not reach from this device and a server that does not exist look the same to the page, so
it says the same about both: a message names what was asked for (shortened; at most four candidates are shown, then
"N more") and says it is not among the servers this person can reach from this device. Nothing else is opened in
its place. For example:

> This link asked for a terminal on “web-1” (also tried: 10.20.0.14), which is not among the servers you can reach
> from this device. Nothing was opened.

## Signed out

The page shows its sign-in and the link waits in the address. Signing in keeps the address (the pending sign-in
record in sessionStorage, removed on return; it is not sent to the issuer), and the link is acted on once the person
is back and the host list has loaded. Then `open` and `kind` are removed from the address (`history.replaceState`),
so a reload or a bookmark does not open another tab.

## What a link can never do

- **Open an arbitrary address.** Only the host list is searched. A candidate is never dialled: an address that is
  not a listed server, a [personal connection](GUIDE.md#personal-connections) (`addr:192.0.2.10`), a name with
  a port (`web-1:22`), a URL (`ssh://web-1`) or `user@host` matches nothing, whether or not `SSH_ALLOWED_NETWORKS` is
  set. A listed server on another port than 22 is matched by its address with that port (`10.0.0.9:2222`, as the host
  list shows it), never by its host alone.
- **Carry credentials or choose how to log in.** There is no parameter for a user name, password, key, token or
  identity, and parameters such as `user=`, `password=` or `token=` are ignored. Never put a credential in a link:
  it would end up in browser history and in logs on the way.
- **Run anything.** A link cannot name a command, a folder or anything that is typed into a shell.
- **Be trusted.** The candidates are treated as untrusted text: they only select among the servers the list already
  holds, are never stored, and are shown as plain text only.

## Examples for a portal

A button on a server's page in another portal. Build the query with the platform's URL encoder rather than by
string concatenation.

HTML (server-side templating, values escaped by the template engine):

```html
<a href="https://ssh.example.com/?open=web-1%2C10.20.0.14%2Csrv-0042" target="_blank" rel="noopener">Open terminal</a>
<a href="https://ssh.example.com/?open=web-1%2C10.20.0.14%2Csrv-0042&amp;kind=files" target="_blank" rel="noopener">Browse files</a>
```

JavaScript / TypeScript:

```ts
function shellSetuLink(server: { name: string; addresses: string[]; id?: string }, kind: "terminal" | "files" = "terminal"): string {
	const candidates = [server.name, ...server.addresses, server.id].filter((value): value is string => Boolean(value));
	const query = new URLSearchParams({ open: candidates.join(",") });
	if (kind === "files") query.set("kind", "files");
	return `https://ssh.example.com/?${query}`;
}
// shellSetuLink({ name: "web-1", addresses: ["10.20.0.14"], id: "srv-0042" }, "files")
//   -> https://ssh.example.com/?open=web-1%2C10.20.0.14%2Csrv-0042&kind=files
```

Python:

```python
from urllib.parse import urlencode

def web_ssh_link(name, addresses, server_id=None, kind="terminal"):
    candidates = [name, *addresses] + ([server_id] if server_id else [])
    query = {"open": ",".join(candidates)}
    if kind == "files":
        query["kind"] = "files"
    return "https://ssh.example.com/?" + urlencode(query)
```

Open the link in a new tab (`target="_blank" rel="noopener"`): the page keeps live sessions, and a person who
follows a second link from the portal gets a second tab of the same page, where the server's tab is either opened
or brought to the front.

## Stability

`open` and `kind`, the matching rules and the limits above are a stable contract. Additions will be new optional
parameters that older links simply do not have; the meaning of an existing link will not change.
