# Deep links

Your inventory, CMDB, incident page or monitoring dashboard already has a page per server. Put a button there that
opens a terminal, or the files, of that server in ShellSetu. This is the contract such a site builds its links
against; it is stable. The full text, with every rule, is [DEEP_LINKS.md](../DEEP_LINKS.md).

## Format

```text
https://<PUBLIC_HOST>/?open=<candidates>&kind=terminal|files
```

| Parameter | Required | Meaning |
| --- | --- | --- |
| `open` | yes | what your site knows the server by: a comma-separated list of **candidates** (its name, its addresses, its ID in the access service or in `SSH_TARGETS`). URL-encode it; `,` may be `%2C` |
| `kind` | no | `files` opens the file browser; `terminal`, any other value, or none opens a terminal |

```text
https://ssh.example.com/?open=web-1
https://ssh.example.com/?open=web-1,10.20.0.14,srv-0042
https://ssh.example.com/?open=web-1,10.20.0.14,srv-0042&kind=files
```

## How a server is chosen

- The page searches **the signed-in person's own host list**, in its order.
- A server matches when its `name`, `host` (`host:port` for a port other than 22) or `id` equals a candidate, whole,
  with letter case and surrounding spaces ignored. No prefixes, patterns or wildcards.
- The **first server of the list** that any candidate names is opened. Put several identifiers of the same server in
  one link, never several servers.
- At most 20 candidates of at most 255 characters are read; one with control or invisible characters is left out.
- An open tab of that kind on that server is brought to the front instead of opening another.

Opening goes through exactly the steps of a click: sign-in, the identity, the ticket and access check, the host key
question. Signed out, the link waits through the sign-in and is acted on after. Then `open` and `kind` are removed from
the address, so a reload does not open another tab.

When nothing matches (no access from this device, or no such server: the page cannot tell which), a message names
what was asked for, and nothing else is opened.

## What a link can never do

- **Open an arbitrary address.** Only the host list is searched; a personal connection (`addr:192.0.2.10`), a name with
  a port (`web-1:22`), a URL or `user@host` matches nothing.
- **Carry credentials or choose how to log in.** There is no parameter for a user, password, key or token. Never put
  a credential in a link.
- **Run anything.** A link cannot name a command or a folder.

## Building a link

=== "HTML"

    ```html
    <a href="https://ssh.example.com/?open=web-1%2C10.20.0.14%2Csrv-0042" target="_blank" rel="noopener">Open terminal</a>
    <a href="https://ssh.example.com/?open=web-1%2C10.20.0.14%2Csrv-0042&amp;kind=files" target="_blank" rel="noopener">Browse files</a>
    ```

=== "TypeScript"

    ```ts
    function shellSetuLink(server: { name: string; addresses: string[]; id?: string }, kind: "terminal" | "files" = "terminal"): string {
    	const candidates = [server.name, ...server.addresses, server.id].filter((value): value is string => Boolean(value));
    	const query = new URLSearchParams({ open: candidates.join(",") });
    	if (kind === "files") query.set("kind", "files");
    	return `https://ssh.example.com/?${query}`;
    }
    ```

=== "Python"

    ```python
    from urllib.parse import urlencode

    def shellsetu_link(name, addresses, server_id=None, kind="terminal"):
        candidates = [name, *addresses] + ([server_id] if server_id else [])
        query = {"open": ",".join(candidates)}
        if kind == "files":
            query["kind"] = "files"
        return "https://ssh.example.com/?" + urlencode(query)
    ```

Open links in a new tab (`target="_blank" rel="noopener"`): the page keeps live sessions.

## Check it works

Open `https://ssh.example.com/?open=<a server of yours>` while signed in: a terminal tab opens on it and the address
bar loses the parameters. Open one naming a server you cannot reach: the page says so and opens nothing.
