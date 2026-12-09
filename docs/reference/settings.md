# Settings

Every setting is an environment variable, read only in `internal/config`. **None is needed to start**: with none set
the server starts on 8080 and logs two warnings (the relay has no servers, and `PUBLIC_HOST` is not set). An invalid
value is warned about and falls back to its default; a part of the configuration set incompletely (sign-in,
certificates, the access service, a mesh) makes the relay refuse everything with 503 `misconfigured` until it is
fixed, never something wider.

[`.env.example`](https://github.com/cb-sigma/shellsetu/blob/main/.env.example) lists every setting with comments.
Settings marked **secret** come from your secret store and are never logged.

## The relay

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | HTTP port |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `SHUTDOWN_TIMEOUT_S` | `10` | seconds in-flight requests get on SIGTERM |
| `PUBLIC_HOST` | unset | the one host name the service is opened under, e.g. `ssh.example.com` (no scheme or path; `host:port` for local use). **Required in production.** Set: other `Host` headers get 421 (except `GET /health`) and the relay accepts only the origin `https://<PUBLIC_HOST>` (also `http://` for `localhost` and `127.0.0.1`). Unset: any host name is answered and a warning is logged |
| `SSH_TARGETS` | unset | `name=host,name=host:port`: the servers the relay may reach, on port 22 unless the entry names another (`db=10.0.0.5:2222`, `v6=[2001:db8::5]:2222`). Names are lowercase letters, digits, `-` and `.`; hosts are IP addresses or DNS names. An entry that does not fit, or repeats a name, is left out with a warning |
| `SSH_ALLOWED_NETWORKS` | unset: personal connections off | CIDRs people may connect to by typing an address that is not a listed server (`10.20.0.0/16,2001:db8:5::/48`; `0.0.0.0/0,::/0` is every address). Any port, SSH only; loopback, link-local, multicast, unspecified and the relay's own addresses are never dialled. With an access service those sessions are **neither authorized nor recorded by it**. An entry that cannot be read turns the whole setting off |
| `RELAY_MAX_SESSIONS` | `64` | SSH sessions relayed at once; more are refused with 503 |
| `TRUSTED_PROXIES` | unset | addresses or networks of the proxy in front; only from them is `X-Forwarded-For` believed, and then its last entry is the client address. People's devices must then reach the service only through the proxy. With the Tailscale check on, an entry overlapping `100.64.0.0/10`, `fd7a:115c:a1e0::/48` or loopback is a broken configuration; with NetBird an overlap with `100.64.0.0/10` is warned about |
| `RELAY_INSTANCE` | the host name | the name this process reports its sessions under (letters, digits, `.`, `_`, `:`, `-`) |

## Sign-in

See [OpenID Connect](../integrations/identity/oidc.md). Once any `OIDC_*`, `VAULT_*`, `STEP_CA_*`, `CERT_ISSUER` or
`ACCESS_API_*` variable is set, `OIDC_ISSUER` is required.

| Variable | Default | Purpose |
| --- | --- | --- |
| `OIDC_ISSUER` | unset | **switches sign-in on.** The issuer's URL exactly as in a token's `iss`; `<issuer>/.well-known/openid-configuration` must answer. https (http only for `localhost`/`127.0.0.1`) |
| `OIDC_CLIENT_ID` | unset | the page's client ID (a public client, no secret). Required with `OIDC_ISSUER` |
| `OIDC_AUDIENCE` | the client ID | the `aud` the relay requires in a person's token |
| `OIDC_SCOPES` | `openid profile offline_access` | scopes asked for, space-separated; must include `openid` |
| `OIDC_TOKEN_USE` | `id_token` | which token the page presents to the relay and to Vault: `id_token` or `access_token`. With step-ca it must be `id_token` |
| `OIDC_USER_CLAIM` | `preferred_username` | the claim that names the person. **Choose a claim people cannot change themselves** |
| `OIDC_MAX_AUTH_AGE` | unset | the oldest sign-in accepted, a Go duration from `1m` to `720h`; a token whose `auth_time` is older, or missing, gets 401 |

## Command line and agents

See [Command-line client](../terminal-and-agents/cli.md) and [AI agents](../terminal-and-agents/ai-agents.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `OIDC_CLI_CLIENT_ID` | unset | the command-line client's own public client; off without it (and `PUBLIC_HOST`) |
| `OIDC_CLI_AUDIENCE` | the relay's origin | **Entra ID only**, and required there: the relay API application's ID |
| `OIDC_CLI_SCOPES` | `openid offline_access` | bare scope names only; ignored at Entra ID |
| `OIDC_CLI_DEVICE` | `off` | `on` allows `shellsetu login --device` |
| `OIDC_AGENT_CLIENT_ID` | unset | the agent app: a third public client for `shellsetu login --agent`. Needs `OIDC_CLI_CLIENT_ID` |
| `OIDC_AGENT_ROLE` | unset | a value the agent app's token must hold in `roles` (or `groups`) |
| `AGENT_ACCESS` | `off` | `on` allows agent sessions. Needs sign-in |
| `AGENT_TARGETS` | unset: none | listed server IDs or `path.Match` patterns agents may reach; `*` is every listed server |
| `AGENT_ALLOWED_NETWORKS` | unset: none | CIDRs for an agent's `addr:` target, and the bound on addresses dialled for a listed server |
| `AGENT_MAX_SESSION` | `15m` | an agent session's longest life (`1m` to `8h`); closed with 4006 |
| `AGENT_MAX_SESSIONS_PER_PERSON` | `4` | agent sessions at once per person |
| `AGENT_MAX_SESSIONS` | a quarter of `RELAY_MAX_SESSIONS` (at least 1) | agent sessions at once on this relay |
| `AGENT_TICKETS_PER_MINUTE` | `30` | agent tickets per person per minute |
| `AGENT_CERTIFICATES_PER_MINUTE` | `6` | agent certificate requests per person per minute |
| `AGENT_REQUIRE_ACCESS_POLICY` | `true` | with an access service, refuse agents unless it states a policy for them (this version's never does) |

## AI agents with WAG

The relay as the authorization server for agents with a Workload Authorization Grant, from a platform such as Claude
Managed Agents or Claude Tag. See [AI agents with WAG](../terminal-and-agents/wag.md); the remote MCP service's own settings are its flags.

| Variable | Default | Purpose |
| --- | --- | --- |
| `WAG_ACCESS` | `off` | `on` turns the token endpoint and the relay's agents on. Needs sign-in, `PUBLIC_HOST`, `AGENT_ACCESS=on`, `WAG_CONFIG` and `RELAY_SIGNING_KEY` |
| `WAG_CONFIG` | unset | JSON file: `registrations` (trusted platforms: issuer, keys, tenant pin, profile, policy with `resources`) and `agents` (each agent's name, match, principal and servers) |
| `WAG_RELAY_RESOURCES` | unset: none | the resources whose access tokens the relay's agent API takes: the remote MCP service's |
| `RELAY_SIGNING_KEY` | unset | **secret** (a file) or a key service: `file:/path` (P-256), `awskms:`, `gcpkms:`, `azurekv:` |
| `WAG_TOKEN_LIFETIME` | `5m` | an access token's life, `5m` to `15m` |
| `WAG_TOKEN_REQUESTS_PER_MINUTE` | `120` | token requests per client network per minute, `10` to `6000` |
| `WAG_REPLAY_REDIS_URL` | unset: memory | **secret**: `redis://` or `rediss://` where used grants are remembered; needed above one replica |
| `RELAY_REPLICAS` | `1` | relays behind one address; above 1, WAG needs `WAG_REPLAY_REDIS_URL` |
| `WAG_ISSUER_AUDIENCE` | unset | the audience of the relay's login tokens for your CA's agents' role or provisioner; required with Vault, OpenBao or step-ca |
| `WAG_VAULT_JWT_MOUNT`, `WAG_VAULT_JWT_ROLE`, `WAG_VAULT_SSH_SIGN_PATH` | unset | the agents' own JWT mount, role and SSH sign path; required with Vault or OpenBao |
| `IDJAG_CONFIG` | unset | JSON file (owner and group only): ID-JAG's `verifier`, `registrations` (identity providers), `clients` (`private_key_jwt` or `client_secret_basic` with an Argon2id `secret_hash` from `shellsetu hash-secret`, at most 64 MiB, 4 passes and 4 lanes; at most 4 checks at once (fewer with fewer CPUs), beyond that 503; `single_use` cannot be turned off), `links` (provider user to person), optional `cimd`. Needs WAG; a problem turns ID-JAG off, never WAG |
| `IDJAG_ISSUER_AUDIENCE` | unset | the audience of the relay's login tokens for people via clients' certificates; required with Vault, OpenBao or step-ca |
| `IDJAG_VAULT_JWT_MOUNT`, `IDJAG_VAULT_JWT_ROLE`, `IDJAG_VAULT_SSH_SIGN_PATH` | unset | the JWT mount, role and SSH sign path for people via clients, neither the people's nor the agents'; required with Vault or OpenBao |
| `WAG_ACCESS=gateway` | | gateway mode: take a wag-gateway's access tokens, mint none; never with `WAG_CONFIG`, `IDJAG_CONFIG` or `RELAY_SIGNING_KEY` |
| `WAG_GATEWAY_ISSUER`, `WAG_GATEWAY_JWKS_URL` | unset | the gateway's issuer identifier and key set, https |
| `WAG_GATEWAY_AUDIENCE` | unset | the resources (the MCP service's) whose gateway tokens the relay takes, comma-separated |
| `WAG_GATEWAY_CONFIG` | unset | JSON file: `agents` (as in `WAG_CONFIG`) and `people` (gateway `user` to `relay_user`) |
| `WAG_GATEWAY_LOGIN_KEY` | unset | **secret** (a file) or a key service: signs only the relay's login tokens for Vault, OpenBao or step-ca; never a key the gateway publishes |
| `WAG_GATEWAY_SSH_SIGN` | `off` | `on`: the gateway signs certificates, within the relay's mapping |
| `WAG_GATEWAY_SSH_EXTENSIONS`, `WAG_GATEWAY_SSH_CA_KEY` | `permit-pty`, unset | with the gateway signing: the only extensions its certificates may carry, and its CA's public key (recommended) |

## External policy

See [External policy (AuthZEN / OPA)](../integrations/policy.md).

!!! danger "It fails closed"
    Once `POLICY_DECISION_POINT` is set, any `POLICY_*` setting that cannot be used is logged as an ERROR, and every
    token, session and certificate the point would be asked about is refused (503) until it is fixed, as with
    sign-in set incompletely. `POLICY_*` settings without `POLICY_DECISION_POINT` only warn.

| Variable | Default | Purpose |
| --- | --- | --- |
| `POLICY_DECISION_POINT` | unset | `authzen:<https URL>` (the PDP's URL, not its `/access/v1/evaluation`) or `opa:<https URL>/v1/data/<path>`: asked before tokens, sessions and certificates; only a yes allows. Needs sign-in |
| `POLICY_TIMEOUT` | `2s` | one decision's limit, `100ms` to `10s` |
| `POLICY_CACHE_TTL` | `60s` | how long a yes is remembered, `0` to `60s` |
| `POLICY_TOKEN_FILE` | unset | **secret** (owner-only file): a bearer token for the point |
| `POLICY_SUBJECT_KEY` | unset | **secret**: `file:<path>` (owner-only): its bytes, less one trailing line end, 32 or more, key people's HMAC subject IDs; required unless `POLICY_SUBJECT=plain` |
| `POLICY_SUBJECT` | `hmac` | `plain`: send people's relay user IDs as they are |
| `POLICY_SUBJECT_EMAILS` | `off` | with `plain`: `on` sends IDs that read as e-mail addresses too |

## Certificates

See [SSH certificate authority](../integrations/ssh-ca/index.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `CERT_ISSUER` | inferred | `vault`, `openbao`, `step-ca` or `local`. Unset: `vault` with `VAULT_ADDR`, `step-ca` with `STEP_CA_URL`; `openbao` and `local` are never inferred. Both set without it is a broken configuration |

### Vault and OpenBao

| Variable | Default | Purpose |
| --- | --- | --- |
| `VAULT_ADDR` | unset | **switches certificates on** (needs sign-in). The relay calls it to sign; the browser for the keychain and while the relay cannot reach it (CORS needed) |
| `VAULT_JWT_MOUNT` | `jwt` | the JWT auth method's mount path |
| `VAULT_JWT_ROLE` | unset | the JWT role to log in with. Required with `VAULT_ADDR` |
| `VAULT_SSH_SIGN_PATH` | unset | the SSH engine's sign path, e.g. `ssh/sign/shellsetu`. Required with `VAULT_ADDR` |
| `VAULT_SSH_PRINCIPALS` | unset | principals to ask for (`valid_principals`); unset leaves them to the role |
| `VAULT_CA_CERT` | unset | PEM (inline or an absolute path) the relay trusts for Vault's TLS, besides the system's roots |

### step-ca

| Variable | Default | Purpose |
| --- | --- | --- |
| `STEP_CA_URL` | unset | **switches step-ca on** (needs sign-in); https only. Only the relay calls it |
| `STEP_CA_ROOT_FINGERPRINT` | unset | SHA-256 of step-ca's root certificate in hex. Required |
| `STEP_CA_PROVISIONER` | unset | the OIDC provisioner's name, for the log |
| `STEP_CA_PRINCIPALS` | unset | principals to ask for; unset leaves them to the provisioner |

### The relay's own CA (`CERT_ISSUER=local`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `LOCAL_CA_KEY` | unset | where the CA key is (this or `LOCAL_CA_KEY_FILE`): `file:/path`, `awskms:<key ARN>`, `gcpkms:projects/…/cryptoKeyVersions/<n>`, `azurekv:https://<vault>.vault.azure.net/keys/<name>/<version>` |
| `LOCAL_CA_KEY_FILE` | unset | absolute path to the CA's OpenSSH private key; refused when others may read or write it, or its group may write it; Ed25519 preferred, ECDSA, RSA ≥ 3072; never DSA |
| `LOCAL_CA_KEY_PASSPHRASE_FILE` | unset | a file holding an encrypted key's passphrase |
| `LOCAL_CA_TTL` | `8h` | certificate lifetime, `5m` to `24h` (never past five minutes after the token expires) |
| `LOCAL_CA_PRINCIPALS` | unset | principals every signed-in person gets |
| `LOCAL_CA_REQUIRED_CLAIM` | unset | `claim=value`: a top-level claim a token must carry to get any certificate |
| `LOCAL_CA_USER_PRINCIPAL` | `false` | `true` also grants the person's own name as a principal |
| `LOCAL_CA_USER_DOMAIN` | unset | required with `LOCAL_CA_USER_PRINCIPAL`: the sign-in name must be `<name>@<domain>` |
| `LOCAL_CA_TRUST_USER_CLAIM` | `false` | `true`: people cannot change `OIDC_USER_CLAIM`, so a claim other than a verified `email` may become the principal |
| `LOCAL_CA_USER_DENY` | unset | more names the own-name principal never becomes, beside the built-in list |
| `LOCAL_CA_EXTENSIONS` | `permit-pty` | from `permit-pty`, `permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-user-rc` |
| `LOCAL_CA_SOURCE_ADDRESS` | unset | addresses or networks for the `source-address` critical option |

## Keychain

See [Keychain](../integrations/keychain.md) and [KEYCHAIN.md](../KEYCHAIN.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `KEYCHAIN_DRIVER` | `auto` | `auto` (Vault wherever Vault is configured, else the browser's own), `vault`, `local`, `aws` (experimental), `gcp` (experimental) or `off` |
| `KEYCHAIN_AUTOLOCK_MIN` | `15` | minutes an unlocked browser keychain stays open without use (1 to 480) |
| `VAULT_KEYCHAIN_MOUNT` | `secret` | the KV version 2 mount for people's keychains |
| `VAULT_KEYCHAIN_PREFIX` | `shellsetu` | the folder holding one folder per person |
| `KEYCHAIN_AWS_REGION` | unset | with `aws` (required): the AWS region |
| `KEYCHAIN_AWS_ROLE_ARN` | unset | with `aws` (required): the IAM role ID tokens are exchanged for |
| `KEYCHAIN_AWS_SECRET_PREFIX` | `shellsetu/kc/` | with `aws`: the start of each person's secret name |
| `KEYCHAIN_AWS_KMS_KEY_ID` | unset | with `aws`, optional: the KMS key secrets are created with |
| `KEYCHAIN_GCP_PROJECT` | unset | with `gcp` (required): the project holding the secrets |
| `KEYCHAIN_GCP_QUOTA_PROJECT` | `KEYCHAIN_GCP_PROJECT` | with `gcp`: the project the page's calls are billed to |
| `KEYCHAIN_GCP_WORKFORCE_POOL` | unset | with `gcp` (required): the workforce identity pool |
| `KEYCHAIN_GCP_WORKFORCE_PROVIDER` | unset | with `gcp` (required): the pool's OIDC provider |
| `KEYCHAIN_GCP_LOCATION` | `global` | with `gcp`: a region for regional secrets |
| `KEYCHAIN_GCP_SECRET_PREFIX` | `shellsetu-kc-` | with `gcp`: the start of each person's secret ID |
| `KEYCHAIN_GCP_SUBJECT_CLAIM` | `sub` | with `gcp`: the ID token claim that names the person (`oid` at Entra ID) |

## Access service

See [Write an access service](../byo/access-service.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `ACCESS_API_URL` | unset | **switches the access service on** (needs sign-in): its base URL; the relay appends `/api/v1/web-ssh/...` |
| `ACCESS_API_TOKEN` | unset | **secret.** A static token sent as `Authorization: Bearer <token>`. Not with the client-credentials settings |
| `ACCESS_API_SCOPE` | unset | the scope of the relay's own token. Required unless `ACCESS_API_TOKEN` is set |
| `ACCESS_API_CLIENT_ID` | unset | the relay's own client ID. Required unless `ACCESS_API_TOKEN` is set |
| `ACCESS_API_CLIENT_SECRET` | unset | **secret.** The relay's own client secret. Required unless `ACCESS_API_TOKEN` is set |
| `ACCESS_API_TOKEN_URL` | the issuer's token endpoint | where the relay gets its token |

## Mesh: NetBird and Tailscale

See [NetBird](../integrations/mesh/netbird.md) and [Tailscale](../integrations/mesh/tailscale.md). One mesh at a time.

| Variable | Default | Purpose |
| --- | --- | --- |
| `NETBIRD_API_URL` | unset | **switches the NetBird check on** (needs sign-in): the management API origin |
| `NETBIRD_API_TOKEN` | unset | **secret.** A service user's personal access token (Auditor or Admin). Required |
| `NETBIRD_SERVER_GROUPS` | unset | group IDs whose peers are servers. Required |
| `NETBIRD_TARGET_GROUPS` | unset | group IDs whose peers are the server list, in place of `SSH_TARGETS` |
| `NETBIRD_DEVICE` | `peer` | `peer` or `user` (any of the person's peers counts; weaker) |
| `TAILSCALE_LOCALAPI_SOCKET` | unset | **switches the Tailscale check on** (needs sign-in): the absolute path of tailscaled's LocalAPI socket |
| `TAILSCALE_CAPABILITY` | unset | the app capability naming the servers, `<domain>/cap/<name>`. Required |
| `TAILSCALE_TARGET_TAGS` | unset | tags whose nodes are the server list, in place of `SSH_TARGETS` |
| `MESH_IDENTITY_CLAIM` | `email` | the sign-in claim compared with the NetBird e-mail or the Tailscale login name |
| `MESH_REQUIRE_EMAIL_VERIFIED` | `true` when the claim is `email` and the issuer is not Entra ID, else `false` | whether a token must say `"email_verified": true` |
| `MESH_CACHE_TTL` | `30s` | how old a NetBird answer the host list may use (`0s` to `120s`); also how old a discovered server list may be |
| `MESH_RECHECK_EVERY` | `60s` | how often running sessions are asked about again (`10s` to `300s`) |
| `MESH_SILENCE_LIMIT` | the larger of `2m` and twice `MESH_RECHECK_EVERY` plus `30s` (`2m30s` by default) | how long a running session lasts without an answer before it is closed with 4005 |
| `MESH_API_RATE` | `100/min` | the relay's NetBird API budget (`1/min` to `1200/min`); not used by Tailscale |

## Logs, events and privacy

See [Logs and SIEM](../integrations/logs-siem.md) and [Webhooks](../integrations/webhooks.md).

| Variable | Default | Purpose |
| --- | --- | --- |
| `LOG_CLIENT_ADDRESS` | `full` | `full`, `truncated` (IPv4 /24, IPv6 /48) or `off`, for log lines and session events. Never changes what the access service is told |
| `LOG_SEARCH_URL` | unset: no link | the template of the "Show logs" link: `{serial}`, `{host}`, `{user}`, `{session}`, `{start}`, `{end}` |
| `EVENTS_WEBHOOK_URL` | unset: no events | where the relay POSTs `session.opened`, `session.closed` and `certificate.issued` |
| `EVENTS_WEBHOOK_SECRET` | unset: unsigned | **secret**, at least 32 characters: signs every event request |

## AI suggestions

Off by default, twice over: the operator turns them on here, and each person in their Settings. See the guide's
[AI suggestions](../GUIDE.md#ai-suggestions).

| Variable | Default | Purpose |
| --- | --- | --- |
| `AI_PROVIDER` | unset: off | `anthropic` or `openai` (any OpenAI-compatible API) |
| `AI_API_URL` | `https://api.anthropic.com` for anthropic; required for openai | the provider's base URL |
| `AI_API_KEY`, `AI_API_KEY_FILE` | unset | **secret**: the provider's key, or a file holding it. Required for anthropic |
| `AI_MODEL` | `claude-opus-5-5` for anthropic; required for openai | the model asked |
| `AI_DISPLAY_NAME` | `Anthropic (<model>)`, `<host> (<model>)` | the name people are shown |
| `AI_KINDS` | `explain,command` | what people may ask for |
| `AI_ALLOW_WITHOUT_SIGN_IN` | `off` | `on` allows AI suggestions without sign-in |
| `AI_RATE_PER_HOUR` | `30` | requests per person per hour, per instance |
| `AI_TOKENS_PER_DAY` | `200000` | tokens per person per UTC day, per instance |
| `AI_TOKENS_PER_DAY_TOTAL` | `5000000` | tokens per UTC day for everyone, per instance |
| `AI_MAX_INPUT_BYTES` | `8192` | the largest request (256 to 32768) |
| `AI_TIMEOUT_S` | `20` | seconds for one request to the provider (1 to 60) |
| `AI_EFFORT` | `low` | anthropic only: `low`, `medium`, `high`, `xhigh` or `max` |
| `AI_INFERENCE_GEO` | unset | anthropic only: where inference runs |
| `AI_REFUSAL_FALLBACK` | `on` for `api.anthropic.com`, else `off` | anthropic only |

## Web app

Read at startup and served at `/__import_meta_env__.js`, so one image serves every environment. **Everything in
`VITE_*` reaches the browser: never put secrets there.**

| Variable | Default | Purpose |
| --- | --- | --- |
| `VITE_APP_NAME` | `ShellSetu` | the web app's name |
| `VITE_API_BASE` | empty (same origin) | where the API and the relay are, for the web app |

## The command-line client's own environment

Read by `shellsetu` on the person's machine, not by the relay:

| Variable | Purpose |
| --- | --- |
| `SHELLSETU_SERVER` | the server, instead of the last one signed in to |
| `SHELLSETU_CONFIG_DIR` | the configuration directory (refused on Windows) |
| `SHELLSETU_TOKEN_STORE` | `file` always keeps tokens in a file instead of the OS keychain |
