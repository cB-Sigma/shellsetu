# Deployment

ShellSetu is one container image, `ghcr.io/cb-sigma/shellsetu`, for linux/amd64 and linux/arm64. This page is what
the image needs from the platform it runs on. For the order of setting things up, see [Set it up](../getting-started/set-it-up.md).

## The image

- Built in stages: Go builds the SSH client (`ssh.wasm`), Node builds the web app, Go builds a static binary with the
  web app embedded; it runs on `gcr.io/distroless/static-debian13:nonroot` (no shell, user 65532).
- **Listens on 8080** (`PORT`), **writes nothing to disk** (works with `readOnlyRootFilesystem`), and needs no
  environment to start.
- Tags: each release `X.Y.Z` is published as `:X.Y.Z`, `:X.Y` and `:latest`; a prerelease only as its own version.
  Pin a version in production.

## In front of it

- **TLS ends at your ingress or load balancer.** The page's origin is `https://<PUBLIC_HOST>`.
- **Pass the `Host` header through unchanged**, and support WebSockets (`GET /api/v1/relay` upgrades).
- **Set `PUBLIC_HOST`** to that host name. Every route but `GET /health` answers 421 to another one.
- **Set `TRUSTED_PROXIES`** to the network the ingress connects from, and make the relay's port reachable **only**
  through it. The client address the access service, the mesh and the log see is the last `X-Forwarded-For` entry
  from a trusted proxy. One proxy layer is assumed; with two in a row, the outer one must pass the client's address
  on.
- **Probes** use `GET /health`.

## Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shellsetu
spec:
  replicas: 1
  selector:
    matchLabels: {app: shellsetu}
  template:
    metadata:
      labels: {app: shellsetu}
    spec:
      containers:
        - name: shellsetu
          image: ghcr.io/cb-sigma/shellsetu:0.1.0
          ports:
            - {name: http, containerPort: 8080}
          envFrom:
            - configMapRef: {name: shellsetu}        # PUBLIC_HOST, OIDC_*, VAULT_*, ...
            - secretRef: {name: shellsetu-secrets}   # ACCESS_API_TOKEN, NETBIRD_API_TOKEN, EVENTS_WEBHOOK_SECRET, ...
          readinessProbe:
            httpGet: {path: /health, port: http}
          livenessProbe:
            httpGet: {path: /health, port: http}
          securityContext:
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            capabilities: {drop: [ALL]}
---
apiVersion: v1
kind: Service
metadata:
  name: shellsetu
spec:
  selector: {app: shellsetu}
  ports:
    - {name: http, port: 80, targetPort: http}
```

Expose the Service through your ingress controller with TLS and WebSocket support. Raise your ingress's idle timeout
for WebSockets if it is short: the relay pings the browser every 25 seconds, so a timeout above that keeps idle
sessions open.

## Secrets

Set these from your secret store: `ACCESS_API_TOKEN`, `ACCESS_API_CLIENT_SECRET`, `NETBIRD_API_TOKEN`,
`EVENTS_WEBHOOK_SECRET`, `AI_API_KEY` (or mount it and set `AI_API_KEY_FILE`). The built-in CA's key is a file:
mount it with mode `0400` and set `LOCAL_CA_KEY_FILE`. None of them is ever logged.

## More than one replica

Several things are kept **in each relay process's memory**, so plan for them before you scale out:

- **Tickets.** A ticket is issued by the instance that answered `POST /api/v1/relay/tickets` and is redeemed by the
  WebSocket. From the code, tickets live in that process only, so the WebSocket must reach the same instance: use
  session affinity at the ingress (by client address, or a cookie), or run one replica. *(The documentation does not
  state this; it follows from the in-memory ticket store in `internal/http/access.go`.)*
- **`certificateVerified`.** Each instance remembers only the certificates it issued; one issued by another instance
  is reported unverified. Nothing else changes.
- **Limits are per instance**: `RELAY_MAX_SESSIONS`, the agent limits, the AI limits and the rate limits. With N
  replicas a person can make up to N times as many requests.
- **Each instance reports its own sessions** to the access service and sends its own webhook events, under its
  `RELAY_INSTANCE` (by default the host name, which is the pod name in Kubernetes).
- **NetBird**: several relays on one NetBird account share NetBird's API limit; their `MESH_API_RATE` budgets together
  must stay under it.

## Shutdown

On SIGTERM the relay drains in-flight requests for up to `SHUTDOWN_TIMEOUT_S` (default 10 seconds), closes its SSH
sessions (close code 1001) and reports them as `RELAY_SHUTDOWN`, sends the last heartbeat and queued webhook events.
The page reconnects its sessions by itself when the service is back. Set your platform's termination grace period
above `SHUTDOWN_TIMEOUT_S`.

## Resources

Since Go 1.25 the runtime sets `GOMAXPROCS` from the container's CPU limit and follows changes to it; the value is
logged at startup. The web app's files are read into memory at startup and compressed once in the background.

## Build it yourself

```sh
make docker                                       # docker build -t shellsetu --build-arg VERSION=$(git describe ...)
go build -tags no_gcpkms,no_azurekv ./cmd/server  # a binary without two of the cloud KMS signers
```

## Check it works

- `curl -fsS https://ssh.example.com/health` answers `{"status":"ok"}`.
- `curl -s -o /dev/null -w '%{http_code}' -H 'Host: other.example' https://<ingress address>/` is `421` (or your
  ingress refuses the name first).
- The log after startup has no warnings you did not expect.
