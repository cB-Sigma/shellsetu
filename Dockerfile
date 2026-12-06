# The public build of ShellSetu: docker build -t shellsetu --build-arg VERSION=<version> .
# `make lint` (scripts/wasmstagecheck) reads this file's wasm stage.

# ---- go-deps stage: the Go toolchain with the module's dependencies, shared by the wasm and go stages ----
# Latest patched Go (matches the toolchain line in go.mod). CGO is off, so the server binary is static and runs on
# distroless.
FROM golang:1.27.4-alpine3.24 AS go-deps
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0

COPY go.mod go.sum ./
RUN go mod download && go mod verify

# ---- wasm stage: build the SSH client the browser runs ----
# Go compiled to WebAssembly, and wasm_exec.js, the loader that ships with this exact Go version (the two must match).
# Only the client's own packages are copied, so a change to the server doesn't rebuild it.
FROM go-deps AS wasm
ARG VERSION=dev
COPY cmd/sshwasm ./cmd/sshwasm
COPY internal/sshclient ./internal/sshclient
RUN GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/ssh.wasm ./cmd/sshwasm \
    && cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" /out/wasm_exec.js

# ---- web stage: build the React app ----
# Node 24 LTS, at least 24.22.1 (fixes CVE-2026-111497 and the rest of the October 2026 Node.js security release)
FROM node:24.22.1-alpine3.24 AS web
WORKDIR /src/web

# The public npm registry by default; a build behind a mirror passes --build-arg NPM_REGISTRY=<its URL>.
ARG NPM_REGISTRY=https://registry.npmjs.org/
RUN npm config set registry "$NPM_REGISTRY"

# Dependencies first, so they stay cached while only the code changes
COPY web/package.json web/package-lock.json ./
RUN npm ci

COPY web/ ./
# Binary assets (images, fonts, media) aren't in the repository: download the ones in assets.manifest.json and verify
# their sha256. A private source reads the optional ASSETS_TOKEN build secret (docker build --secret id=ASSETS_TOKEN,...);
# with an empty manifest this does nothing.
RUN --mount=type=secret,id=ASSETS_TOKEN npm run fetch-assets
# Vite copies public/ to the site root: the app loads /wasm_exec.js and /ssh.wasm.
COPY --from=wasm /out/ssh.wasm /out/wasm_exec.js ./public/
# The page shows its own version in the About dialog, next to the client's.
ARG VERSION=dev
RUN VERSION=${VERSION} npm run build

# ---- go stage: build the server with the web app embedded ----
FROM go-deps AS build
ENV GOOS=linux

COPY . .
# web/web.go embeds web/dist (go:embed)
COPY --from=web /src/web/dist ./web/dist
# Only the server: the development SSH server (scripts/devsshd) is never part of the image.
RUN go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server

# ---- runtime stage ----
# Static distroless: no shell or package manager, CA certificates and tzdata included, runs as nonroot (65532).
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/server /server
COPY LICENSE NOTICE /licenses/
USER nonroot:nonroot
# PORT, 8080 by default
EXPOSE 8080
ENTRYPOINT ["/server"]
