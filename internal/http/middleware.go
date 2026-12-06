package httpapi

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// statusRecorder captures the status code a handler writes, for the request log.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// Unwrap lets http.ResponseController reach the underlying writer (flushing, deadlines).
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// logRequests logs one line per request. /health and the relay's availability probe (a plain GET, see Relay.connect)
// are logged at debug level so frequent checks don't flood the logs.
func logRequests(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		level := slog.LevelInfo
		if r.URL.Path == "/health" || (r.URL.Path == relayPath && !isWebSocketUpgrade(r)) {
			level = slog.LevelDebug
		}
		logger.Log(r.Context(), level, "request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

// recoverPanics turns a panicking handler into a 500 and a log line instead of a dropped connection.
func recoverPanics(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				logger.Error("handler panic", "method", r.Method, "path", r.URL.Path, "panic", v)
				respond.Error(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// requireHost answers 421 Misdirected Request to any request whose Host header is not publicHost, so the page, its
// API, the relay and the service worker are never served under another name (a DNS-rebinding page's name, say).
// GET /health is exempt: the platform may probe it by pod IP. An empty publicHost turns the check off.
func requireHost(publicHost string, next http.Handler) http.Handler {
	if publicHost == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, publicHost) && (r.Method != http.MethodGet || r.URL.Path != "/health") {
			respond.Error(w, http.StatusMisdirectedRequest, "this service is not served under that host name")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// contentSecurityPolicy is the page's script policy. The page holds SSH keys and live sessions in memory, so it may
// run only its own files and talk only to this server:
//   - script-src: this origin, plus 'wasm-unsafe-eval' for the SSH client (WebAssembly); no inline or remote script;
//   - style-src: 'unsafe-inline' because the terminal (xterm.js) writes style elements; no remote stylesheet;
//   - connect-src: this origin only (the API and the relay's WebSocket);
//   - frame-ancestors 'none': no other page may frame it;
//   - form-action, base-uri, object-src: closed.
//
// With sign-in the page also talks to the issuer's token endpoint and to Vault (Access.connectSources), and with the
// AWS keychain to that region's STS and Secrets Manager (KeychainSettings.connectSources); those origins, and no
// others, are added to connect-src.
const (
	policyBeforeConnect = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; " +
		"img-src 'self' data:; font-src 'self'; connect-src 'self'"
	policyAfterConnect = "; worker-src 'self' blob:; " +
		"frame-ancestors 'none'; form-action 'none'; base-uri 'none'; object-src 'none'"
)

// contentSecurityPolicy is the policy with those further origins in connect-src.
func contentSecurityPolicy(sources []string) string {
	policy := policyBeforeConnect
	for _, source := range sources {
		policy += " " + source
	}
	return policy + policyAfterConnect
}

// securityHeaders sets browser hardening headers on every response.
func securityHeaders(access *Access, keychain KeychainSettings, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy(append(access.connectSources(), keychain.connectSources()...)))
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		next.ServeHTTP(w, r)
	})
}
