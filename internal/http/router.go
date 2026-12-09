// Package httpapi (directory internal/http) holds the HTTP routing tree, handlers and middleware.
//
// One server answers everything: the API and the SSH relay under /api/, /health, the React app's runtime configuration
// (/__import_meta_env__.js) and the React app itself for every other path.
//
// Add an API route: write a handler in its own file (see relay.go), register it in NewRouter under /api/v1, and test
// it through NewRouter like router_test.go does.
package httpapi

import (
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/assist"
	"github.com/cb-sigma/shellsetu/internal/privacy"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// Deps is what the handlers need.
type Deps struct {
	Logger *slog.Logger
	// Web is the built React app (web.Dist()).
	Web fs.FS
	// RuntimeEnv is the /__import_meta_env__.js script (runtimeenv.Script).
	RuntimeEnv []byte
	// Relay carries SSH to the configured targets. Nil means a relay with no targets: every connection is refused.
	Relay *Relay
	// PublicHost, when set, is the only host name the service answers under (config.PublicHost): other Host headers
	// get 421 (except GET /health), and the relay accepts only that host's own https origin.
	PublicHost string
	// Access is the sign-in the relay requires (see Access). Nil: none, the trial.
	Access *Access
	// PersonalNetworks are the networks people may connect to by typing an address that is not a listed server
	// (config.Personal.Networks). Empty: no such connections, the relay reaches listed servers only.
	PersonalNetworks []netip.Prefix
	// LogClientAddress is how much of a client address the log lines carry (config.ClientAddressLog). The zero value
	// is the whole address. What the access service is told does not depend on it.
	LogClientAddress privacy.ClientAddress
	// Events takes the session events (internal/events.Webhook, from EVENTS_WEBHOOK_URL). Nil: none are sent.
	Events EventSink
	// LogSearchURL is the template of the page's "Show logs" link (config.LogSearchURL, already checked); empty: none.
	LogSearchURL string
	// Assist answers the page's AI requests (POST /api/v1/assist, docs/GUIDE.md "AI suggestions"). Nil, the default: the
	// route does not exist, /api/v1/config says nothing about it and the relay reads no assist handle.
	Assist *assist.Service
	// TrustedProxies are the proxies whose X-Forwarded-For is believed (config.Access.TrustedProxies). The sign-in
	// takes its own from Access; the AI suggestions use these without sign-in, to tell people apart behind a proxy.
	TrustedProxies []netip.Prefix
	// Keychain is where the page keeps people's keychains (config.Keychain). The zero value is the default: auto,
	// locking after 15 minutes.
	Keychain KeychainSettings
	// WAG is the authorization server for agents that present a Workload Authorization Grant (internal/agentauth,
	// config.WAG). Nil, the default: its token endpoint, metadata and key set do not exist.
	WAG *agentauth.Authority
	// PolicyWithoutSignIn: POLICY_DECISION_POINT is set but there is no sign-in to ask the point about (config.Policy
	// is then Broken). It fails closed: every session is refused with 503 policy_unavailable, never let through.
	PolicyWithoutSignIn bool
}

// post starts the pattern of a POST route.
const post = http.MethodPost + " "

// NewRouter builds the root handler with its middleware.
func NewRouter(deps Deps) http.Handler {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	if deps.Web == nil {
		deps.Web = emptyFS{}
	}
	if deps.Relay == nil {
		deps.Relay = NewRelay(deps.Logger, nil, 0, nil)
	}
	// Before the server takes requests: the relay applies the same host name to its origin rule.
	deps.Relay.publicHost = deps.PublicHost
	deps.Relay.access = deps.Access
	deps.Relay.personal = deps.PersonalNetworks
	deps.Relay.clientLog = deps.LogClientAddress
	deps.Relay.logSearchURL = deps.LogSearchURL
	deps.Relay.assist = deps.Assist
	deps.Relay.trustedProxies = deps.TrustedProxies
	if deps.Access != nil && len(deps.TrustedProxies) == 0 {
		deps.Relay.trustedProxies = deps.Access.TrustedProxies
	}
	deps.Keychain = deps.Keychain.checkedFor(deps.PublicHost)
	deps.Relay.keychain = deps.Keychain
	deps.Relay.wag = deps.WAG
	deps.Relay.policyWithoutSignIn = deps.PolicyWithoutSignIn
	if deps.Events != nil {
		deps.Relay.events = deps.Events
	}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", health)
	mux.HandleFunc("GET /api/v1/config", deps.Relay.pageConfig)
	mux.HandleFunc("GET /api/v1/targets", deps.Relay.listTargets)
	mux.HandleFunc(post+relayPath+"/tickets", deps.Relay.issueTicket)
	mux.HandleFunc("GET "+relayPath, deps.Relay.connect)
	mux.HandleFunc(post+certificatesPath, deps.Relay.issueCertificate)
	if deps.Assist != nil {
		mux.HandleFunc(post+assistPath, deps.Relay.askAssist)
	}
	mux.HandleFunc("GET "+caPublicKeyPath, deps.Relay.caPublicKey)
	if deps.WAG != nil {
		endpoints := &wagEndpoints{authority: deps.WAG, trusted: deps.Relay.trustedProxies, limit: tokenLimiter{per: deps.WAG.RequestsPerMinute()}}
		endpoints.register(mux)
	}
	// Unknown API paths answer JSON 404s, never the React app's index.html.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		respond.Error(w, http.StatusNotFound, "not found")
	})

	mux.HandleFunc("GET /__import_meta_env__.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(deps.RuntimeEnv)
	})
	mux.Handle("/", spa(deps.Web))

	return securityHeaders(deps.Access, deps.Keychain, recoverPanics(deps.Logger, logRequests(deps.Logger, requireHost(deps.PublicHost, mux))))
}

// emptyFS stands in for a missing web build in tests.
type emptyFS struct{}

func (emptyFS) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }
