package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cb-sigma/shellsetu/internal/config"
	"github.com/cb-sigma/shellsetu/internal/devauth"
	"github.com/cb-sigma/shellsetu/internal/oidc"
	"github.com/cb-sigma/shellsetu/internal/policy"
)

// The person of WAG mode with -policy: the page's sign-in is a fixed token, which only this suite knows.
const (
	policyPersonToken = "e2e-person-token-for-the-policy-suite"
	policyPerson      = "alice@e2e.test"
	// policySubjectKey is the subject key, the suite's own: the suite computes the same HMAC to write its rules.
	policySubjectKey = "e2e-policy-subject-key-for-the-suite-only-0001"
)

// policyWorld is WAG mode's external policy (-policy): a stand-in decision point on loopback, speaking AuthZEN or
// OPA, whose rules the suite changes at /control/deny and /control/allow and whose questions it reads at
// /control/asked; and the Point the relay asks it with, made from POLICY_* settings as production reads them.
type policyWorld struct {
	point *policy.Point
	line  string
}

// newPolicyWorld starts the stand-in decision point for protocol (authzen or opa).
func newPolicyWorld(protocol string, logger *slog.Logger) (*policyWorld, error) {
	fake := devauth.NewPolicyPoint("")
	mux := http.NewServeMux()
	mux.Handle("/", fake.Handler())
	mux.HandleFunc("POST /control/deny", func(w http.ResponseWriter, req *http.Request) {
		var match devauth.PolicyMatch
		if json.NewDecoder(req.Body).Decode(&match) != nil {
			http.Error(w, "bad match", http.StatusBadRequest)
			return
		}
		fake.Deny(match)
	})
	mux.HandleFunc("POST /control/allow", func(http.ResponseWriter, *http.Request) { fake.Allow() })
	mux.HandleFunc("GET /control/asked", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(fake.Asked()) })
	address, err := serve(mux)
	if err != nil {
		return nil, err
	}
	settings, err := policySettings(protocol, address)
	if err != nil {
		return nil, err
	}
	return &policyWorld{point: policy.New(settings, policy.Options{Logger: logger}), line: "policy " + address}, nil
}

// policySettings are POLICY_* as production reads them (with a sign-in to ask about), for the point at address.
func policySettings(protocol, address string) (*config.Policy, error) {
	dir, err := os.MkdirTemp("", "e2e-policy")
	if err != nil {
		return nil, err
	}
	key := filepath.Join(dir, "subject.key")
	if err := os.WriteFile(key, []byte(policySubjectKey+"\n"), 0o600); err != nil {
		return nil, err
	}
	point := protocol + ":" + address
	if protocol == config.PolicyOPA {
		point += devauth.PolicyOPAPath
	}
	env := map[string]string{"OIDC_ISSUER": "https://login.e2e.test", "OIDC_CLIENT_ID": "e2e-page", "POLICY_DECISION_POINT": point,
		"POLICY_SUBJECT_KEY": "file:" + key, "POLICY_TIMEOUT": "2s", "POLICY_CACHE_TTL": "0"}
	cfg, warnings := config.Load(func(name string) string { return env[name] })
	if cfg.Policy == nil {
		return nil, errors.New("POLICY_*: " + strings.Join(warnings, "; "))
	}
	return cfg.Policy, nil
}

// policyPeople signs in the policy suite's one person, by the fixed token; nobody else.
type policyPeople struct{}

func (policyPeople) Verify(_ context.Context, token string) (oidc.Claims, error) {
	if token != policyPersonToken {
		return oidc.Claims{}, oidc.ErrInvalidToken
	}
	return oidc.Claims{Subject: "alice", Principal: "alice", User: policyPerson, Expires: time.Now().Add(time.Hour)}, nil
}
func (policyPeople) Metadata(context.Context) (oidc.Metadata, error) { return oidc.Metadata{}, nil }
func (policyPeople) Known() (oidc.Metadata, bool)                    { return oidc.Metadata{}, false }

// decisionPoint is the world's Point; nil without the world.
func (p *policyWorld) decisionPoint() *policy.Point {
	if p == nil {
		return nil
	}
	return p.point
}
