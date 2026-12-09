package devauth

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
)

// PolicyPoint stands in for an external policy decision point: AuthZEN 1.0's Access Evaluation API (POST
// /access/v1/evaluation, {"decision": …}) and OPA's Data API (POST /v1/data/shellsetu/allow, {"result": …}; any
// other /v1/data/ path is a rule that is not defined: {}). It allows everything but what it was told to deny, echoes
// X-Request-ID as AuthZEN says, records every question, and, with a token, answers 401 to a request without it.
type PolicyPoint struct {
	mu     sync.Mutex
	denied []PolicyMatch
	asked  []PolicyQuestion
	token  string
}

// PolicyMatch matches a question: each field set must equal the question's (empty matches anything).
type PolicyMatch struct {
	SubjectType, Subject, Action, Resource string
}

// PolicyQuestion is a question the point was asked: the evaluation as sent (OPA's input), and its headers.
type PolicyQuestion struct {
	Subject struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"subject"`
	Action struct {
		Name string `json:"name"`
	} `json:"action"`
	Resource struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"resource"`
	Context   map[string]any `json:"context"`
	RequestID string         `json:"request_id,omitempty"`
	Protocol  string         `json:"protocol,omitempty"`
}

// The routes the stand-in answers.
const (
	PolicyAuthZENPath = "/access/v1/evaluation"
	PolicyOPAPath     = "/v1/data/shellsetu/allow"
	policyOPAData     = "/v1/data/"
	policyRequestID   = "X-Request-ID"
)

// NewPolicyPoint is a point that allows everything, and asks for token as a bearer token when it is not empty.
func NewPolicyPoint(token string) *PolicyPoint { return &PolicyPoint{token: token} }

// Deny makes the point say no to every question match matches.
func (p *PolicyPoint) Deny(match PolicyMatch) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.denied = append(p.denied, match)
}

// Allow forgets every Deny.
func (p *PolicyPoint) Allow() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.denied = nil
}

// Asked are the questions asked so far.
func (p *PolicyPoint) Asked() []PolicyQuestion {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]PolicyQuestion(nil), p.asked...)
}

// Handler serves both protocols.
func (p *PolicyPoint) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		opa := strings.HasPrefix(req.URL.Path, policyOPAData)
		if req.Method != http.MethodPost || (!opa && req.URL.Path != PolicyAuthZENPath) {
			http.NotFound(w, req)
			return
		}
		if p.token != "" && req.Header.Get("Authorization") != "Bearer "+p.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		question, ok := readQuestion(req, opa)
		if !ok {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		allowed := p.record(question)
		w.Header().Set("Content-Type", "application/json")
		if id := req.Header.Get(policyRequestID); id != "" {
			w.Header().Set(policyRequestID, id)
		}
		var answer map[string]any
		switch {
		case !opa:
			answer = map[string]any{"decision": allowed}
		case req.URL.Path == PolicyOPAPath:
			answer = map[string]any{"result": allowed}
		default:
			answer = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(answer)
	})
}

// readQuestion reads a question: the body itself (AuthZEN) or its input (OPA).
func readQuestion(req *http.Request, opa bool) (PolicyQuestion, bool) {
	raw, err := io.ReadAll(io.LimitReader(req.Body, 64<<10))
	if err != nil {
		return PolicyQuestion{}, false
	}
	var question PolicyQuestion
	if opa {
		var body struct {
			Input *PolicyQuestion `json:"input"`
		}
		if json.Unmarshal(raw, &body) != nil || body.Input == nil {
			return PolicyQuestion{}, false
		}
		question = *body.Input
	} else if json.Unmarshal(raw, &question) != nil {
		return PolicyQuestion{}, false
	}
	question.RequestID, question.Protocol = req.Header.Get(policyRequestID), map[bool]string{true: "opa", false: "authzen"}[opa]
	return question, question.Subject.Type != "" && question.Subject.ID != "" && question.Action.Name != "" && question.Resource.Type != ""
}

// record keeps the question and answers whether it is allowed.
func (p *PolicyPoint) record(question PolicyQuestion) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, question)
	for _, match := range p.denied {
		if match.matches(question) {
			return false
		}
	}
	return true
}

func (m PolicyMatch) matches(q PolicyQuestion) bool {
	return (m.SubjectType == "" || m.SubjectType == q.Subject.Type) && (m.Subject == "" || m.Subject == q.Subject.ID) &&
		(m.Action == "" || m.Action == q.Action.Name) && (m.Resource == "" || m.Resource == q.Resource.ID)
}
