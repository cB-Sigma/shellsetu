package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
	"github.com/cb-sigma/shellsetu/internal/assist"
	"github.com/cb-sigma/shellsetu/pkg/respond"
)

// assistPath is the AI suggestions' route (docs/GUIDE.md, "AI suggestions"). It exists only where they are on.
const assistPath = "/api/v1/assist"

// assistHandle is the value a page names a session by in its AI requests: random, made by the page for each tab
// and sent with the relay's WebSocket request as ?assist=. It is not a secret on its own: a request must also come
// from whoever opened that session (the same person, or without sign-in the same client address).
var assistHandle = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)

// AssistBody is the assist part of /api/v1/config, present only where the suggestions are on: who the provider is
// (for the consent dialog), which kinds the page may ask for, and how many bytes it may send.
type AssistBody struct {
	State         string   `json:"state"`
	Provider      string   `json:"provider"`
	Kinds         []string `json:"kinds"`
	MaxInputBytes int      `json:"maxInputBytes"`
}

// assistBody is what the page is told; nil while the suggestions are off.
func (r *Relay) assistBody() *AssistBody {
	if r.assist == nil {
		return nil
	}
	info := r.assist.Info()
	kinds := make([]string, 0, len(info.Kinds))
	for _, kind := range info.Kinds {
		kinds = append(kinds, string(kind))
	}
	return &AssistBody{State: "on", Provider: info.DisplayName, Kinds: kinds, MaxInputBytes: info.MaxInputBytes}
}

// assistOwnerOf is who a request comes from, as sessions and limits are kept: the person, or without sign-in the
// client address (behind TRUSTED_PROXIES, the one they forwarded). An IPv6 address counts by its /64, which is what
// one subscriber is usually given: otherwise a single network would be 2^64 people.
func assistOwnerOf(who accessapi.Person) string {
	if who.Email != "" {
		return "user:" + who.Email
	}
	if addr, err := netip.ParseAddr(who.ClientAddress); err == nil && addr.Is6() {
		return "addr:" + netip.PrefixFrom(addr, 64).Masked().String()
	}
	return "addr:" + who.ClientAddress
}

// assistClient is the client address of a request without sign-in, believing the X-Forwarded-For of the trusted
// proxies (TRUSTED_PROXIES), as the sign-in does.
func (r *Relay) assistClient(req *http.Request) accessapi.Person {
	return accessapi.Person{ClientAddress: clientAddress(req, r.trustedProxies)}
}

// noteAssistHandle gives a session that is being opened the handle its page sent, with its owner. Without AI
// suggestions the parameter is not even read.
func (r *Relay) noteAssistHandle(req *http.Request, granted grant, live *liveSession) {
	if r.assist == nil {
		return
	}
	handle := req.URL.Query().Get("assist")
	if !assistHandle.MatchString(handle) {
		return
	}
	who := granted.person
	if r.access == nil {
		who = r.assistClient(req)
	}
	live.assistHandle, live.assistOwner = handle, assistOwnerOf(who)
}

// addAssistLocked indexes a session by its handle. A reconnect of the same tab reuses its handle: the newer session
// takes it over, unless it belongs to someone else, in which case the newer one has none.
func (registry *liveRegistry) addAssistLocked(live *liveSession) {
	if live.assistHandle == "" {
		return
	}
	if registry.byAssist == nil {
		registry.byAssist = map[string]*liveSession{}
	}
	if held, ok := registry.byAssist[live.assistHandle]; ok && held.assistOwner != live.assistOwner {
		live.assistHandle = ""
		return
	}
	registry.byAssist[live.assistHandle] = live
}

// assistSession is the open session with that handle, when owner opened it.
func (r *Relay) assistSession(handle, owner string) (*liveSession, bool) {
	r.live.mu.Lock()
	defer r.live.mu.Unlock()
	live, ok := r.live.byAssist[handle]
	if !ok || live.assistOwner != owner || live.ended.Load() {
		return nil, false
	}
	return live, true
}

// AssistRequest is the body of POST /api/v1/assist.
type AssistRequest struct {
	Kind    string         `json:"kind"`
	Session string         `json:"session"`
	Input   string         `json:"input"`
	Context assist.Context `json:"context"`
}

// AssistAnswer is a successful answer: an explanation, or up to three suggestions; Redacted is how many secrets the
// relay replaced on top of what the page did.
type AssistAnswer struct {
	Success     bool                `json:"success"`
	Explanation string              `json:"explanation,omitempty"`
	Suggestions []assist.Suggestion `json:"suggestions,omitempty"`
	Redacted    int                 `json:"redacted"`
}

// AssistRefusal is a refusal or failure: the usual error body, and for a limit how many seconds until it lifts.
type AssistRefusal struct {
	Success    bool   `json:"success"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retryAfter,omitempty"`
}

// codeNoSession: the request names no open session of the person's.
const codeNoSession = "no_session"

// messageTooLarge is what a request over AI_MAX_INPUT_BYTES is told.
const messageTooLarge = "too much text: select less"

// writeGrace is how long past AI_TIMEOUT_S an answer may take to be written: the server's own WriteTimeout (30 s) is
// shorter than the longest AI_TIMEOUT_S (60 s), so the handler sets its own deadline.
const writeGrace = 10 * time.Second

// askAssist answers POST /api/v1/assist: {"kind":"explain"|"command","session":"<handle>","input":"…",
// "context":{"shell","cwd","os"}}, with the person's token in the Authorization header where there is sign-in. It
// answers only for an open session of the person's own (403 no_session otherwise): without that check this would be
// a free AI proxy for anyone who can sign in. Then too_large (413), rate_limited (429, with retryAfter),
// provider_unavailable (503), no_answer (422), cancelled (409). Nothing of the request or the answer is logged.
func (r *Relay) askAssist(w http.ResponseWriter, req *http.Request) {
	w.Header().Set(headerCacheControl, noStore)
	if !r.originAllowed(req) {
		respond.Error(w, http.StatusForbidden, messageOwnPageOnly)
		return
	}
	// Errors are ignored: a ResponseWriter that cannot set a deadline (a test's recorder) has none to outlast.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(r.assist.Info().Timeout + writeGrace))
	who := r.assistClient(req)
	if r.access != nil {
		var ok bool
		if who, ok = r.person(w, req); !ok || r.refuseRelayAgent(w, who, "AI suggestions") {
			return
		}
	}
	caller := assist.Caller{Key: assistOwnerOf(who), Fields: r.assistFields(who)}
	limit := int64(r.assist.Info().MaxInputBytes) + 4096
	body, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	if err == nil && int64(len(body)) > limit {
		r.assist.Refused(caller, "", assist.CodeTooLarge)
		refuseAssist(w, http.StatusRequestEntityTooLarge, assist.CodeTooLarge, messageTooLarge, 0)
		return
	}
	var ask AssistRequest
	if err != nil || !decodeOne(body, &ask) || (ask.Kind != string(assist.Explain) && ask.Kind != string(assist.Command)) {
		respond.Error(w, http.StatusBadRequest, `the body must be {"kind": "explain" or "command", "session": "…", "input": "…"}`)
		return
	}
	live, ok := r.assistSession(ask.Session, caller.Key)
	if !ok {
		r.assist.Refused(caller, assist.Kind(ask.Kind), codeNoSession)
		refuseAssist(w, http.StatusForbidden, codeNoSession, "this tab has no open session on this relay", 0)
		return
	}
	caller.Target = live.target.Name
	answer, err := r.assist.Ask(req.Context(), caller, assist.Request{Kind: assist.Kind(ask.Kind), Input: ask.Input, Context: ask.Context})
	if err != nil {
		answerAssistError(w, err)
		return
	}
	respond.JSON(w, http.StatusOK, AssistAnswer{Success: true, Explanation: answer.Explanation, Suggestions: answer.Suggestions, Redacted: answer.Redacted})
}

// decodeOne decodes body as exactly one JSON object without unknown fields: nothing may follow it.
func decodeOne(body []byte, out any) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
}

// assistFields name the caller in the assist lines, as the relay's other lines do: the person and, as
// LOG_CLIENT_ADDRESS allows, where they are.
func (r *Relay) assistFields(who accessapi.Person) []any {
	if who.Email != "" {
		return r.personFields(who)
	}
	if client := r.clientLog.Apply(who.ClientAddress); client != "" {
		return []any{"client", client}
	}
	return nil
}

func answerAssistError(w http.ResponseWriter, err error) {
	var refusal *assist.Refusal
	switch {
	case errors.As(err, &refusal):
		status := http.StatusTooManyRequests
		message := "the limit for AI requests is reached"
		switch refusal.Code {
		case assist.CodeTooLarge:
			status, message = http.StatusRequestEntityTooLarge, messageTooLarge
		case assist.CodeBusy:
			message = "AI is busy; try again in a moment"
		case assist.CodeOff:
			status, message = http.StatusNotFound, "this kind of AI request is not offered here"
		}
		seconds := int(refusal.RetryAfter.Round(time.Second) / time.Second)
		if seconds > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
		}
		refuseAssist(w, status, refusal.Code, message, seconds)
	case errors.Is(err, assist.ErrNoAnswer):
		refuseAssist(w, http.StatusUnprocessableEntity, assist.CodeNoAnswer, "the AI service gave no usable answer", 0)
	case errors.Is(err, assist.ErrCancelled):
		refuseAssist(w, http.StatusConflict, assist.CodeCancelled, "the request was cancelled", 0)
	default:
		refuseAssist(w, http.StatusServiceUnavailable, assist.CodeProviderUnavailable, "the AI service didn't answer", 0)
	}
}

func refuseAssist(w http.ResponseWriter, status int, code, message string, retryAfter int) {
	respond.JSON(w, status, AssistRefusal{Code: code, Message: message, RetryAfter: retryAfter})
}
