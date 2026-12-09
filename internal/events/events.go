// Package events sends the relay's session events to one HTTP receiver (EVENTS_WEBHOOK_URL): a session opened, a
// session closed, a certificate issued. docs/WEBHOOKS.md is the receiver's side of the contract.
//
// Delivery never holds up or fails a session. Emit only puts the event in a bounded in-memory queue and returns; one
// goroutine posts the events in order, tries again with backoff when the receiver cannot take one (a timeout, a
// network error, a 5xx or 429), and drops it with a warning when the queue is full or the tries are used up. Events
// are not kept anywhere else: a restart loses what was queued.
package events

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Version is the version of the events' shape, sent as "v". A change that could break a receiver gets a new
// version; new fields do not.
const Version = 1

// The event types.
const (
	TypeSessionOpened     = "session.opened"
	TypeSessionClosed     = "session.closed"
	TypeCertificateIssued = "certificate.issued"
)

// Event is one event, as it is sent: a JSON object with the version, the type, an ID the receiver can use to see a
// repeat (the same event is sent again after a timeout whose answer got lost), when it happened, and what it is about.
type Event struct {
	V    int       `json:"v"`
	Type string    `json:"type"`
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	// Session is set for session.opened and session.closed.
	Session *Session `json:"session,omitempty"`
	// Certificate is set for certificate.issued.
	Certificate *Certificate `json:"certificate,omitempty"`
}

// Target is the server a session is carried to.
type Target struct {
	// ID is what the page asked the relay for: the access service's ID, the SSH_TARGETS name, or for a personal
	// connection "addr:<address>" (port 22) or "addr:<address>:<port>" ("addr:[<IPv6>]:<port>").
	ID   string `json:"id"`
	Name string `json:"name"`
	// Host is the address the relay dialled.
	Host string `json:"host"`
	// Port is the port the relay dialled, given only when it is not 22: absent means 22 (an event before ports
	// existed reads the same).
	Port int `json:"port,omitempty"`
}

// SessionCertificate is what the page said about the certificate the session logs in with: a claim the relay
// relays, which the server's own log confirms or not. Verified is true when this relay issued that certificate to
// the same person.
type SessionCertificate struct {
	Serial      string `json:"serial,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Verified    bool   `json:"verified"`
}

// Session is a relayed SSH session.
type Session struct {
	// ID is the session's ID: the one the access service holds, or one of the relay's own where none does. A UUID.
	ID string `json:"id"`
	// User is the signed-in person; empty (left out) without sign-in.
	User string `json:"user,omitempty"`
	// ClientAddress is where the browser connected from, as LOG_CLIENT_ADDRESS allows: the address, its network, or
	// left out. Without sign-in it is left out.
	ClientAddress string              `json:"clientAddress,omitempty"`
	Target        Target              `json:"target"`
	Personal      bool                `json:"personal"`
	Certificate   *SessionCertificate `json:"certificate,omitempty"`
	// ClientKind is what the client said it is ("browser", "cli" or "agent": a claim), and CredentialKind what its
	// credential is ("agent" for the agent app's token, else "person"). Both are left out without sign-in.
	ClientKind     string `json:"clientKind,omitempty"`
	CredentialKind string `json:"credentialKind,omitempty"`
	// AgentPrincipal is the server principal an agent's certificate was signed for, where a certificate issuer has
	// an agent path; left out otherwise (always, in this version).
	AgentPrincipal string `json:"agentPrincipal,omitempty"`
	// Subject is, for an agent's session, the person's stable ID at the issuer ("oid" at Entra ID, else "sub").
	Subject string `json:"subject,omitempty"`
	// ViaClient is, for a person acting through a client (ID-JAG), that client's ID.
	ViaClient string `json:"viaClient,omitempty"`
	// DialAddress is the address an agent's session was dialled at when its server's addresses were pinned
	// (AGENT_ALLOWED_NETWORKS); left out otherwise.
	DialAddress string    `json:"dialAddress,omitempty"`
	Start       time.Time `json:"start"`
	// The rest is set for session.closed only.
	End            *time.Time `json:"end,omitempty"`
	EndReason      string     `json:"endReason,omitempty"`
	CloseCode      int        `json:"closeCode,omitempty"`
	BytesToServer  *int64     `json:"bytesToServer,omitempty"`
	BytesToBrowser *int64     `json:"bytesToBrowser,omitempty"`
}

// Certificate is a certificate the relay had signed.
type Certificate struct {
	User string `json:"user"`
	// ViaClient is the client the person acted through (ID-JAG); left out when they signed in themselves.
	ViaClient   string    `json:"viaClient,omitempty"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	ValidBefore time.Time `json:"validBefore"`
	// Issuer is "vault" or "step-ca".
	Issuer string `json:"issuer"`
}

// stamped fills in the version, an ID and the time when they are not set.
func stamped(event Event, now time.Time) Event {
	event.V = Version
	if event.ID == "" {
		event.ID = newID()
	}
	if event.Time.IsZero() {
		event.Time = now
	}
	event.Time = event.Time.UTC()
	return event
}

// newID returns 16 random bytes in hex.
func newID() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}
