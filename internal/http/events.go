package httpapi

import (
	"time"

	"github.com/cb-sigma/shellsetu/internal/events"
	"github.com/cb-sigma/shellsetu/internal/sshaddr"
)

// EventSink takes the relay's session events (internal/events.Webhook). Emit must return at once: it is called
// where a session opens and closes, and a session never waits for its events.
type EventSink interface {
	Emit(event events.Event)
}

// emit hands an event to the sink, if there is one.
func (r *Relay) emit(event events.Event) {
	if r.events != nil {
		r.events.Emit(event)
	}
}

// eventSessionID is the session's ID in its events: the one the directory holds, the relay's own for a personal
// connection, and otherwise one made for the events when the session opens.
func eventSessionID(live *liveSession) string {
	switch {
	case live.id != "":
		return live.id
	case live.localID != "":
		return live.localID
	}
	if live.eventID == "" {
		live.eventID, _ = newSessionID()
	}
	return live.eventID
}

// sessionEvent is what both session events say: who, from where (as LOG_CLIENT_ADDRESS allows), to which server,
// and with which certificate, as far as known.
func (r *Relay) sessionEvent(granted grant, live *liveSession, started time.Time) *events.Session {
	session := &events.Session{
		ID:            eventSessionID(live),
		User:          granted.person.Email,
		ClientAddress: r.clientLog.Apply(granted.person.ClientAddress),
		Target:        events.Target{ID: live.target.ID, Name: live.target.Name, Host: live.target.Host, Port: eventPort(live.target)},
		Personal:      granted.personal,
		Start:         started.UTC(),
		DialAddress:   live.dialled,
	}
	if r.access != nil {
		session.ClientKind, session.CredentialKind = granted.kind.claimed.logged(), granted.kind.credentialKind()
	}
	if granted.kind.agent() {
		session.Subject, session.ViaClient = granted.person.Principal, granted.person.ViaClient
	}
	if claim := granted.certificate; claim.serial != "" || claim.fingerprint != "" {
		session.Certificate = &events.SessionCertificate{Serial: claim.serial, Fingerprint: claim.fingerprint, Verified: claim.verified}
	}
	return session
}

// emitOpened sends session.opened: called where "relay opened" is logged.
func (r *Relay) emitOpened(granted grant, live *liveSession, started time.Time) {
	if r.events == nil {
		return
	}
	r.emit(events.Event{Type: events.TypeSessionOpened, Time: started, Session: r.sessionEvent(granted, live, started)})
}

// emitClosed sends session.closed: called where "relay closed" is logged.
func (r *Relay) emitClosed(granted grant, live *liveSession, started time.Time, toServer, toBrowser int64) {
	if r.events == nil {
		return
	}
	ended := time.Now().UTC()
	session := r.sessionEvent(granted, live, started)
	session.End, session.EndReason, session.CloseCode = &ended, string(live.end), int(live.code)
	if live.code == closeAgentLimit {
		session.EndReason = endAgentMaxSession
	}
	session.BytesToServer, session.BytesToBrowser = &toServer, &toBrowser
	r.emit(events.Event{Type: events.TypeSessionClosed, Time: ended, Session: session})
}

// emitIssued sends certificate.issued: called where "certificate issued" is logged.
func (r *Relay) emitIssued(issued issuedCertificate, issuer string) {
	if r.events == nil {
		return
	}
	r.emit(events.Event{Type: events.TypeCertificateIssued, Certificate: &events.Certificate{
		User: issued.user, ViaClient: issued.client, Serial: issued.serial, Fingerprint: issued.fingerprint, ValidBefore: issued.validBefore.UTC(), Issuer: issuer,
	}})
}

// eventPort is the target's port as the events give it: left out (0) on port 22, as before ports existed.
func eventPort(target Target) int {
	if target.port() == sshaddr.DefaultPort {
		return 0
	}
	return target.port()
}
