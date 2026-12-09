package devauth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// StepCA stands in for step-ca with an OIDC provisioner, as the relay uses it: /root/<fingerprint> answers the root
// certificate, /health answers ok, and /1.0/ssh/sign signs an SSH user certificate for a one-time token that is an
// ID token of Issuer for Audience. Like step-ca it refuses a token it has seen before, keyed on the token's nonce, or
// on a hash of the token when it has none. It serves TLS only, with a certificate its own root signed: a client
// trusts it by fetching the root and pinning its fingerprint, as `step ca bootstrap` does. No CORS headers: a browser
// cannot call it, which is the point.
type StepCA struct {
	// Issuer verifies the one-time tokens; Audience is the provisioner's client ID.
	Issuer   *Issuer
	Audience string
	// Verify, when set, verifies a token in Issuer's place (a provisioner that trusts the relay's own key).
	Verify func(token string) (map[string]any, bool)
	// CA signs the SSH certificates; Principal is their principal when the request names none.
	CA        ssh.Signer
	Principal string

	root     *x509.Certificate
	rootPEM  []byte
	serverTL tls.Certificate

	mu     sync.Mutex
	ttl    time.Duration
	used   map[string]bool
	signed int
	reused int
	issued []SignedCertificate
	// tokenClaims are the claims of every token admitted, oldest first (TokenClaims).
	tokenClaims []map[string]any
}

// TokenClaims are the claims of every one-time token admitted, oldest first.
func (s *StepCA) TokenClaims() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.tokenClaims)
}

// stepRootSeed makes the root key, so the root and its fingerprint are the same every time.
var stepRootSeed = sha256.Sum256([]byte("shellsetu development step-ca root"))

// NewStepCA builds the fake with its root (fixed: always the same fingerprint) and a TLS certificate for 127.0.0.1
// and localhost signed by it.
func NewStepCA(issuer *Issuer, audience string, ca ssh.Signer) (*StepCA, error) {
	rootKey := ed25519.NewKeyFromSeed(stepRootSeed[:])
	epoch := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ShellSetu development step-ca root"},
		NotBefore: epoch, NotAfter: epoch.AddDate(30, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 7),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, root, serverKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	return &StepCA{
		Issuer: issuer, Audience: audience, CA: ca, Principal: "root",
		root: root, rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}),
		serverTL: tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey},
		used:     map[string]bool{},
	}, nil
}

// RootFingerprint is the SHA-256 of the root certificate in hex, as STEP_CA_ROOT_FINGERPRINT takes it.
func (s *StepCA) RootFingerprint() string {
	sum := sha256.Sum256(s.root.Raw)
	return hex.EncodeToString(sum[:])
}

// Start serves the fake over TLS on a free loopback port and returns its https URL.
func (s *StepCA) Start() *httptest.Server {
	server := httptest.NewUnstartedServer(s.Handler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{s.serverTL}}
	server.StartTLS()
	return server
}

// SetTTL changes how long the certificates signed from now on are valid (default one hour).
func (s *StepCA) SetTTL(ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttl = ttl
}

// StepCounts is what the fake saw.
type StepCounts struct {
	Signed int `json:"signed"`
	// Reused counts the tokens refused because they had been used before.
	Reused int `json:"reused"`
}

// Counts says how many certificates were signed and how many reused tokens were refused.
func (s *StepCA) Counts() StepCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return StepCounts{Signed: s.signed, Reused: s.reused}
}

// Certificates lists the certificates signed so far, oldest first.
func (s *StepCA) Certificates() []SignedCertificate {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SignedCertificate{}, s.issued...)
}

// Handler serves the fake step-ca, plus /_admin/ controls for the end-to-end suite.
func (s *StepCA) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /root/{fingerprint}", s.serveRoot)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /1.0/ssh/sign", s.sign)
	mux.HandleFunc("GET /_admin/counts", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, s.Counts()) })
	mux.HandleFunc("GET /_admin/certificates", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, s.Certificates()) })
	mux.HandleFunc("POST /_admin/ttl", func(w http.ResponseWriter, req *http.Request) {
		seconds, _ := strconv.Atoi(req.URL.Query().Get("seconds"))
		s.SetTTL(time.Duration(seconds) * time.Second)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func stepError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"status": status, "message": message})
}

func (s *StepCA) serveRoot(w http.ResponseWriter, req *http.Request) {
	if req.PathValue("fingerprint") != s.RootFingerprint() {
		stepError(w, http.StatusNotFound, "root not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ca": string(s.rootPEM)})
}

// stepSignRequest is the body of POST /1.0/ssh/sign.
type stepSignRequest struct {
	PublicKey  string   `json:"publicKey"`
	OTT        string   `json:"ott"`
	CertType   string   `json:"certType"`
	Principals []string `json:"principals"`
	KeyID      string   `json:"keyID"`
}

func (s *StepCA) sign(w http.ResponseWriter, req *http.Request) {
	var body stepSignRequest
	if json.NewDecoder(req.Body).Decode(&body) != nil || body.CertType != "user" {
		stepError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if status, problem := s.admit(body.OTT); problem != "" {
		stepError(w, status, problem)
		return
	}
	wire, err := base64.StdEncoding.DecodeString(body.PublicKey)
	key, keyErr := ssh.ParsePublicKey(wire)
	if err != nil || keyErr != nil {
		stepError(w, http.StatusBadRequest, "invalid publicKey")
		return
	}
	certificate, err := s.certificate(key, body)
	if err != nil {
		stepError(w, http.StatusInternalServerError, "signing failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"crt": base64.StdEncoding.EncodeToString(certificate.Marshal())})
}

// admit checks the one-time token as the OIDC provisioner does, and spends it: a second use is refused.
func (s *StepCA) admit(token string) (int, string) {
	verify := s.Issuer.Verify
	if s.Verify != nil {
		verify = s.Verify
	}
	claims, ok := verify(token)
	if !ok || claims["aud"] != s.Audience {
		return http.StatusUnauthorized, "invalid token"
	}
	reuseKey, _ := claims["nonce"].(string)
	if reuseKey == "" {
		sum := sha256.Sum256([]byte(token))
		reuseKey = hex.EncodeToString(sum[:])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[reuseKey] {
		s.reused++
		return http.StatusUnauthorized, "token already used"
	}
	s.used[reuseKey] = true
	s.tokenClaims = append(s.tokenClaims, claims)
	return 0, ""
}

func (s *StepCA) certificate(key ssh.PublicKey, body stepSignRequest) (*ssh.Certificate, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	serial := binary.BigEndian.Uint64(raw[:])
	principals := body.Principals
	if len(principals) == 0 {
		principals = []string{s.Principal}
	}
	s.mu.Lock()
	ttl := s.ttl
	if ttl <= 0 {
		ttl = time.Hour
	}
	s.signed++
	s.issued = append(s.issued, SignedCertificate{Serial: strconv.FormatUint(serial, 10), Fingerprint: ssh.FingerprintSHA256(key)})
	s.mu.Unlock()
	now := time.Now()
	certificate := &ssh.Certificate{
		Key: key, Serial: serial, CertType: ssh.UserCert, KeyId: body.KeyID, ValidPrincipals: principals,
		ValidAfter: uint64(now.Add(-30 * time.Second).Unix()), ValidBefore: uint64(now.Add(ttl).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	return certificate, certificate.SignCert(rand.Reader, s.CA)
}
