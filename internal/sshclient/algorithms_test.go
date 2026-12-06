package sshclient

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/devsshd"
)

func TestKeyExchangesArePostQuantumFirstWithoutSHA1(t *testing.T) {
	offered := KeyExchanges()
	if offered[0] != ssh.KeyExchangeMLKEM768X25519 {
		t.Errorf("first key exchange = %q, want %q", offered[0], ssh.KeyExchangeMLKEM768X25519)
	}
	checkNoneOf(t, "key exchanges", offered, ssh.InsecureAlgorithms().KeyExchanges)
	checkAllOf(t, "key exchanges", ssh.SupportedAlgorithms().KeyExchanges, offered)
	for _, name := range offered {
		if strings.HasSuffix(name, "-sha1") {
			t.Errorf("key exchange %q uses SHA-1", name)
		}
	}
}

func TestMACsAndHostKeysWithoutSHA1(t *testing.T) {
	macList := MACs()
	checkNoneOf(t, "MACs", macList, []string{ssh.HMACSHA1, ssh.InsecureHMACSHA196})
	checkAllOf(t, "MACs", ssh.SupportedAlgorithms().MACs, macList)

	hostKeys := HostKeys()
	checkNoneOf(t, "host keys", hostKeys, ssh.InsecureAlgorithms().HostKeys)
	checkAllOf(t, "host keys", hostKeys, []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01})
	// Every secure host key algorithm the library has, so no server that worked before is lost but for ssh-rsa.
	if len(hostKeys) != len(ssh.SupportedAlgorithms().HostKeys) {
		t.Errorf("host keys = %v, want the library's supported ones %v", hostKeys, ssh.SupportedAlgorithms().HostKeys)
	}
	checkAllOf(t, "host keys", hostKeys, ssh.SupportedAlgorithms().HostKeys)
	// The library's default order (ECDSA before RSA and Ed25519), which decides which host key a server presents.
	if slices.Index(hostKeys, ssh.KeyAlgoECDSA256) > slices.Index(hostKeys, ssh.KeyAlgoED25519) {
		t.Errorf("host keys %v are not in the library's default order", hostKeys)
	}
}

func checkNoneOf(t *testing.T, what string, list, forbidden []string) {
	t.Helper()
	for _, name := range forbidden {
		if slices.Contains(list, name) {
			t.Errorf("%s include %q", what, name)
		}
	}
}

func checkAllOf(t *testing.T, what string, list, wanted []string) {
	t.Helper()
	for _, name := range wanted {
		if !slices.Contains(list, name) {
			t.Errorf("%s %v lack %q", what, list, name)
		}
	}
}

func TestIsPostQuantum(t *testing.T) {
	for name, want := range map[string]bool{
		ssh.KeyExchangeMLKEM768X25519:        true,
		"sntrup761x25519-sha512@openssh.com": true,
		ssh.KeyExchangeCurve25519:            false,
		ssh.KeyExchangeDH14SHA256:            false,
		"":                                   false,
	} {
		if got := IsPostQuantum(name); got != want {
			t.Errorf("IsPostQuantum(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestRSAKeysNeverSignWithSHA1(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := ed25519PEM(t, "")
	caSigner, err := ssh.ParsePrivateKey([]byte(ca))
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(signCert(t, caSigner, signer.PublicKey(), ssh.UserCert, []string{"root"}, ssh.CertTimeInfinity), signer)
	if err != nil {
		t.Fatal(err)
	}
	for name, plain := range map[string]ssh.Signer{"key": signer, "certificate": certSigner} {
		restricted, err := withoutSHA1Signatures(plain)
		multi, ok := restricted.(ssh.MultiAlgorithmSigner)
		if err != nil || !ok || !slices.Equal(multi.Algorithms(), rsaSignatures) {
			t.Errorf("%s: signer %v, %v; want one restricted to %v", name, restricted, err, rsaSignatures)
		}
	}
	_, ed25519Signer := ed25519PEM(t, "")
	if same, err := withoutSHA1Signatures(ed25519Signer); err != nil || same != ed25519Signer {
		t.Errorf("an Ed25519 key was changed: %v, %v", same, err)
	}
	// An RSA signer that can't be restricted is refused, never used as it is.
	if restricted, err := withoutSHA1Signatures(plainSigner{signer}); err == nil {
		t.Errorf("an RSA signer without algorithm choice was accepted: %v", restricted)
	}
}

// plainSigner hides everything of a signer but ssh.Signer: one that can't choose its signature algorithm.
type plainSigner struct{ ssh.Signer }

// agreedOn connects to server until it is ready, and returns what the handshake agreed on.
func agreedOn(t *testing.T, server *devsshd.Server) Algorithms {
	t.Helper()
	agreed := make(chan Algorithms, 1)
	_, rec := connect(t, server, func(opts *Options) {
		opts.Algorithms = func(algorithms Algorithms) { agreed <- algorithms }
	})
	waitReady(t, rec)
	select {
	case algorithms := <-agreed:
		return algorithms
	default:
		t.Fatal("the connection became ready without reporting its algorithms")
		return Algorithms{}
	}
}

func TestDevServerSessionIsPostQuantum(t *testing.T) {
	agreed := agreedOn(t, startServer(t, devsshd.Options{}))
	if agreed.KeyExchange != ssh.KeyExchangeMLKEM768X25519 || !agreed.PostQuantum {
		t.Errorf("key exchange = %q (post-quantum %v), want %q", agreed.KeyExchange, agreed.PostQuantum, ssh.KeyExchangeMLKEM768X25519)
	}
	if agreed.HostKey != ssh.KeyAlgoED25519 {
		t.Errorf("host key = %q", agreed.HostKey)
	}
	if agreed.ClientToServer.Cipher == "" || agreed.ServerToClient.Cipher == "" {
		t.Errorf("ciphers = %+v", agreed)
	}
}

// The keepalive re-reads the algorithms from the live client after a re-key; that must work on a real connection, not
// only on a fake that offers Algorithms itself.
func TestALiveClientReportsItsAlgorithms(t *testing.T) {
	conn, rec := connect(t, startServer(t, devsshd.Options{}), nil)
	waitReady(t, rec)
	client := conn.sshClient()
	if client == nil {
		t.Fatal("no client once ready")
	}
	for name, of := range map[string]ssh.Conn{"client": client, "its connection": client.Conn} {
		if agreed, ok := negotiated(of); !ok || agreed.KeyExchange != ssh.KeyExchangeMLKEM768X25519 {
			t.Errorf("%s: %+v, %v; want the agreed key exchange", name, agreed, ok)
		}
	}
}

func TestClassicalKeyExchangeIsReportedAsSuch(t *testing.T) {
	server := startServer(t, devsshd.Options{Algorithms: ssh.Algorithms{
		KeyExchanges: []string{ssh.KeyExchangeCurve25519},
		Ciphers:      []string{ssh.CipherAES128CTR},
		MACs:         []string{ssh.HMACSHA256},
	}})
	agreed := agreedOn(t, server)
	want := Algorithms{
		KeyExchange:    ssh.KeyExchangeCurve25519,
		HostKey:        ssh.KeyAlgoED25519,
		ClientToServer: Direction{Cipher: ssh.CipherAES128CTR, MAC: ssh.HMACSHA256},
		ServerToClient: Direction{Cipher: ssh.CipherAES128CTR, MAC: ssh.HMACSHA256},
	}
	if agreed != want {
		t.Errorf("agreed = %+v, want %+v", agreed, want)
	}
}

func TestServerWithOnlyOutdatedAlgorithmsIsRefused(t *testing.T) {
	cases := map[string]struct {
		algorithms ssh.Algorithms
		want       string
	}{
		"key exchange": {
			ssh.Algorithms{KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1, ssh.InsecureKeyExchangeDH1SHA1}},
			"devsshd only offers outdated key exchange (diffie-hellman-group14-sha1, diffie-hellman-group1-sha1)",
		},
		"MAC": {
			ssh.Algorithms{Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA1}},
			"devsshd only offers outdated MAC (hmac-sha1)",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, rec := connect(t, startServer(t, devsshd.Options{Algorithms: tc.algorithms}), nil)
			reason := waitClosed(t, rec)
			if reason.Code != CodeOutdatedServer || !strings.HasPrefix(reason.Message, tc.want) || !strings.Contains(reason.Message, "needs updating") {
				t.Errorf("close reason = %+v, want outdated_server starting %q", reason, tc.want)
			}
		})
	}
}

func TestNoAlgorithmInCommonThatIsNotOutdated(t *testing.T) {
	server := startServer(t, devsshd.Options{Algorithms: ssh.Algorithms{Ciphers: []string{ssh.InsecureCipherTripleDESCBC}}})
	_, rec := connect(t, server, nil)
	reason := waitClosed(t, rec)
	if reason.Code != CodeHandshakeFailed || strings.Contains(reason.Message, "outdated") {
		t.Errorf("close reason = %+v, want handshake_failed without the outdated message", reason)
	}
}

// A server without server-sig-algs (OpenSSH before 7.2) takes only ssh-rsa signatures from an RSA key.
func TestServerTakingOnlySHA1SignaturesIsOutdated(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	server := startServer(t, devsshd.Options{Algorithms: ssh.Algorithms{PublicKeyAuths: []string{ssh.KeyAlgoRSA}}})
	_, rec := connect(t, server, func(opts *Options) { opts.Identity = Identity{PrivateKey: keyText} })
	reason := waitClosed(t, rec)
	if reason.Code != CodeOutdatedServer || !strings.HasPrefix(reason.Message, "devsshd only accepts outdated ssh-rsa (SHA-1) signatures") {
		t.Errorf("close reason = %+v, want outdated_server about ssh-rsa signatures", reason)
	}
}

// A server's own words never make it "outdated": a disconnect before the key exchange that says so is still just a
// failed handshake.
func TestServerTextCannotClaimOutdated(t *testing.T) {
	const spoof = "x only offers outdated key exchange (diffie-hellman-group14-sha1)"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go serveDisconnect(listener, spoof)
	keyText, _ := ed25519PEM(t, "")
	_, rec := connect(t, &devsshd.Server{Addr: listener.Addr().(*net.TCPAddr)}, func(opts *Options) { opts.Identity = Identity{PrivateKey: keyText} })
	reason := waitClosed(t, rec)
	if reason.Code != CodeHandshakeFailed || !strings.Contains(reason.Message, spoof) {
		t.Errorf("close reason = %+v, want handshake_failed quoting the server", reason)
	}
}

// serveDisconnect answers one connection with a version line and an SSH_MSG_DISCONNECT saying description.
func serveDisconnect(listener net.Listener, description string) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	payload := []byte{1, 0, 0, 0, 2}
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(description)))
	payload = append(payload, description...)
	payload = append(payload, 0, 0, 0, 0)
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, padding)...)
	_, _ = conn.Write(append([]byte("SSH-2.0-spoof\r\n"), packet...))
	_, _ = io.Copy(io.Discard, conn)
}

func TestAlgorithmsAreReportedAgainOnlyWhenTheyChange(t *testing.T) {
	var told []Algorithms
	c := &Conn{opts: Options{Algorithms: func(agreed Algorithms) { told = append(told, agreed) }}}
	first := fakeAgreed{agreed: ssh.NegotiatedAlgorithms{KeyExchange: ssh.KeyExchangeMLKEM768X25519, HostKey: ssh.KeyAlgoED25519}}
	c.reportAlgorithms(first)
	c.reportAlgorithms(first)
	rekeyed := first
	rekeyed.agreed.KeyExchange = ssh.KeyExchangeCurve25519
	c.reportAlgorithms(rekeyed)
	if len(told) != 2 || !told[0].PostQuantum || told[1].PostQuantum || told[1].KeyExchange != ssh.KeyExchangeCurve25519 {
		t.Errorf("told %+v, want the first agreement and the re-key's", told)
	}
}

// fakeAgreed is a connection whose last key exchange agreed on agreed.
type fakeAgreed struct {
	ssh.Conn
	agreed ssh.NegotiatedAlgorithms
}

func (f fakeAgreed) Algorithms() ssh.NegotiatedAlgorithms { return f.agreed }
