package sshclient

import (
	"errors"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Algorithms is the SSHAlgorithms of the contract: what the handshake agreed on with the server.
type Algorithms struct {
	KeyExchange string
	// PostQuantum says the key exchange is a hybrid with a post-quantum KEM: what was recorded of the session can't
	// be decrypted later with a quantum computer.
	PostQuantum bool
	// HostKey is the algorithm the server proved its host key with, e.g. "ssh-ed25519" or "rsa-sha2-512".
	HostKey        string
	ClientToServer Direction
	ServerToClient Direction
}

// Direction is the cipher, and the MAC when the cipher is not an AEAD (empty otherwise), of one direction.
type Direction struct {
	Cipher string
	MAC    string
}

// postQuantumKeyExchanges are the hybrid key exchanges of SSH (a post-quantum KEM next to an elliptic curve). This
// client offers only the first; the others are known so that a later library that offers them is reported right.
var postQuantumKeyExchanges = []string{
	ssh.KeyExchangeMLKEM768X25519,
	"mlkem768nistp256-sha256",
	"mlkem1024nistp384-sha384",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
}

// IsPostQuantum reports whether a key exchange is a hybrid post-quantum one.
func IsPostQuantum(keyExchange string) bool {
	return slices.Contains(postQuantumKeyExchanges, keyExchange)
}

// The algorithms this client offers. They are x/crypto's defaults without anything built on SHA-1, in the same
// order: x/crypto still keeps diffie-hellman-group14-sha1, hmac-sha1, hmac-sha1-96 and ssh-rsa as a last resort.
var (
	keyExchanges = []string{
		ssh.KeyExchangeMLKEM768X25519,
		ssh.KeyExchangeCurve25519,
		ssh.KeyExchangeECDHP256,
		ssh.KeyExchangeECDHP384,
		ssh.KeyExchangeECDHP521,
		ssh.KeyExchangeDH14SHA256,
	}
	macs = []string{
		ssh.HMACSHA256ETM,
		ssh.HMACSHA512ETM,
		ssh.HMACSHA256,
		ssh.HMACSHA512,
	}
	// hostKeyOrder is the start of x/crypto's default order. The order decides which of a server's host keys it
	// presents, so it must stay the library's: another order would show every known server with a "changed" key.
	hostKeyOrder = []string{
		ssh.CertAlgoRSASHA256v01,
		ssh.CertAlgoRSASHA512v01,
		ssh.CertAlgoECDSA256v01,
		ssh.CertAlgoECDSA384v01,
		ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoED25519v01,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoED25519,
	}
	// rsaSignatures are the signatures made with an RSA key (plain or with a certificate): never ssh-rsa's SHA-1.
	rsaSignatures = []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	// outdated is what x/crypto would still have agreed to and this client no longer offers.
	outdated = []string{
		ssh.InsecureKeyExchangeDH14SHA1,
		ssh.InsecureKeyExchangeDH1SHA1,
		ssh.InsecureKeyExchangeDHGEXSHA1,
		ssh.HMACSHA1,
		ssh.InsecureHMACSHA196,
		ssh.KeyAlgoRSA,
		ssh.CertAlgoRSAv01,
	}
)

// KeyExchanges, MACs and HostKeys are the lists the client offers, in order of preference.
func KeyExchanges() []string { return slices.Clone(keyExchanges) }

// MACs: see KeyExchanges.
func MACs() []string { return slices.Clone(macs) }

// HostKeys: see KeyExchanges. It is hostKeyOrder followed by what else the library supports (ML-DSA, where it is
// built in), and so is x/crypto's default list without ssh-rsa.
func HostKeys() []string {
	keys := slices.Clone(hostKeyOrder)
	for _, algorithm := range ssh.SupportedAlgorithms().HostKeys {
		if !slices.Contains(keys, algorithm) {
			keys = append(keys, algorithm)
		}
	}
	return keys
}

// withAlgorithms sets the lists the client offers on config. Ciphers keep x/crypto's defaults: none of them is
// outdated.
func withAlgorithms(config *ssh.ClientConfig) *ssh.ClientConfig {
	config.KeyExchanges = KeyExchanges()
	config.MACs = MACs()
	config.HostKeyAlgorithms = HostKeys()
	return config
}

// withoutSHA1Signatures keeps an RSA key (or its certificate) from signing with ssh-rsa, whose hash is SHA-1. Other
// keys are returned as they are. It fails closed: an RSA signer that can't be restricted is an error, never used as
// it is.
func withoutSHA1Signatures(signer ssh.Signer) (ssh.Signer, error) {
	if underlyingKeyType(signer.PublicKey().Type()) != ssh.KeyAlgoRSA {
		return signer, nil
	}
	algorithmSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("this RSA key can't choose its signature algorithm, so it would sign with SHA-1")
	}
	return ssh.NewSignerWithAlgorithms(algorithmSigner, rsaSignatures)
}

// underlyingKeyType is a certificate's key type ("ssh-rsa" for "ssh-rsa-cert-v01@openssh.com"), or keyType itself.
func underlyingKeyType(keyType string) string {
	return strings.TrimSuffix(keyType, "-cert-v01@openssh.com")
}

// sha1OnlySignatures is how x/crypto's client says the server takes only ssh-rsa signatures from an RSA key (no
// server-sig-algs, OpenSSH before 7.2), as NewClientConn returns it. It is the client's own message, matched from the
// start: text a server sends (a disconnect's description) never comes first, it follows "ssh: disconnect, reason".
const sha1OnlySignatures = `ssh: handshake failed: ssh: no common public key signature algorithm, server only supports "ssh-rsa"`

// negotiated reports what the last key exchange of conn agreed on. An *ssh.Client is read through the connection it
// wraps: the client itself does not offer Algorithms.
func negotiated(conn ssh.Conn) (Algorithms, bool) {
	if client, ok := conn.(*ssh.Client); ok {
		conn = client.Conn
	}
	metadata, ok := conn.(ssh.AlgorithmsConnMetadata)
	if !ok {
		return Algorithms{}, false
	}
	agreed := metadata.Algorithms()
	// The library names directions from its own side: it writes what goes to the server.
	return Algorithms{
		KeyExchange:    agreed.KeyExchange,
		PostQuantum:    IsPostQuantum(agreed.KeyExchange),
		HostKey:        agreed.HostKey,
		ClientToServer: Direction{Cipher: agreed.Write.Cipher, MAC: agreed.Write.MAC},
		ServerToClient: Direction{Cipher: agreed.Read.Cipher, MAC: agreed.Read.MAC},
	}, true
}

// outdatedOnly names why a handshake found no algorithm in common when the server offered something this client
// dropped (SHA-1): what was negotiated ("key exchange", "host key" or "MAC") and the server's outdated offers. ok is
// false for any other failure.
func outdatedOnly(err error) (what string, offered []string, ok bool) {
	var negotiation *ssh.AlgorithmNegotiationError
	if !errors.As(err, &negotiation) {
		return "", nil, false
	}
	for _, algorithm := range negotiation.RequestedAlgorithms {
		if slices.Contains(outdated, algorithm) {
			offered = append(offered, algorithm)
		}
	}
	// "client to server MAC" and "server to client MAC" are both just the MAC to a person.
	what = strings.TrimPrefix(strings.TrimPrefix(negotiation.What, "client to server "), "server to client ")
	return what, offered, len(offered) > 0
}
