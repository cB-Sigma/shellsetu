package config

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// keyVaultCACert is VAULT_CA_CERT: CA certificates the relay's Vault client trusts besides the system's roots.
const keyVaultCACert = "VAULT_CA_CERT"

// pemCertificateBegin marks an inline value: anything else is read as a path.
const pemCertificateBegin = "-----BEGIN CERTIFICATE-----"

// caFileLimit bounds what is read of a VAULT_CA_CERT file.
const caFileLimit = 1 << 20

// unusableSuffix ends every VAULT_CA_CERT problem: what the relay does about it.
const unusableSuffix = "; the relay does not sign with Vault, the page signs in the browser"

// VaultCA is VAULT_CA_CERT, read: either the CA certificates or why they cannot be used.
type VaultCA struct {
	// Certificates are CA certificates the relay's Vault client trusts besides the system's roots; empty when
	// Problem is set.
	Certificates []*x509.Certificate
	// Problem says, in one sentence, why VAULT_CA_CERT cannot be used. Set: the relay does not sign with Vault (the
	// page signs in the browser, as when Vault cannot be reached); sign-in and everything else work as before.
	Problem string
}

// vaultCA reads VAULT_CA_CERT into vault.CA. Unset leaves it nil. A value that cannot be used is warned about and
// noted in its Problem: the relay then does not sign with Vault (the page signs in the browser, as when Vault
// cannot be reached), and nothing else changes. The value itself is never repeated in a warning.
func (l *loader) vaultCA(vault *Vault) {
	value := l.text(keyVaultCACert)
	if value == "" {
		return
	}
	certificates, problem := readCACertificates(value)
	if problem != "" {
		vault.CA = &VaultCA{Problem: keyVaultCACert + " " + problem}
		l.warnings = append(l.warnings, vault.CA.Problem+unusableSuffix)
		return
	}
	now := time.Now()
	for _, certificate := range certificates {
		if now.After(certificate.NotAfter) || now.Before(certificate.NotBefore) {
			l.warnings = append(l.warnings, fmt.Sprintf("%s: the certificate %q is outside its validity (%s to %s); it is loaded anyway",
				keyVaultCACert, certificate.Subject.CommonName, certificate.NotBefore.Format(time.DateOnly), certificate.NotAfter.Format(time.DateOnly)))
		}
	}
	vault.CA = &VaultCA{Certificates: certificates}
}

// readCACertificates reads the CA certificates a VAULT_CA_CERT value gives: inline PEM (literal `\n` sequences read
// as newlines), or an absolute path to a PEM file. It returns a problem, a sentence without the setting's name,
// instead when they cannot be used.
func readCACertificates(value string) ([]*x509.Certificate, string) {
	if strings.Contains(value, pemCertificateBegin) {
		return parseCACertificates([]byte(strings.ReplaceAll(value, `\n`, "\n")))
	}
	if !filepath.IsAbs(value) {
		return nil, "is neither PEM certificates nor an absolute path to a PEM file"
	}
	contents, err := readCAFile(value)
	if err != nil {
		return nil, fmt.Sprintf("names %s, which cannot be read: %v", value, err)
	}
	certificates, problem := parseCACertificates(contents)
	if problem != "" {
		return nil, "file " + value + ": " + problem
	}
	return certificates, ""
}

func readCAFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > caFileLimit {
		return nil, fmt.Errorf("not a regular file of at most %d bytes", caFileLimit)
	}
	return os.ReadFile(path)
}

// parseCACertificates reads every PEM block: each must be a certificate, of a CA, and there must be one at least.
func parseCACertificates(data []byte) ([]*x509.Certificate, string) {
	var certificates []*x509.Certificate
	rest := data
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		certificate, problem := parseCACertificate(block, len(certificates)+1)
		if problem != "" {
			return nil, problem
		}
		certificates = append(certificates, certificate)
	}
	switch {
	case len(certificates) == 0:
		return nil, "holds no PEM certificate"
	case strings.TrimSpace(string(rest)) != "":
		return nil, "has text after its last PEM certificate that is not one"
	}
	return certificates, ""
}

func parseCACertificate(block *pem.Block, position int) (*x509.Certificate, string) {
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Sprintf("holds a PEM block of type %q (number %d); only certificates belong there", block.Type, position)
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Sprintf("holds a certificate (number %d) that cannot be parsed", position)
	}
	if !certificate.BasicConstraintsValid || !certificate.IsCA {
		return nil, fmt.Sprintf("holds a certificate (number %d, %q) that is not a CA certificate", position, certificate.Subject.CommonName)
	}
	return certificate, ""
}
