package config

import (
	"net/url"
	"regexp"
	"strings"
)

// keyLocalKey is LOCAL_CA_KEY: where the local CA's key is, as <source>:<reference>.
const keyLocalKey = "LOCAL_CA_KEY"

// Where the local CA's key can be (LOCAL_CA_KEY's prefix).
const (
	// KeySourceFile: a private key file the relay reads once and holds in memory (LOCAL_CA_KEY_FILE is the same).
	KeySourceFile = "file"
	// KeySourceAWS: an asymmetric AWS KMS key, named by its ARN; the key never leaves KMS.
	KeySourceAWS = "awskms"
	// KeySourceGCP: a Google Cloud KMS key version; the key never leaves Cloud KMS.
	KeySourceGCP = "gcpkms"
	// KeySourceAzure: an Azure Key Vault (or Managed HSM) key version; the key never leaves it.
	KeySourceAzure = "azurekv"
)

var (
	// awsKeyARN is an AWS KMS key's ARN: arn:<partition>:kms:<region>:<account>:key/<id>.
	awsKeyARN = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:key/[A-Za-z0-9-]{1,128}$`)
	// gcpKeyVersion is a Cloud KMS key version's resource name, with its version.
	gcpKeyVersion = regexp.MustCompile(`^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[a-z0-9-]{1,63}/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63}/cryptoKeyVersions/[1-9][0-9]{0,9}$`)
	// azureKeyPath is /keys/<name>/<version> in a Key Vault or Managed HSM.
	azureKeyPath = regexp.MustCompile(`^/keys/[0-9A-Za-z-]{1,127}/[0-9a-f]{32}$`)
	// azureHosts are the host suffixes of Key Vault and Managed HSM in Azure's clouds.
	azureHosts = []string{".vault.azure.net", ".managedhsm.azure.net", ".vault.azure.cn", ".managedhsm.azure.cn", ".vault.usgovcloudapi.net", ".managedhsm.usgovcloudapi.net"}
)

// localKeySource reads where the CA key is: LOCAL_CA_KEY (<source>:<reference>) or LOCAL_CA_KEY_FILE, exactly one of
// them. Empty source: neither is usable (the problem is noted).
func (l *loader) localKeySource(problems *problemList) (source, reference string) {
	file, spec := l.text(keyLocalKeyFile), l.text(keyLocalKey)
	switch {
	case file != "" && spec != "":
		problems.add("%s and %s are both set: set exactly one", keyLocalKey, keyLocalKeyFile)
		return "", ""
	case file != "":
		return KeySourceFile, file
	case spec == "":
		problems.add("%s is not set (file:/path, awskms:<key ARN>, gcpkms:<key version> or azurekv:<key URL>)", keyLocalKey)
		return "", ""
	}
	source, reference, _ = strings.Cut(spec, ":")
	if problem := keyReferenceProblem(source, reference); problem != "" {
		problems.add(keyLocalKey+"=%q %s", spec, problem)
		return "", ""
	}
	return source, reference
}

// keyReferenceProblem says why reference does not name a key in source; empty when it does.
func keyReferenceProblem(source, reference string) string {
	switch source {
	case KeySourceFile:
		return ""
	case KeySourceAWS:
		if !awsKeyARN.MatchString(reference) {
			return "is not awskms:<key ARN> (arn:aws:kms:<region>:<account>:key/<key id>)"
		}
	case KeySourceGCP:
		if !gcpKeyVersion.MatchString(reference) {
			return "is not gcpkms:projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>/cryptoKeyVersions/<n>"
		}
	case KeySourceAzure:
		if !azureKeyURL(reference) {
			return "is not azurekv:https://<vault>.vault.azure.net/keys/<name>/<version>"
		}
	default:
		return "names no key source: file, awskms, gcpkms or azurekv"
	}
	return ""
}

// azureKeyURL reports whether reference is a Key Vault key version's URL.
func azureKeyURL(reference string) bool {
	parsed, err := url.Parse(reference)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Port() != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if !azureKeyPath.MatchString(parsed.Path) {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	for _, suffix := range azureHosts {
		if name, ok := strings.CutSuffix(host, suffix); ok && name != "" && !strings.Contains(name, ".") {
			return true
		}
	}
	return false
}
