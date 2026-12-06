package config

import (
	"fmt"
	"strconv"
	"strings"
)

// KeychainDriver says where the page keeps a person's keychain (docs/KEYCHAIN.md).
type KeychainDriver string

const (
	// KeychainAuto: Vault wherever Vault is configured (exactly as KeychainVault, never falling back to the browser for
	// someone Vault says no to, nor where the Vault keychain settings are invalid), the browser's own encrypted keychain
	// only where Vault is not configured at all. This is the default. Load decides it (resolvedDriver): the page is
	// never told "auto".
	KeychainAuto KeychainDriver = "auto"
	// KeychainVault: the person's own folder in Vault, or no keychain.
	KeychainVault KeychainDriver = "vault"
	// KeychainLocal: an encrypted keychain in the browser (IndexedDB), opened with a passphrase; never Vault.
	KeychainLocal KeychainDriver = "local"
	// KeychainOff: no keychain on the page.
	KeychainOff KeychainDriver = "off"
	// KeychainAWS: one secret per person in AWS Secrets Manager, reached from the page with the person's ID token
	// (KEYCHAIN_AWS_*). Only when chosen: auto never picks it.
	KeychainAWS KeychainDriver = "aws"
	// KeychainGCP: one secret per person in GCP Secret Manager, reached from the page with the person's ID token
	// through a workforce identity pool (KEYCHAIN_GCP_*). Only when chosen: auto never picks it.
	KeychainGCP KeychainDriver = "gcp"
)

// Keychain is the KEYCHAIN_DRIVER and KEYCHAIN_AUTOLOCK_MIN settings. All of it is public: the page is told.
type Keychain struct {
	// Driver is the driver the page uses: vault, local, aws, gcp or off, auto already decided (resolvedDriver).
	Driver KeychainDriver
	// AutoLockMinutes is how long an unlocked browser keychain stays open without being used.
	AutoLockMinutes int
	// AWS is where the AWS keychain is; set only with Driver KeychainAWS.
	AWS *AWSKeychain
	// GCP is where the GCP keychain is; set only with Driver KeychainGCP.
	GCP *GCPKeychain
}

const (
	keyKeychainDriver   = "KEYCHAIN_DRIVER"
	keyKeychainAutoLock = "KEYCHAIN_AUTOLOCK_MIN"
	// The auto-lock's default and bounds, in minutes: at least one, at most a working day.
	defaultAutoLock = 15
	minAutoLock     = 1
	maxAutoLock     = 480
)

// keychainDriver reads KEYCHAIN_DRIVER (auto, vault, local, aws, gcp or off; unset is auto) and KEYCHAIN_AUTOLOCK_MIN
// (1 to 480, unset is 15). A driver that is none of the six is warned about and read as off: a mistyped setting never
// puts secrets somewhere nobody chose. So is aws or gcp whose settings are incomplete or invalid (keychainAWS,
// keychainGCP). An auto-lock out of range is warned about and the default is used.
func (l *loader) keychainDriver(access Access) Keychain {
	settings := Keychain{Driver: KeychainAuto, AutoLockMinutes: defaultAutoLock}
	value := KeychainDriver(l.text(keyKeychainDriver))
	switch value {
	case "":
	case KeychainAuto, KeychainVault, KeychainLocal, KeychainOff:
		settings.Driver = value
	case KeychainAWS:
		settings.Driver, settings.AWS = KeychainAWS, l.keychainAWS(access)
		if settings.AWS == nil {
			settings.Driver = KeychainOff
		}
	case KeychainGCP:
		settings.Driver, settings.GCP = KeychainGCP, l.keychainGCP(access)
		if settings.GCP == nil {
			settings.Driver = KeychainOff
		}
	default:
		l.warnings = append(l.warnings, fmt.Sprintf("%s=%q is not auto, vault, local, aws, gcp or off; the page offers no keychain until it is fixed", keyKeychainDriver, string(value)))
		settings.Driver = KeychainOff
	}
	// Under auto, resolvedDriver says what becomes of them: ignored beside Vault, or no keychain at all.
	if value != KeychainAWS && settings.Driver != KeychainAuto {
		l.ignoredAWS()
	}
	if value != KeychainGCP && settings.Driver != KeychainAuto {
		l.ignoredGCP()
	}
	if text := l.text(keyKeychainAutoLock); text != "" {
		minutes, err := strconv.Atoi(text)
		if err != nil || minutes < minAutoLock || minutes > maxAutoLock {
			l.warnings = append(l.warnings, fmt.Sprintf("%s=%q is not a number of minutes from %d to %d; using %d", keyKeychainAutoLock, text, minAutoLock, maxAutoLock, defaultAutoLock))
		} else {
			settings.AutoLockMinutes = minutes
		}
	}
	return settings
}

// vaultMeantKeys are every VAULT_* setting the relay reads, and the Vault client's own variables (VAULT_TOKEN,
// VAULT_NAMESPACE, VAULT_CACERT) that someone pointing the relay at Vault may have set instead. Any of them set means
// Vault was meant: auto never falls back to the browser keychain then. VAULT_KEYCHAIN_MOUNT, VAULT_KEYCHAIN_PREFIX and
// VAULT_CA_CERT do not switch sign-in on (vaultKeys), so without this list a Vault deployment that lost VAULT_ADDR but
// kept them would land on the browser keychain.
var vaultMeantKeys = append(append([]string{}, vaultKeys...), keyKeychainMount, keyKeychainPrefix, keyVaultCACert, "VAULT_TOKEN", "VAULT_NAMESPACE", "VAULT_CACERT")

// cloudMeantKeys are the cloud keychains' settings. auto never chooses a cloud keychain, so with any of them set it
// gives no keychain rather than the browser's: whoever set them meant keychains to be kept in the cloud, not in browsers.
var cloudMeantKeys = append(append([]string{}, awsKeys...), gcpKeys...)

// resolvedDriver decides "auto" here, where it is known whether Vault is configured, and turns "vault" without a
// usable Vault keychain into "off", so the page is told what it uses and never has to guess from settings it may not
// receive. The browser keychain is chosen by auto only where nothing of Vault is configured: any of vaultMeantKeys, or
// CERT_ISSUER=vault, means Vault's keychain or none (an invalid one was already warned about). Broken sign-in settings
// give none either, and so does any of cloudMeantKeys set (auto never picks a cloud keychain). An explicit "local", "aws", "gcp" or "off" is kept as written: aws and gcp are never chosen by
// auto, and one whose settings are not usable was already turned off by keychainDriver.
//
// It must agree with the relay's own decision for a relay built without these settings (httpapi Access.autoKeychain)
// for every access shape both can see: Vault with valid keychain paths is vault, broken sign-in is off, Vault without
// valid keychain paths is off, nothing of Vault is local.
func (l *loader) resolvedDriver(driver KeychainDriver, access Access) KeychainDriver {
	if driver != KeychainAuto && driver != KeychainVault {
		return driver
	}
	if decided, ok := l.vaultDecision(driver, access); ok {
		if driver == KeychainAuto {
			// Vault's keychain or none, for Vault's reasons: the cloud settings switch nothing.
			l.ignoredAWS()
			l.ignoredGCP()
		}
		return decided
	}
	if set := l.setKeys(cloudMeantKeys); len(set) > 0 {
		l.warnings = append(l.warnings, fmt.Sprintf("%s %s set but %s is auto, which never chooses a cloud keychain; the page offers no keychain until %s names it (aws or gcp) or the setting is removed", strings.Join(set, ", "), isOrAre(set), keyKeychainDriver, keyKeychainDriver))
		return KeychainOff
	}
	return KeychainLocal
}

// vaultDecision is what Vault's configuration decides for auto or vault (false when nothing of Vault is configured):
// Vault's keychain, or none.
func (l *loader) vaultDecision(driver KeychainDriver, access Access) (KeychainDriver, bool) {
	vault := access.Vault
	switch {
	case access.Mode == AccessBroken:
		// CERT_ISSUER=vault without Vault always lands here: the sign-in settings are broken then.
		return KeychainOff, true
	case vault != nil && vault.KeychainMount != "" && vault.KeychainPrefix != "":
		return KeychainVault, true
	case driver == KeychainVault || vault != nil:
		return KeychainOff, true
	}
	if set := l.setKeys(vaultMeantKeys); len(set) > 0 {
		l.warnings = append(l.warnings, fmt.Sprintf("%s %s set but Vault is not (VAULT_ADDR); the page offers no keychain until Vault is configured or the setting is removed (KEYCHAIN_DRIVER=local keeps keychains in browsers instead, for example where the platform sets VAULT_TOKEN)", strings.Join(set, ", "), isOrAre(set)))
		return KeychainOff, true
	}
	return "", false
}

// isOrAre is the verb for a list of settings.
func isOrAre(set []string) string {
	if len(set) > 1 {
		return "are"
	}
	return "is"
}

// setKeys are those of keys that are set, in order.
func (l *loader) setKeys(keys []string) []string {
	var set []string
	for _, key := range keys {
		if l.text(key) != "" {
			set = append(set, key)
		}
	}
	return set
}
