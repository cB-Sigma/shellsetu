// Package policy holds what both the configuration and the local CA must agree on about a certificate's contents:
// which names may be principals, and which extensions may be granted. It imports nothing of this module.
package policy

import (
	"regexp"
	"strings"
)

// The certificate extensions the local CA can grant.
const (
	ExtensionPTY            = "permit-pty"
	ExtensionX11            = "permit-X11-forwarding"
	ExtensionAgent          = "permit-agent-forwarding"
	ExtensionPortForwarding = "permit-port-forwarding"
	ExtensionUserRC         = "permit-user-rc"
)

// Extensions are every extension the local CA can be configured to grant; only ExtensionPTY is granted by default.
var Extensions = []string{ExtensionPTY, ExtensionX11, ExtensionAgent, ExtensionPortForwarding, ExtensionUserRC}

// principalName is a user name as servers know them (letters, digits, "_", ".", "-" and "@"), not starting with "-",
// "." or "@", at most 64 characters: nothing a shell, a comma-separated principals list or an sshd pattern would read
// as more than one name.
var principalName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$`)

// ValidPrincipal reports whether name may be a principal in a certificate from the local CA.
func ValidPrincipal(name string) bool { return principalName.MatchString(name) }

// DeniedUsers are the account names a person's own sign-in name never becomes, whatever the domain: system and
// administrative accounts that exist on most servers. LOCAL_CA_USER_DENY adds to them and cannot take any away. A
// fixed principal (LOCAL_CA_PRINCIPALS) is not checked against them: it is granted on purpose. The relay cannot know
// which accounts are below uid 1000 on a server, so this is a list of names: system and service accounts, and the
// default users of cloud and distribution images, which usually have passwordless sudo.
var DeniedUsers = []string{
	"root", "toor", "daemon", "bin", "sys", "sync", "adm", "nobody", "nfsnobody", "sshd", "admin", "operator",
	"games", "halt", "shutdown", "lp", "news", "uucp", "man", "mail", "ftp", "www-data", "git", "postgres", "mysql",
	"systemd-network", "systemd-resolve", "messagebus", "polkitd", "chrony",
	"ubuntu", "ec2-user", "centos", "debian", "azureuser", "opc", "cloud-user", "fedora", "core", "rocky", "almalinux",
	"vagrant", "pi", "alpine", "arch",
}

// Denied reports whether name, in any letter case, is one of DeniedUsers or of extra. Any case: "Root" is refused as
// "root" is, so that no spelling of a denied name gets through to a server whose accounts are matched without case.
func Denied(name string, extra []string) bool {
	lower := strings.ToLower(name)
	for _, list := range [][]string{DeniedUsers, extra} {
		for _, denied := range list {
			if strings.ToLower(denied) == lower {
				return true
			}
		}
	}
	return false
}
