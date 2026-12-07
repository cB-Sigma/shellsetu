// Package vaultssh holds the test of setup.sh: it runs the script against a Vault (or OpenBao) dev server and has
// certificates signed through the relay's own Vault driver (internal/certs), with tokens from the development
// issuer (internal/devauth). It skips when neither vault nor bao is on PATH, so CI without one passes:
//
//	PATH=/path/to/vault-dir:$PATH go test -count=1 -v ./scripts/vaultssh/
//
// VAULTSSH_TEST_CLI names the binary instead of PATH (e.g. /usr/local/bin/bao).
package vaultssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/devauth"
)

// devServer is a Vault or OpenBao dev server on a free loopback port, stopped when the test ends.
type devServer struct {
	cli, addr, token string
	env              []string
	// lastErr is the standard error of the last setup.sh run: its log and its refusals.
	lastErr string
}

func findCLI(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("setup.sh is a POSIX sh script")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on PATH")
	}
	if cli := os.Getenv("VAULTSSH_TEST_CLI"); cli != "" {
		return cli
	}
	for _, name := range []string{"vault", "bao"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skip("neither vault nor bao is on PATH (set VAULTSSH_TEST_CLI or add one to PATH to run this test)")
	return ""
}

func freePort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

func startDev(t *testing.T, cli string) *devServer {
	t.Helper()
	home := t.TempDir() // the CLI's token helper writes ~/.vault-token: keep it out of the real home
	address := freePort(t)
	token := "root-" + strings.ReplaceAll(t.Name(), "/", "-")
	server := &devServer{cli: cli, addr: "http://" + address, token: token}
	server.env = append(os.Environ(), "HOME="+home, "VAULT_ADDR="+server.addr, "VAULT_TOKEN="+token,
		"BAO_ADDR="+server.addr, "BAO_TOKEN="+token, "VAULT_JWT_ROLE=", "VAULT_JWT_MOUNT=", "VAULT_SSH_MOUNT=",
		"OIDC_ISSUER=", "OIDC_AUDIENCE=", "OIDC_CLIENT_ID=", "VAULT_CLI=")
	var log bytes.Buffer
	cmd := exec.Command(cli, "server", "-dev", "-dev-listen-address="+address, "-dev-root-token-id="+token)
	cmd.Env = server.env
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %s: %v", cli, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("dev server log:\n%s", log.String())
		}
	})
	deadline := time.Now().Add(20 * time.Second)
	for {
		response, err := http.Get(server.addr + "/v1/sys/health")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return server
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the dev server did not come up: %v\n%s", err, log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// setup runs setup.sh with args and returns its standard output; standard error goes to the test log.
func (s *devServer) setup(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"setup.sh", "--cli", s.cli}, args...)...)
	cmd.Env = s.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	t.Logf("setup.sh %s\n%s", strings.Join(args, " "), stderr.String())
	s.lastErr = stderr.String()
	if strings.Contains(stdout.String()+stderr.String(), s.token) {
		t.Errorf("setup.sh printed the operator's token")
	}
	return stdout.String(), err
}

// jsonFile writes a request body for "vault write PATH @file".
func jsonFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "body.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// as is the same server used with another token.
func (s *devServer) as(token string) *devServer {
	other := *s
	other.env = append(append([]string{}, s.env...), "VAULT_TOKEN="+token, "BAO_TOKEN="+token)
	return &other
}

// vault runs the vault command line as the operator.
func (s *devServer) vault(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(s.cli, args...)
	cmd.Env = s.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", s.cli, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSetupGivesEachPersonTheirOwnPrincipal(t *testing.T) {
	vault := startDev(t, findCLI(t))
	issuer := newIssuer(t)

	args := adoptKeychainRole(t, vault, issuer)
	first, err := vault.setup(t, args...)
	if err != nil {
		t.Fatalf("setup.sh: %v\n%s", err, first)
	}
	caKey := checkSetupOutput(t, vault, first)

	// Run twice: the same CA key, the same answer, the keychain's policy still on the role.
	second, err := vault.setup(t, args...)
	if err != nil || second != first {
		t.Fatalf("a second run differs (%v):\n%s\nfirst:\n%s", err, second, first)
	}
	checkAdoptedRole(t, vault)

	check := newSigningCheck(t, vault, issuer, caKey)
	t.Run("each person gets only their own name", check.eachPersonOwnName)
	t.Run("asking for someone else's name is refused", check.othersNamesRefused)
	t.Run("a token without the claim is refused at the login", check.missingClaimRefused)
	t.Run("a token for another audience is refused", check.otherAudienceRefused)
	t.Run("a token from another issuer's key is refused", check.otherKeyRefused)
	t.Run("the group role adds its principal for members only", check.groupRoleForMembersOnly)
	t.Run("a comma in the claim becomes two principals: the claim must be one people cannot edit", check.commaSplitsTheClaim)
	if strings.Contains(check.log.String(), "could not be revoked") {
		t.Errorf("a Vault token was left alive:\n%s", check.log.String())
	}
}

// newIssuer is the development OIDC issuer, served on a loopback port until the test ends.
func newIssuer(t *testing.T) *devauth.Issuer {
	t.Helper()
	issuer, err := devauth.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(issuer.Handler())
	t.Cleanup(web.Close)
	issuer.URL = web.URL
	return issuer
}

// adoptKeychainRole writes a role as scripts/vaultkeychain leaves it, checks that setup.sh takes it over only with
// --adopt-existing and keeps its policy only with --keep-policies, and returns the arguments that do both.
func adoptKeychainRole(t *testing.T, vault *devServer, issuer *devauth.Issuer) []string {
	t.Helper()
	// An existing role, as scripts/vaultkeychain leaves it: its keychain policy and its user_claim must survive.
	vault.vault(t, "auth", "enable", "jwt")
	vault.vault(t, "write", "auth/jwt/config", "oidc_discovery_url="+issuer.URL, "bound_issuer="+issuer.URL)
	// Its other claim mapping is kept; a field that widens its tokens (token_num_uses, token_period) is reset.
	vault.vault(t, "write", "auth/jwt/role/shellsetu", "role_type=jwt", "user_claim=sub", "bound_audiences=x",
		"token_policies=shellsetu-keychain", "claim_mappings=name=display_name", "token_num_uses=7", "token_period=1h")

	args := []string{"--issuer", issuer.URL, "--audience", issuer.ClientID, "--group", "deployers", "--group-principals", "deploy"}
	if out, err := vault.setup(t, args...); err == nil || !strings.Contains(out+vault.lastErr, "--adopt-existing") {
		t.Fatalf("a role this script did not write was taken over without --adopt-existing (%v)", err)
	}
	args = append(args, "--adopt-existing")
	// The keychain's policy stays only when it is named: an adopted role keeps no policy nobody asked for.
	if _, err := vault.setup(t, args...); err == nil || !strings.Contains(vault.lastErr, "--keep-policies") {
		t.Fatalf("a role's other policy was kept without --keep-policies (%v)", err)
	}
	return append(args, "--keep-policies", "shellsetu-keychain")
}

// checkSetupOutput checks the settings setup.sh printed and returns the CA key.
func checkSetupOutput(t *testing.T, vault *devServer, first string) string {
	t.Helper()
	for _, want := range []string{"VAULT_JWT_ROLE=shellsetu\n", "VAULT_SSH_SIGN_PATH=ssh/sign/shellsetu\n",
		"scripts/server-setup/setup.sh --vault " + vault.addr, "VAULT_SSH_SIGN_PATH=ssh/sign/shellsetu-deployers"} {
		if !strings.Contains(first, want) {
			t.Errorf("setup.sh's output lacks %q:\n%s", want, first)
		}
	}
	caKey := vault.vault(t, "read", "-field=public_key", "ssh/config/ca")
	if !strings.Contains(first, caKey) {
		t.Errorf("setup.sh did not print the CA key %q", caKey)
	}
	return caKey
}

// checkAdoptedRole checks what the adopted role kept and what was reset.
func checkAdoptedRole(t *testing.T, vault *devServer) {
	t.Helper()
	if policies := vault.vault(t, "read", "-field=token_policies", "auth/jwt/role/shellsetu"); policies != "[shellsetu shellsetu-keychain]" {
		t.Errorf("the role's policies are %s, want the keychain's kept", policies)
	}
	if mappings := vault.vault(t, "read", "-field=claim_mappings", "auth/jwt/role/shellsetu"); mappings != "map[name:display_name preferred_username:ssh_user]" {
		t.Errorf("the role's claim_mappings are %s, want the old one kept beside ours", mappings)
	}
	for field, want := range map[string]string{"token_num_uses": "0", "token_period": "0", "token_no_default_policy": "false", "bound_subject": ""} {
		if got := vault.vault(t, "read", "-field="+field, "auth/jwt/role/shellsetu"); got != want {
			t.Errorf("the role's %s is %q, want %q", field, got, want)
		}
	}
}

// signingCheck signs through the relay's own Vault driver, with tokens from the development issuer.
type signingCheck struct {
	vault  *devServer
	issuer *devauth.Issuer
	ca     ssh.PublicKey
	// log is the driver's log, to see that every Vault token was revoked.
	log      *bytes.Buffer
	ada, bob string
	base     *certs.Vault
}

func newSigningCheck(t *testing.T, vault *devServer, issuer *devauth.Issuer, caKey string) *signingCheck {
	t.Helper()
	caPublic, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caKey))
	if err != nil {
		t.Fatal(err)
	}
	check := &signingCheck{vault: vault, issuer: issuer, ca: caPublic, log: &bytes.Buffer{}}
	check.ada, check.bob = check.token("ada", nil), check.token("bob", nil)
	check.base = check.driver("shellsetu", "")
	return check
}

func (c *signingCheck) driver(role, principals string) *certs.Vault {
	return certs.NewVault(certs.VaultOptions{
		Addr: c.vault.addr, JWTMount: "jwt", JWTRole: role, SignPath: "ssh/sign/" + role, Principals: principals,
		Logger: slog.New(slog.NewTextHandler(c.log, nil)),
	})
}

func (c *signingCheck) token(user string, edit func(map[string]any)) string {
	claims := c.issuer.Claims(user, c.issuer.ClientID, 5*time.Minute)
	if edit != nil {
		edit(claims)
	}
	return c.issuer.Sign(claims)
}

func (c *signingCheck) sign(t *testing.T, issuer *certs.Vault, idToken string) ([]string, error) {
	t.Helper()
	certificate, err := issuer.Sign(context.Background(), certs.Request{IDToken: idToken, PublicKey: newKey(t)})
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(certificate.SignatureKey.Marshal(), c.ca.Marshal()) {
		t.Errorf("signed by another CA")
	}
	if lifetime := time.Duration(certificate.ValidBefore-certificate.ValidAfter) * time.Second; lifetime > 31*time.Minute {
		t.Errorf("valid for %s, want the role's 30m", lifetime)
	}
	return certificate.ValidPrincipals, nil
}

func wantRefused(t *testing.T, err error, why string) {
	t.Helper()
	var refusal *certs.Refused
	if !errors.As(err, &refusal) {
		t.Fatalf("want a refusal (%s), got %v", why, err)
	}
	t.Logf("refused as expected (%s): %s", why, refusal.Reason)
}

func (c *signingCheck) eachPersonOwnName(t *testing.T) {
	for user, idToken := range map[string]string{"ada": c.ada, "bob": c.bob} {
		principals, err := c.sign(t, c.base, idToken)
		if err != nil || !slices.Equal(principals, []string{user}) {
			t.Errorf("%s: principals %v, %v; want only %s", user, principals, err, user)
		}
	}
}

func (c *signingCheck) othersNamesRefused(t *testing.T) {
	for _, asked := range []string{"bob", "ada,bob", "root", "deploy"} {
		_, err := c.sign(t, c.driver("shellsetu", asked), c.ada)
		wantRefused(t, err, "ada asking for "+asked)
	}
	principals, err := c.sign(t, c.driver("shellsetu", "ada"), c.ada)
	if err != nil || !slices.Equal(principals, []string{"ada"}) {
		t.Errorf("ada asking for ada: %v, %v", principals, err)
	}
}

func (c *signingCheck) missingClaimRefused(t *testing.T) {
	_, err := c.sign(t, c.base, c.token("carol", func(claims map[string]any) { delete(claims, "preferred_username") }))
	wantRefused(t, err, "no preferred_username")
}

func (c *signingCheck) otherAudienceRefused(t *testing.T) {
	_, err := c.sign(t, c.base, c.issuer.Sign(c.issuer.Claims("ada", "someone-else", 5*time.Minute)))
	wantRefused(t, err, "wrong audience")
}

func (c *signingCheck) otherKeyRefused(t *testing.T) {
	other, _ := devauth.NewIssuer()
	other.URL = c.issuer.URL
	_, err := c.sign(t, c.base, other.Sign(other.Claims("ada", c.issuer.ClientID, 5*time.Minute)))
	wantRefused(t, err, "unknown signing key")
}

func (c *signingCheck) groupRoleForMembersOnly(t *testing.T) {
	group := c.driver("shellsetu-deployers", "")
	member := c.token("ada", func(claims map[string]any) { claims["groups"] = []string{"staff", "deployers"} })
	principals, err := c.sign(t, group, member)
	if err != nil || !slices.Equal(principals, []string{"ada", "deploy"}) {
		t.Errorf("member: %v, %v; want ada and deploy", principals, err)
	}
	other := c.token("bob", func(claims map[string]any) { claims["groups"] = []string{"staff"} })
	_, err = c.sign(t, group, other)
	wantRefused(t, err, "bob is not in deployers")
	_, err = c.sign(t, group, c.bob)
	wantRefused(t, err, "bob has no groups claim")
	// The base role ignores groups: a member still gets only their own name there.
	principals, err = c.sign(t, c.base, member)
	if err != nil || !slices.Equal(principals, []string{"ada"}) {
		t.Errorf("member on the base role: %v, %v", principals, err)
	}
}

func (c *signingCheck) commaSplitsTheClaim(t *testing.T) {
	// This is Vault's behaviour, not something setup.sh can prevent: it is why README.md insists on an
	// administrator-controlled claim and on sshd keeping system accounts out.
	principals, err := c.sign(t, c.base, c.token("mallory,root", nil))
	if err != nil || !slices.Equal(principals, []string{"mallory", "root"}) {
		t.Errorf("the name %q gave %v, %v; want [mallory root] (if this Vault no longer splits it, update README.md)", "mallory,root", principals, err)
	}
}

func TestSetupEmailNeedsTheDomain(t *testing.T) {
	cli := findCLI(t)
	vault := startDev(t, cli)
	issuer, _ := devauth.NewIssuer()
	web := httptest.NewServer(issuer.Handler())
	t.Cleanup(web.Close)
	issuer.URL = web.URL

	if out, err := vault.setup(t, "--issuer", issuer.URL, "--audience", issuer.ClientID, "--claim", "email"); err == nil {
		t.Fatalf("--claim email without --email-domain was accepted:\n%s", out)
	}
	out, err := vault.setup(t, "--issuer", issuer.URL, "--audience", issuer.ClientID, "--claim", "email", "--email-domain", "example.com")
	if err != nil {
		t.Fatalf("setup.sh: %v\n%s", err, out)
	}
	if !strings.Contains(out, "--principals-dir") {
		t.Errorf("the email setup does not explain the principals file:\n%s", out)
	}
	driver := certs.NewVault(certs.VaultOptions{Addr: vault.addr, JWTMount: "jwt", JWTRole: "shellsetu", SignPath: "ssh/sign/shellsetu"})
	email := func(address string) string {
		claims := issuer.Claims("ada", issuer.ClientID, 5*time.Minute)
		claims["email"] = address
		return issuer.Sign(claims)
	}
	certificate, err := driver.Sign(context.Background(), certs.Request{IDToken: email("ada@example.com"), PublicKey: newKey(t)})
	if err != nil || !slices.Equal(certificate.ValidPrincipals, []string{"ada@example.com"}) {
		t.Fatalf("ada@example.com: %v", err)
	}
	for _, address := range []string{"ada@evil.example", "ada@sub.example.com", "ada@example.com.evil"} {
		_, err := driver.Sign(context.Background(), certs.Request{IDToken: email(address), PublicKey: newKey(t)})
		var refusal *certs.Refused
		if !errors.As(err, &refusal) {
			t.Errorf("%s: want a refusal, got %v", address, err)
		}
	}
}

func TestSetupTakesOverNothingItDidNotMake(t *testing.T) {
	vault := startDev(t, findCLI(t))
	issuer := newIssuer(t)
	base := []string{"--issuer", issuer.URL, "--audience", issuer.ClientID}

	writeCIMount(t, vault)
	before := jwtConfig(t, vault)
	checkWriteOnlyTokenStops(t, vault, base, before)
	checkForeignConfigRefused(t, vault, base, before)
	checkReplaceConfigNamesRoles(t, vault, issuer, base)
	checkConfigFieldsKept(t, vault, issuer, base)
	checkSharedMountRefused(t, vault, base)
	checkKeychainPolicyKept(t, vault, base)
}

// writeCIMount sets the JWT mount up for a CI system: its keys, its default role, its issuer, and two roles.
func writeCIMount(t *testing.T, vault *devServer) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pemFile := filepath.Join(t.TempDir(), "ci.pem")
	if err := os.WriteFile(pemFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	vault.vault(t, "auth", "enable", "jwt")
	vault.vault(t, "write", "auth/jwt/config", "jwt_validation_pubkeys=@"+pemFile, "default_role=ci", "bound_issuer=https://gitlab.example")
	for _, name := range []string{"ci", "build"} {
		vault.vault(t, "write", "auth/jwt/role/"+name, "@"+jsonFile(t, `{"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["gitlab"], "bound_claims": {"project_id": "42"}}`))
	}
}

// jwtConfig is the fields of auth/jwt/config that tell whether it was changed.
func jwtConfig(t *testing.T, vault *devServer) string {
	t.Helper()
	var all []string
	for _, field := range []string{"jwt_validation_pubkeys", "default_role", "bound_issuer", "oidc_discovery_url"} {
		all = append(all, vault.vault(t, "read", "-field="+field, "auth/jwt/config"))
	}
	return strings.Join(all, "\n")
}

// checkWriteOnlyTokenStops: a token that may write the configuration but not read it must stop, not take "cannot
// read" for "empty".
func checkWriteOnlyTokenStops(t *testing.T, vault *devServer, base []string, before string) {
	t.Helper()
	writeOnly := filepath.Join(t.TempDir(), "write-only.hcl")
	if err := os.WriteFile(writeOnly, []byte(`path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
path "auth/jwt/config" { capabilities = ["update"] }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	vault.vault(t, "policy", "write", "write-only-config", writeOnly)
	limited := vault.vault(t, "token", "create", "-policy=write-only-config", "-field=token")
	restricted := vault.as(limited)
	if _, err := restricted.setup(t, base...); err == nil || !strings.Contains(restricted.lastErr, "cannot read auth/jwt/config") {
		t.Errorf("a token that cannot read auth/jwt/config went on (%v)", err)
	}
	if jwtConfig(t, vault) != before {
		t.Fatal("a token that cannot read the JWT configuration overwrote it")
	}
}

func checkForeignConfigRefused(t *testing.T, vault *devServer, base []string, before string) {
	t.Helper()
	for _, extra := range [][]string{{"--dry-run"}, nil} {
		if _, err := vault.setup(t, append(base, extra...)...); err == nil || !strings.Contains(vault.lastErr, "--replace-config") {
			t.Errorf("%v: a CI system's JWT configuration was not refused (%v)", extra, err)
		}
	}
	if jwtConfig(t, vault) != before {
		t.Fatal("the refused run changed the JWT configuration")
	}
}

func checkReplaceConfigNamesRoles(t *testing.T, vault *devServer, issuer *devauth.Issuer, base []string) {
	t.Helper()
	// The CI system's role would trust the new issuer: it must be named.
	if _, err := vault.setup(t, append(base, "--replace-config")...); err == nil || !strings.Contains(vault.lastErr, "--replace-config-roles build,ci") {
		t.Fatalf("--replace-config went on without naming the mount's other role (%v)", err)
	}
	if _, err := vault.setup(t, append(base, "--replace-config", "--replace-config-roles", "ci")...); err == nil {
		t.Fatal("--replace-config went on with only one of the mount's two other roles named")
	}
	// Any order will do.
	if _, err := vault.setup(t, append(base, "--replace-config", "--replace-config-roles", "ci,build")...); err != nil {
		t.Fatalf("--replace-config: %v", err)
	}
	if got := vault.vault(t, "read", "-field=oidc_discovery_url", "auth/jwt/config"); got != issuer.URL {
		t.Errorf("after --replace-config the discovery URL is %q", got)
	}
}

// checkConfigFieldsKept: on a mount of ShellSetu's issuer, a field the script does not own is kept.
func checkConfigFieldsKept(t *testing.T, vault *devServer, issuer *devauth.Issuer, base []string) {
	t.Helper()
	vault.vault(t, "auth", "enable", "-path=jwt2", "jwt")
	vault.vault(t, "write", "auth/jwt2/config", "oidc_discovery_url="+issuer.URL, "default_role=kept", "jwt_supported_algs=RS256")
	if _, err := vault.setup(t, append(base, "--jwt-mount", "jwt2", "--ssh-mount", "ssh2", "--role", "other")...); err != nil {
		t.Fatalf("setup.sh on jwt2: %v", err)
	}
	for field, want := range map[string]string{"default_role": "kept", "jwt_supported_algs": "[RS256]", "bound_issuer": issuer.URL} {
		if got := vault.vault(t, "read", "-field="+field, "auth/jwt2/config"); got != want {
			t.Errorf("auth/jwt2/config %s is %q, want %q", field, got, want)
		}
	}
}

// checkSharedMountRefused: another role on the SSH mount would get its certificates from the CA servers trust.
func checkSharedMountRefused(t *testing.T, vault *devServer, base []string) {
	t.Helper()
	vault.vault(t, "write", "ssh/roles/admins", "key_type=ca", "allow_user_certificates=true", "allowed_users=*")
	if _, err := vault.setup(t, base...); err == nil || !strings.Contains(vault.lastErr, "--shared-mount") {
		t.Errorf("an SSH mount with another role was not refused (%v)", err)
	}
	if _, err := vault.setup(t, append(base, "--shared-mount")...); err != nil {
		t.Errorf("--shared-mount: %v", err)
	}
}

// checkKeychainPolicyKept: --group keychain would write the keychain's own policy (scripts/vaultkeychain's
// shellsetu-keychain).
func checkKeychainPolicyKept(t *testing.T, vault *devServer, base []string) {
	t.Helper()
	keychain := filepath.Join(t.TempDir(), "keychain.hcl")
	if err := os.WriteFile(keychain, []byte(`path "secret/data/shellsetu/*" { capabilities = ["read"] }`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vault.vault(t, "policy", "write", "shellsetu-keychain", keychain)
	if _, err := vault.setup(t, append(base, "--shared-mount", "--group", "keychain", "--group-principals", "deploy")...); err == nil ||
		!strings.Contains(vault.lastErr, "policy shellsetu-keychain exists") {
		t.Errorf("--group keychain overwrote the keychain's policy (%v)", err)
	}
}

func TestSetupAdoptGrantsNoForeignPolicy(t *testing.T) {
	cli := findCLI(t)
	vault := startDev(t, cli)
	issuer, _ := devauth.NewIssuer()
	web := httptest.NewServer(issuer.Handler())
	t.Cleanup(web.Close)
	issuer.URL = web.URL
	base := []string{"--issuer", issuer.URL, "--audience", issuer.ClientID}

	// The review's case: a role named like ShellSetu's, for Vault administrators only, with an admin policy.
	admins := filepath.Join(t.TempDir(), "admins.hcl")
	if err := os.WriteFile(admins, []byte(`path "sys/*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vault.vault(t, "policy", "write", "vault-admins", admins)
	vault.vault(t, "auth", "enable", "jwt")
	vault.vault(t, "write", "auth/jwt/config", "oidc_discovery_url="+issuer.URL, "bound_issuer="+issuer.URL)
	vault.vault(t, "write", "auth/jwt/role/shellsetu", "@"+jsonFile(t, `{"role_type": "jwt", "user_claim": "sub", "bound_audiences": ["`+
		issuer.ClientID+`"], "bound_claims": {"groups": ["vault-admins"]}, "token_policies": ["vault-admins"]}`))
	role := func() string {
		return vault.vault(t, "read", "-field=token_policies", "auth/jwt/role/shellsetu") + " " +
			vault.vault(t, "read", "-field=bound_claims", "auth/jwt/role/shellsetu")
	}
	before := role()
	if _, err := vault.setup(t, append(base, "--adopt-existing")...); err == nil ||
		!strings.Contains(vault.lastErr, "also grants: vault-admins") || !strings.Contains(vault.lastErr, "token_policies [vault-admins]") {
		t.Fatalf("adopting a role kept its admin policy for everyone (%v)", err)
	}
	if role() != before {
		t.Fatalf("the refused run changed the role: %s", role())
	}
	// Bob, who is no Vault administrator, still cannot log in with it.
	bob := issuer.Claims("bob", issuer.ClientID, 5*time.Minute)
	bob["groups"] = []string{"staff"}
	login := exec.Command(cli, "write", "-field=token_policies", "auth/jwt/login", "role=shellsetu", "jwt="+issuer.Sign(bob))
	login.Env = vault.env
	if out, err := login.CombinedOutput(); err == nil {
		t.Fatalf("bob logged in with policies %s", out)
	}

	// The same for a role this script wrote, given an extra policy later.
	vault.vault(t, "auth", "enable", "-path=jwt2", "jwt")
	other := append(base, "--jwt-mount", "jwt2", "--ssh-mount", "ssh2")
	if _, err := vault.setup(t, other...); err != nil {
		t.Fatalf("setup.sh on jwt2: %v", err)
	}
	vault.vault(t, "write", "auth/jwt2/role/shellsetu", "role_type=jwt", "token_policies=shellsetu,vault-admins")
	if _, err := vault.setup(t, other...); err == nil || !strings.Contains(vault.lastErr, "also grants: vault-admins") {
		t.Errorf("an extra policy on the script's own role was kept (%v)", err)
	}
}

func TestSetupSourceAddress(t *testing.T) {
	cli := findCLI(t)
	vault := startDev(t, cli)
	issuer := newIssuer(t)
	base := []string{"--issuer", issuer.URL, "--audience", issuer.ClientID}

	if _, err := vault.setup(t, append(base, "--source-address", "127.0.0.1/32")...); err != nil {
		t.Fatalf("setup.sh: %v", err)
	}
	// Each certificate gets the role's own name here: root, so that the real sshd below can log in as an account
	// that exists on every machine (this sshd has no deny block; scripts/server-setup would add one).
	idToken := issuer.Sign(issuer.Claims("root", issuer.ClientID, 5*time.Minute))
	certificate, private := signBoundCertificate(t, vault, idToken)
	checkCriticalOptionsLocked(t, cli, vault, idToken, certificate.Key)
	checkSourceAddressReruns(t, vault, base)
	checkSourceAddressLogin(t, vault, certificate, private)

	if _, err := vault.setup(t, append(base, "--clear-source-address")...); err != nil {
		t.Fatalf("--clear-source-address: %v", err)
	}
	if got := criticalOptions(t, vault); got != "map[]" {
		t.Errorf("after --clear-source-address the role has %s", got)
	}
}

// signBoundCertificate has the relay's driver sign a new key and checks that the certificate carries exactly the
// source-address option; it returns the certificate and the key's private half.
func signBoundCertificate(t *testing.T, vault *devServer, idToken string) (*ssh.Certificate, ed25519.PrivateKey) {
	t.Helper()
	driver := certs.NewVault(certs.VaultOptions{Addr: vault.addr, JWTMount: "jwt", JWTRole: "shellsetu", SignPath: "ssh/sign/shellsetu"})
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, _ := ssh.NewPublicKey(public)
	certificate, err := driver.Sign(context.Background(), certs.Request{IDToken: idToken, PublicKey: sshPublic})
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	if got := certificate.CriticalOptions["source-address"]; got != "127.0.0.1/32" || len(certificate.CriticalOptions) != 1 {
		t.Fatalf("critical options %v, want only source-address 127.0.0.1/32", certificate.CriticalOptions)
	}
	return certificate, private
}

// checkCriticalOptionsLocked: a person who signs with Vault directly cannot drop or widen source-address: the policy
// denies critical_options, whatever they hold, and the role allows only an option sshd refuses.
func checkCriticalOptionsLocked(t *testing.T, cli string, vault *devServer, idToken string, key ssh.PublicKey) {
	t.Helper()
	login := exec.Command(cli, "write", "-field=token", "auth/jwt/login", "role=shellsetu", "jwt="+idToken)
	login.Env = vault.env
	personToken, err := login.Output()
	if err != nil {
		t.Fatal(err)
	}
	keyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	for _, options := range []string{`{}`, `{"source-address": "0.0.0.0/0"}`, `{"force-command": "/bin/true"}`} {
		body := jsonFile(t, `{"public_key": "`+keyLine+`", "critical_options": `+options+`}`)
		request := exec.Command(cli, "write", "ssh/sign/shellsetu", "@"+body)
		request.Env = vault.as(strings.TrimSpace(string(personToken))).env
		out, err := request.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "permission denied") {
			t.Errorf("critical_options %s: want permission denied, got %v\n%s", options, err, out)
		}
	}
	// Even a token the policy does not cover (the operator's) cannot widen it on this role.
	widen := exec.Command(cli, "write", "ssh/sign/shellsetu", "@"+jsonFile(t, `{"public_key": "`+keyLine+`", "critical_options": {"source-address": "0.0.0.0/0"}}`))
	widen.Env = vault.env
	if out, err := widen.CombinedOutput(); err == nil || !strings.Contains(string(out), "not on allowed list") {
		t.Errorf("the role let a request widen source-address: %v\n%s", err, out)
	}
}

func criticalOptions(t *testing.T, vault *devServer) string {
	t.Helper()
	return vault.vault(t, "read", "-field=default_critical_options", "ssh/roles/shellsetu")
}

// checkSourceAddressReruns: kept with the flag, refused without it.
func checkSourceAddressReruns(t *testing.T, vault *devServer, base []string) {
	t.Helper()
	if _, err := vault.setup(t, append(base, "--source-address", "127.0.0.1/32")...); err != nil {
		t.Fatalf("a second run: %v", err)
	}
	if _, err := vault.setup(t, base...); err == nil || !strings.Contains(vault.lastErr, "--clear-source-address") {
		t.Errorf("a run without --source-address was not refused (%v)", err)
	}
	if got := criticalOptions(t, vault); got != "map[source-address:127.0.0.1/32]" {
		t.Errorf("the refused run changed the role: %s", got)
	}
}

// checkSourceAddressLogin: with a real sshd that trusts the CA, the certificate logs in from 127.0.0.1 and is refused
// from 127.0.0.2.
func checkSourceAddressLogin(t *testing.T, vault *devServer, certificate *ssh.Certificate, private ed25519.PrivateKey) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(certificate, signer)
	if err != nil {
		t.Fatal(err)
	}
	ca := vault.vault(t, "read", "-field=public_key", "ssh/config/ca")
	if err := loginFrom(t, ca, certSigner, "127.0.0.1"); errors.Is(err, errNoSSHD) {
		t.Log(err)
	} else if err != nil {
		t.Errorf("from 127.0.0.1 (allowed): %v", err)
	} else if err := loginFrom(t, ca, certSigner, "127.0.0.2"); err == nil {
		t.Error("from 127.0.0.2 (not allowed): logged in")
	}
}

var errNoSSHD = errors.New("a real sshd login needs root and sshd")

// loginFrom starts an sshd that trusts ca and logs in as root from the local address from.
func loginFrom(t *testing.T, ca string, signer ssh.Signer, from string) error {
	t.Helper()
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		sshd = "/usr/sbin/sshd"
	}
	if _, err := os.Stat(sshd); err != nil || os.Geteuid() != 0 {
		return errNoSSHD
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	_, hostPrivate, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(hostPrivate, "")
	if err != nil {
		t.Fatal(err)
	}
	hostKey := write("host_key", string(pem.EncodeToMemory(block)))
	caFile := write("ca.pub", ca+"\n")
	port := strings.TrimPrefix(freePort(t), "127.0.0.1:")
	config := write("sshd_config", "HostKey "+hostKey+"\nTrustedUserCAKeys "+caFile+"\nPidFile "+filepath.Join(dir, "pid")+
		"\nUsePAM no\nAuthorizedKeysFile none\nPermitRootLogin prohibit-password\nListenAddress 127.0.0.1\n")
	cmd := exec.Command(sshd, "-D", "-e", "-f", config, "-p", port)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		return errNoSSHD
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Logf("sshd (login from %s):\n%s", from, log.String())
	}()
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 5 * time.Second}
	var conn net.Conn
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if conn, err = dialer.Dial("tcp", "127.0.0.1:"+port); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		return errNoSSHD
	}
	client, chans, reqs, err := ssh.NewClientConn(conn, "127.0.0.1", &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		conn.Close()
		return err
	}
	ssh.NewClient(client, chans, reqs).Close()
	return nil
}

// TestSetupSourceAddressValues runs without Vault: each value is accepted only when OpenSSH would accept it too, so a
// value that passes never makes sshd refuse every certificate.
func TestSetupSourceAddressValues(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setup.sh is a POSIX sh script")
	}
	keygen, _ := exec.LookPath("ssh-keygen")
	for value, want := range map[string]string{
		"127.0.0.1/32":              "",
		"203.0.113.7,10.42.0.0/16":  "",
		"2001:db8::/32,::1":         "",
		"2001:db8:abcd:1200::/56":   "",
		"1.2.3.4/":                  "prefix length after / must be a number",
		"1.2.3.4/032":               "without leading zeros",
		"10.42.0.1/16":              "did you mean 10.42.0.0/16?",
		"127.0.0.2/8":               "did you mean 127.0.0.0/8?",
		"1.2.3.4/0":                 "did you mean 0.0.0.0/0?",
		"2001:db8::1/32":            "did you mean 2001:db8::/32?",
		"2001:db8:abcd:12ff::/56":   "did you mean 2001:db8:abcd:1200::/56?",
		"1:2:3:4:5:6:7::8":          "not an IPv4 or IPv6 address",
		"1.2.3.4/33":                "at most 32",
		"::1/129":                   "at most 128",
		"127.0.0.1, 10.0.0.0/8":     "without spaces",
		"0.0.0.0/0":                 "warning: 0.0.0.0/0 covers half",
		"128.0.0.0/1":               "warning: 128.0.0.0/1 covers half",
		"::/0":                      "warning: ::/0 covers half",
		"8000::/1":                  "warning: 8000::/1 covers half",
		"10.0.0.0/8,0.0.0.0/0,::/1": "warning: ::/1 covers half",
	} {
		checkSourceAddressValue(t, keygen, value, want)
	}
}

// checkSourceAddressValue runs a dry run with the value: want is a refusal's words, a warning, or "" for a value
// accepted without one. Every accepted value must be one ssh-keygen accepts too.
func checkSourceAddressValue(t *testing.T, keygen, value, want string) {
	t.Helper()
	out, err := dryRunSourceAddress(value)
	accepted := err == nil
	if want != "" && !strings.Contains(out, want) {
		t.Errorf("%q: want %q in:\n%s", value, want, out)
	}
	if refused := want != "" && !strings.HasPrefix(want, "warning:"); accepted == refused {
		t.Errorf("%q: accepted %v, want %v (%v)", value, accepted, !refused, err)
	}
	if keygen != "" && accepted && !opensshAccepts(t, keygen, value) {
		t.Errorf("%q was accepted but ssh-keygen refuses it as a source-address", value)
	}
}

func dryRunSourceAddress(value string) (string, error) {
	cmd := exec.Command("sh", "setup.sh", "--dry-run", "--cli", "vault", "--issuer", "https://id.example.com", "--audience", "page", "--source-address", value)
	cmd.Env = append(os.Environ(), "VAULT_ADDR=http://127.0.0.1:1", "VAULT_TOKEN=")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// opensshAccepts: ssh-keygen signs a throwaway key with the value as its source-address.
func opensshAccepts(t *testing.T, keygen, value string) bool {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"ca", "key"} {
		if err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, name)).Run(); err != nil {
			t.Fatal(err)
		}
	}
	return exec.Command(keygen, "-q", "-s", filepath.Join(dir, "ca"), "-I", "t", "-n", "t", "-O", "source-address="+value, filepath.Join(dir, "key.pub")).Run() == nil
}

// TestSetupSourceAddressWithoutATemporaryDirectory: when mktemp fails (a full /tmp, a wrong TMPDIR), the proof must
// stop the run before ssh-keygen is called with an empty directory, which would have written keys into /.
func TestSetupSourceAddressWithoutATemporaryDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setup.sh is a POSIX sh script")
	}
	stubs := t.TempDir()
	keygenLog := filepath.Join(stubs, "ssh-keygen.log")
	for name, body := range map[string]string{
		"mktemp":     "#!/bin/sh\nexit 1\n",
		"ssh-keygen": "#!/bin/sh\necho \"$@\" >> " + keygenLog + "\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(stubs, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, shell := range [][]string{{"sh"}, {"bash", "--posix"}} {
		if _, err := exec.LookPath(shell[0]); err != nil {
			continue
		}
		args := append(append([]string{}, shell[1:]...), "setup.sh", "--dry-run", "--cli", "vault", "--issuer", "https://id.example.com",
			"--audience", "page", "--source-address", "10.42.0.7/32")
		cmd := exec.Command(shell[0], args...)
		cmd.Env = append(os.Environ(), "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"), "VAULT_ADDR=http://127.0.0.1:1", "VAULT_TOKEN=")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "cannot make a temporary directory") {
			t.Errorf("%v: want the run refused for want of a temporary directory, got %v:\n%s", shell, err, out)
		}
		if logged, _ := os.ReadFile(keygenLog); len(logged) != 0 {
			t.Errorf("%v: ssh-keygen ran without a temporary directory: %s", shell, logged)
		}
	}
}

func TestSetupDryRunWithoutVaultAndBadFlags(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("setup.sh is a POSIX sh script")
	}
	// No Vault at this address: a dry run must not need one.
	cmd := exec.Command("sh", "setup.sh", "--dry-run", "--cli", "vault", "--issuer", "https://id.example.com",
		"--audience", "page", "--group", "ops", "--group-principals", "deploy")
	cmd.Env = append(os.Environ(), "VAULT_ADDR=http://127.0.0.1:1", "VAULT_TOKEN=")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	for _, want := range []string{"vault secrets enable -path=ssh ssh", "vault write ssh/roles/shellsetu -",
		"vault write auth/jwt/role/shellsetu-ops -", `"allowed_users": "{{identity.entity.aliases.<accessor>.metadata.ssh_user}},deploy"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("dry run lacks %q:\n%s", want, out)
		}
	}

	for _, bad := range [][]string{
		{"--group-principals", "root", "--group", "ops"},
		{"--policy", "default", "--adopt-existing"},
		{"--policy", "root"},
		{"--source-address", "127.0.0.1, 10.0.0.0/8"},
		{"--source-address", "127.0.0.1,"},
		{"--source-address", "300.0.0.1"},
		{"--source-address", "fe80::1%eth0"},
		{"--source-address", "1.2.3.4\n5.6.7.8"},
		{"--source-address", "127.0.0.1", "--clear-source-address"},
		{"--role", "x", "--group-role", "default", "--group", "ops", "--group-principals", "deploy", "--adopt-existing"},
		{"--claim", "email"},
		{"--issuer", "http://id.example.com"},
		{"--audience", `a"b`},
	} {
		args := append([]string{"setup.sh", "--dry-run", "--issuer", "https://id.example.com", "--audience", "page"}, bad...)
		out, err := exec.Command("sh", args...).CombinedOutput()
		if err == nil {
			t.Errorf("%v was accepted:\n%s", bad, out)
		}
	}
}
