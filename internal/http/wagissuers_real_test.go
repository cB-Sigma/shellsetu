package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
)

// The real certificate issuers the agents' path is tried against (make test-wag-issuers): official images, pinned by
// version and digest, pulled from IMAGE_MIRROR (docker.io when unset). They run in containers on the host's network,
// in their development or test configuration, with nothing secret in them, and are removed afterwards.
var realIssuerImages = map[string]string{
	config.IssuerVault:   "hashicorp/vault:2.2.2@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6",
	config.IssuerOpenBao: "openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9",
	config.IssuerStepCA:  "smallstep/step-ca:0.30.2@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270",
}

// The settings the GUIDE gives with its recipes (docs/GUIDE.md, "AI agents with WAG").
const (
	guideRelay         = "https://ssh.example.com"
	guideAudience      = "shellsetu-agents"
	guideVaultMount    = "jwt-agents"
	guideVaultRole     = "agents"
	guideVaultSignPath = "ssh-agents/sign/agents"
	guideProvisioner   = "agents"
	// realIssuerWait bounds how long an issuer takes to start.
	realIssuerWait = 90 * time.Second
	// longestAgentCertificate is the most an agent's certificate may be valid for, with the issuers' backdating.
	longestAgentCertificate = 11 * time.Minute
)

// realIssuersOrSkip skips unless SHELLSETU_REAL_ISSUERS=1 and Docker answers.
func realIssuersOrSkip(t *testing.T) {
	t.Helper()
	if os.Getenv("SHELLSETU_REAL_ISSUERS") != "1" {
		t.Skip("set SHELLSETU_REAL_ISSUERS=1 (make test-wag-issuers) to try the agents' path against Vault, OpenBao and step-ca in Docker")
	}
	if err := exec.Command("docker", "version").Run(); err != nil {
		t.Skip("Docker is not available: " + err.Error())
	}
}

// realIssuerImage is image's reference at IMAGE_MIRROR.
func realIssuerImage(name string) string {
	mirror := strings.TrimSuffix(os.Getenv("IMAGE_MIRROR"), "/")
	if mirror == "" {
		mirror = "docker.io"
	}
	return mirror + "/" + realIssuerImages[name]
}

// guideBlock is the code block of the GUIDE's section titled heading, exactly as written there, with the relay's
// address in it replaced by relay.
func guideBlock(t *testing.T, heading, relay string) string {
	t.Helper()
	guide, err := os.ReadFile(guidePath())
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile("(?s)#### " + regexp.QuoteMeta(heading) + "\n.*?```sh\n(.*?)```")
	found := pattern.FindSubmatch(guide)
	if found == nil {
		t.Fatalf("the GUIDE has no sh block under %q", heading)
	}
	return strings.ReplaceAll(string(found[1]), guideRelay, relay)
}

func TestTheGUIDEsIssuerRecipesSetWhatTheRealIssuersTestUses(t *testing.T) {
	guide, err := os.ReadFile("../../docs/GUIDE.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range []string{"`WAG_ISSUER_AUDIENCE=" + guideAudience + "`", "`WAG_VAULT_JWT_MOUNT=" + guideVaultMount + "`",
		"`WAG_VAULT_JWT_ROLE=" + guideVaultRole + "`", "`WAG_VAULT_SSH_SIGN_PATH=" + guideVaultSignPath + "`", "provisioner add " + guideProvisioner + " "} {
		if !bytes.Contains(guide, []byte(setting)) {
			t.Errorf("the GUIDE does not say %s", setting)
		}
	}
	for _, heading := range []string{"The agents' role in Vault or OpenBao", "The agents' provisioner in step-ca"} {
		if block := guideBlock(t, heading, "http://127.0.0.1:1"); !strings.Contains(block, "http://127.0.0.1:1/.well-known/") {
			t.Errorf("%s: the relay's address is not in the recipe", heading)
		}
	}
}

// guidePath is the GUIDE whose recipes are tried: docs/GUIDE.md, or SHELLSETU_GUIDE (a changed copy, to see that the
// test fails when a recipe loses a binding).
func guidePath() string {
	if changed := os.Getenv("SHELLSETU_GUIDE"); changed != "" {
		return changed
	}
	return "../../docs/GUIDE.md"
}

// freePort is a TCP port on 127.0.0.1 that nothing listens on now (startIssuer tries again when something takes it
// before the issuer does).
func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// docker runs docker with args and answers its output; a failure ends the test.
func docker(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	command := exec.Command("docker", args...)
	command.Stdin = strings.NewReader(stdin)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args[:min(len(args), 3)], " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// realIssuer is how one issuer's container starts: its image, environment and health URL for a port.
type realIssuer struct {
	name   string
	env    func(port int) []string
	health func(port int) string
	client *http.Client
}

// startIssuer starts the issuer's container on the host's network on a free port, again on another one (three tries)
// when something else took the port first, and answers its name and port. Each container is named, and its removal
// is set before it is created, so that none is left behind, started or not.
func startIssuer(t *testing.T, issuer realIssuer) (string, int) {
	t.Helper()
	for try := 0; try < 3; try++ {
		port := freePort(t)
		name := fmt.Sprintf("shellsetu-wag-%s-%d-%d", issuer.name, os.Getpid(), port)
		t.Cleanup(func() { removeContainer(t, name) })
		run := []string{"run", "-d", "--name", name, "--network", "host"}
		for _, e := range issuer.env(port) {
			run = append(run, "-e", e)
		}
		docker(t, "", append(run, realIssuerImage(issuer.name))...)
		if waitForIssuer(t, issuer.client, issuer.health(port), name) {
			return name, port
		}
		if logs := containerLog(name); !strings.Contains(logs, "address already in use") {
			t.Fatalf("%s stopped:\n%s", issuer.name, logs)
		}
	}
	t.Fatalf("%s found no free port", issuer.name)
	return "", 0
}

// removeContainer removes the container called name, if there is one, with its log first when the test failed.
func removeContainer(t *testing.T, name string) {
	if t.Failed() {
		t.Logf("%s's log:\n%s", name, containerLog(name))
	}
	_ = exec.Command("docker", "rm", "-f", "-v", name).Run()
}

// containerLog is the end of the container's log.
func containerLog(name string) string {
	logs, _ := exec.Command("docker", "logs", "--tail", "40", name).CombinedOutput()
	return string(logs)
}

// waitForIssuer asks url until it answers below 500, and reports whether it did; false when the container stopped.
// The wait being over ends the test.
func waitForIssuer(t *testing.T, client *http.Client, url, name string) bool {
	t.Helper()
	deadline := time.Now().Add(realIssuerWait)
	for time.Now().Before(deadline) {
		if response, err := client.Get(url); err == nil {
			response.Body.Close()
			if response.StatusCode < 500 {
				return true
			}
		}
		if running, _ := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", name).Output(); strings.TrimSpace(string(running)) != "true" {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s did not answer in %s", url, realIssuerWait)
	return false
}

// relayListener is where the relay of a real issuer's test serves: its address is the relay's issuer identifier,
// which the issuer reads its keys from.
func relayListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

// vaultLike is Vault or OpenBao: the same recipe, with its own command and environment.
type vaultLike struct {
	name, cli, env string
}

func TestRealWAGIssuers(t *testing.T) {
	realIssuersOrSkip(t)
	for _, v := range []vaultLike{{config.IssuerVault, "vault", "VAULT"}, {config.IssuerOpenBao, "bao", "BAO"}} {
		t.Run(v.name, func(t *testing.T) { checkRealVault(t, v) })
	}
	t.Run(config.IssuerStepCA, checkRealStepCA)
}

// checkRealVault sets Vault (or OpenBao) up as the GUIDE says, and has the relay sign an agent's certificate there.
func checkRealVault(t *testing.T, v vaultLike) {
	id, port := startIssuer(t, realIssuer{name: v.name, client: http.DefaultClient,
		env: func(port int) []string {
			return []string{v.env + "_DEV_ROOT_TOKEN_ID=root", fmt.Sprintf("%s_DEV_LISTEN_ADDRESS=127.0.0.1:%d", v.env, port), "SKIP_SETCAP=1"}
		},
		health: func(port int) string { return fmt.Sprintf("http://127.0.0.1:%d/v1/sys/health", port) }})
	addr := fmt.Sprintf("http://127.0.0.1:%d", port)
	perAgent := func(principal string) certs.Issuer {
		return certs.NewVault(certs.VaultOptions{Name: v.name, Addr: addr, JWTMount: guideVaultMount, JWTRole: guideVaultRole,
			SignPath: guideVaultSignPath, Principals: principal, KeyIDFromUser: true})
	}
	w := startAgentWorld(t, agentWorldOptions{settings: agentSettings, perAgent: perAgent, audience: guideAudience, listener: relayListener(t)})
	recipe := guideBlock(t, "The agents' role in Vault or OpenBao", w.server.URL)
	if v.cli != "vault" {
		recipe = regexp.MustCompile(`(?m)\bvault (auth|write|secrets|policy|read)\b`).ReplaceAllString(recipe, v.cli+" $1")
	}
	docker(t, recipe, "exec", "-i", "-e", v.env+"_ADDR="+addr, "-e", v.env+"_TOKEN=root", id, "sh", "-eu")

	token := w.tokenFor(t, "agent-1")
	checkAgentCertificate(t, w, token)
	checkVaultRefuses(t, w, addr, token, perAgent)
}

// checkAgentCertificate: the relay has the agent's key signed for its principal only, its name the key ID, for minutes.
func checkAgentCertificate(t *testing.T, w *agentWorld, token string) {
	t.Helper()
	status, body := w.call(t, http.MethodPost, certificatesPath, token, agentKeyBody(t))
	text, _ := body["certificate"].(string)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if status != http.StatusOK || err != nil {
		t.Fatalf("certificate: %d %v %v\n%s", status, body, err, w.logs)
	}
	certificate := parsed.(*ssh.Certificate)
	validity := time.Duration(certificate.ValidBefore-certificate.ValidAfter) * time.Second
	if strings.Join(certificate.ValidPrincipals, ",") != "agent-deploy" || certificate.KeyId != "wag:deploy" || certificate.CertType != ssh.UserCert ||
		validity <= 0 || validity > longestAgentCertificate {
		t.Errorf("principals %v, key ID %q, type %d, valid for %s", certificate.ValidPrincipals, certificate.KeyId, certificate.CertType, validity)
	}
}

// vaultLogin logs in on the agents' role with jwt and answers the status and the client token.
func vaultLogin(t *testing.T, addr, jwt string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"role": guideVaultRole, "jwt": jwt})
	response, err := http.Post(addr+"/v1/auth/"+guideVaultMount+"/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var answer struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	_ = json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer.Auth.ClientToken
}

// checkVaultRefuses: the agents' role takes the relay's login tokens for agents' principals only, and signs only the
// principal the token names.
func checkVaultRefuses(t *testing.T, w *agentWorld, addr, accessToken string, perAgent func(string) certs.Issuer) {
	t.Helper()
	for name, jwt := range w.refusedTokens(t, accessToken) {
		if status, token := vaultLogin(t, addr, jwt); status == http.StatusOK || token != "" {
			t.Errorf("%s logged in on the agents' role: %d", name, status)
		}
	}
	for name, jwt := range map[string]string{"the relay's login token": w.loginToken(t, "agent-deploy"), "a relay-signed token with every binding": w.relaySigned(t, nil)} {
		if status, _ := vaultLogin(t, addr, jwt); status != http.StatusOK {
			t.Fatalf("%s was refused: %d", name, status)
		}
	}
	for _, asked := range []string{"agent-backup", "agent-deploy,agent-backup", "root"} {
		if _, err := perAgent(asked).Sign(context.Background(), w.signingRequest(t, "agent-deploy")); err == nil {
			t.Errorf("%s was signed with a login token for agent-deploy", asked)
		}
	}
}

// refusedTokens are the tokens an issuer's agents' path must refuse: the agent's access token, a person's token, the
// relay's login tokens for principals that are not agents', and relay-signed tokens that each lack one binding.
func (w *agentWorld) refusedTokens(t *testing.T, accessToken string) map[string]string {
	t.Helper()
	refused := w.unboundTokens(t)
	refused["the agent's access token"] = accessToken
	refused["a person's token"] = personToken(t)
	refused["a login token for root"] = w.loginToken(t, "root")
	refused["a login token for another prefix"] = w.loginToken(t, "deploy")
	return refused
}

// loginToken is the relay's login token for its agent deploy, naming principal.
func (w *agentWorld) loginToken(t *testing.T, principal string) string {
	t.Helper()
	token, err := w.authority.IssuerToken(context.Background(), agentauth.Agent{Name: "deploy", Registration: "agents", Principal: principal}, guideAudience)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// signingRequest is a request to sign a fresh key with the relay's login token for principal.
func (w *agentWorld) signingRequest(t *testing.T, principal string) certs.Request {
	t.Helper()
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	return certs.Request{PublicKey: key, User: agentauth.SubjectPrefix + "deploy", IDToken: w.loginToken(t, principal), TokenExpires: time.Now().Add(time.Minute)}
}

// relaySigned is a token signed by the relay's own key, as its login token for agent-deploy is, with changes (a nil
// value removes the claim): what the issuers' bindings on token_use, sub and principal alone must refuse.
func (w *agentWorld) relaySigned(t *testing.T, changes map[string]any) string {
	t.Helper()
	keys, ok := w.authority.JWKS()
	if !ok {
		t.Fatal("the relay's key is not ready")
	}
	jti := make([]byte, 12)
	_, _ = rand.Read(jti)
	now := time.Now().Unix()
	claims := map[string]any{"iss": w.relay, "sub": agentauth.SubjectPrefix + "deploy", "aud": guideAudience, "iat": now, "nbf": now, "exp": now + 60,
		"jti": base64.RawURLEncoding.EncodeToString(jti), "token_use": agentauth.IssuerTokenUse, "principal": "agent-deploy", "registration": "agents"}
	for name, value := range changes {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	return signES256(t, w.signingKey, keys["keys"].([]map[string]string)[0]["kid"], claims)
}

// unboundTokens are the relay-signed tokens that each lack one of the bindings the GUIDE's recipes make.
func (w *agentWorld) unboundTokens(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"a relay-signed token without token_use":          w.relaySigned(t, map[string]any{"token_use": nil}),
		"a relay-signed token whose sub is not wag:":      w.relaySigned(t, map[string]any{"sub": "deploy"}),
		"a relay-signed token for a principal not agent-": w.relaySigned(t, map[string]any{"principal": "deploy"}),
	}
}

// signES256 is claims as a JWT signed with key under kid.
func signES256(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": kid})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// personToken is a person's token as another issuer signs it, with every claim of the relay's login token.
func personToken(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now().Unix()
	return signES256(t, key, "person", map[string]any{"iss": "https://login.example.test", "sub": "wag:alice", "aud": guideAudience, "iat": now,
		"nbf": now, "exp": now + 60, "jti": "person-1", "token_use": agentauth.IssuerTokenUse, "principal": "agent-deploy", "email": "alice@example.test"})
}

// checkRealStepCA sets a step-ca up, adds the agents' provisioner as the GUIDE says, and has the relay sign an
// agent's certificate there.
func checkRealStepCA(t *testing.T) {
	insecure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- only to see that the test's own step-ca is up; signing pins its root.
	id, port := startIssuer(t, realIssuer{name: config.IssuerStepCA, client: insecure,
		env: func(port int) []string {
			return []string{"DOCKER_STEPCA_INIT_NAME=shellsetu-test", "DOCKER_STEPCA_INIT_DNS_NAMES=localhost,127.0.0.1", "DOCKER_STEPCA_INIT_SSH=true",
				fmt.Sprintf("DOCKER_STEPCA_INIT_ADDRESS=127.0.0.1:%d", port)}
		},
		health: func(port int) string { return fmt.Sprintf("https://127.0.0.1:%d/health", port) }})
	addr := fmt.Sprintf("https://127.0.0.1:%d", port)
	fingerprint := docker(t, "", "exec", id, "step", "certificate", "fingerprint", "/home/step/certs/root_ca.crt")
	perAgent := func(principal string) certs.Issuer {
		return certs.NewStepCA(certs.StepCAOptions{URL: addr, Provisioner: guideProvisioner, RootFingerprint: fingerprint, Principals: principals(principal)})
	}
	w := startAgentWorld(t, agentWorldOptions{settings: agentSettings, perAgent: perAgent, audience: guideAudience, listener: relayListener(t)})
	recipe := guideBlock(t, "The agents' provisioner in step-ca", w.server.URL)
	docker(t, recipe, "exec", "-i", "-w", "/home/step", id, "bash", "-eu")
	docker(t, "", "restart", id)
	if !waitForIssuer(t, insecure, addr+"/health", id) {
		t.Fatalf("step-ca did not start again:\n%s", containerLog(id))
	}

	token := w.tokenFor(t, "agent-1")
	checkAgentCertificate(t, w, token)
	checkStepCARefuses(t, w, token, perAgent)
}

// checkStepCARefuses: the agents' provisioner takes the relay's login tokens for agents' principals only, and signs
// only the principal the token names, whatever the request asks.
func checkStepCARefuses(t *testing.T, w *agentWorld, accessToken string, perAgent func(string) certs.Issuer) {
	t.Helper()
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	for name, jwt := range w.refusedTokens(t, accessToken) {
		if _, err := perAgent("agent-deploy").Sign(context.Background(), certs.Request{PublicKey: key, User: "wag:deploy", IDToken: jwt}); err == nil {
			t.Errorf("%s was taken by the agents' provisioner", name)
		}
	}
	if _, err := perAgent("agent-deploy").Sign(context.Background(), certs.Request{PublicKey: key, User: "wag:deploy", IDToken: w.relaySigned(t, nil)}); err != nil {
		t.Fatalf("a relay-signed token with every binding was refused: %v", err)
	}
	signed, err := perAgent("root").Sign(context.Background(), w.signingRequest(t, "agent-deploy"))
	if err == nil && strings.Join(signed.ValidPrincipals, ",") != "agent-deploy" {
		t.Errorf("asked for root with a login token for agent-deploy: %v", signed.ValidPrincipals)
	}
}

// principals is principal as a list, empty for none.
func principals(principal string) []string {
	if principal == "" {
		return nil
	}
	return []string{principal}
}
