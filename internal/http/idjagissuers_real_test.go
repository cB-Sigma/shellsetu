package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/certs"
	"github.com/cb-sigma/shellsetu/internal/config"
)

// The settings the GUIDE gives with its recipes for people via clients (docs/GUIDE.md, "Agents acting for a person").
const (
	guideClientsAudience    = "shellsetu-people-via-clients"
	guideClientsMount       = "jwt-clients"
	guideClientsRole        = "people"
	guideClientsSignPath    = "ssh-clients/sign/people"
	guideClientsProvisioner = "people-via-clients"
	guideClientsVault       = "The role for people via clients in Vault or OpenBao"
	guideClientsStepCA      = "The provisioner for people via clients in step-ca"
)

// longestClientCertificate is the most a person via a client's certificate may be valid for: the recipes' 5m (at
// most WAG_TOKEN_LIFETIME), with the issuers' backdating.
const longestClientCertificate = 6 * time.Minute

// guidePeoplePrincipals are the person policy's principals in the test (VAULT_SSH_PRINCIPALS, STEP_CA_PRINCIPALS).
var guidePeoplePrincipals = []string{"ops", "deploy"}

func TestTheGUIDEsRecipesForPeopleViaClientsSetWhatTheRealIssuersTestUses(t *testing.T) {
	guide, err := os.ReadFile(guidePath())
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range []string{"`IDJAG_ISSUER_AUDIENCE=" + guideClientsAudience + "`", "`IDJAG_VAULT_JWT_MOUNT=" + guideClientsMount + "`",
		"`IDJAG_VAULT_JWT_ROLE=" + guideClientsRole + "`", "`IDJAG_VAULT_SSH_SIGN_PATH=" + guideClientsSignPath + "`",
		"provisioner add " + guideClientsProvisioner + " ", "--client-id " + guideClientsAudience + " "} {
		if !bytes.Contains(guide, []byte(setting)) {
			t.Errorf("the GUIDE does not say %s", setting)
		}
	}
	for _, heading := range []string{guideClientsVault, guideClientsStepCA} {
		if block := guideBlock(t, heading, "http://127.0.0.1:1"); !strings.Contains(block, "http://127.0.0.1:1/.well-known/") {
			t.Errorf("%s: the relay's address is not in the recipe", heading)
		}
	}
}

func TestRealIDJAGIssuers(t *testing.T) {
	realIssuersOrSkip(t)
	for _, v := range []vaultLike{{config.IssuerVault, "vault", "VAULT"}, {config.IssuerOpenBao, "bao", "BAO"}} {
		t.Run(v.name, func(t *testing.T) { checkRealVaultForClients(t, v) })
	}
	t.Run(config.IssuerStepCA, checkRealStepCAForClients)
}

// clientWorldOn is the client world serving on a listener the issuer reaches, with people via clients' certificates
// from issuer.
func clientWorldOn(t *testing.T, issuer certs.Issuer) *clientWorld {
	t.Helper()
	return newClientWorldWith(t, func(options *agentWorldOptions) {
		options.listener = relayListener(t)
		options.clients = func(authority *agentauth.Authority) *certs.Service {
			return certs.NewService(agentauth.NewPersonCertificateIssuer(authority, guideClientsAudience, guidePeoplePrincipals, issuer), nil)
		}
	})
}

// checkRealVaultForClients sets Vault (or OpenBao) up as the GUIDE says, and has the relay sign a person via a
// client's certificate there.
func checkRealVaultForClients(t *testing.T, v vaultLike) {
	id, port := startIssuer(t, realIssuer{name: v.name, client: http.DefaultClient,
		env: func(port int) []string {
			return []string{v.env + "_DEV_ROOT_TOKEN_ID=root", fmt.Sprintf("%s_DEV_LISTEN_ADDRESS=127.0.0.1:%d", v.env, port), "SKIP_SETCAP=1"}
		},
		health: func(port int) string { return fmt.Sprintf("http://127.0.0.1:%d/v1/sys/health", port) }})
	addr := fmt.Sprintf("http://127.0.0.1:%d", port)
	issuerFor := func(principals string) certs.Issuer {
		return certs.NewVault(certs.VaultOptions{Name: v.name, Addr: addr, JWTMount: guideClientsMount, JWTRole: guideClientsRole,
			SignPath: guideClientsSignPath, Principals: principals, KeyIDFromUser: true})
	}
	w := clientWorldOn(t, issuerFor(strings.Join(guidePeoplePrincipals, ",")))
	recipe := guideBlock(t, guideClientsVault, w.server.URL)
	if v.cli != "vault" {
		recipe = regexp.MustCompile(`(?m)\bvault (auth|write|secrets|policy|read)\b`).ReplaceAllString(recipe, v.cli+" $1")
	}
	docker(t, recipe, "exec", "-i", "-e", v.env+"_ADDR="+addr, "-e", v.env+"_TOKEN=root", id, "sh", "-eu")

	token := w.tokenVia(t, testBasic, testBasicValue)
	checkClientCertificate(t, w, token)
	for name, jwt := range w.refusedPersonTokens(t, token) {
		if status := clientsVaultLogin(t, addr, jwt); status == http.StatusOK {
			t.Errorf("%s logged in on the role for people via clients", name)
		}
	}
	if status := clientsVaultLogin(t, addr, w.personSigned(t, nil)); status != http.StatusOK {
		t.Fatalf("a relay-signed token with every binding was refused: %d", status)
	}
	if _, err := issuerFor("root").Sign(context.Background(), w.personSigning(t)); err == nil {
		t.Error("root was signed with a login token for ops and deploy")
	}
}

// checkClientCertificate: the relay has the person's key signed for the person policy's principals, with the person
// and the client in the key ID, for minutes.
func checkClientCertificate(t *testing.T, w *clientWorld, token string) {
	t.Helper()
	body := agentKeyBody(t)
	delete(body, "principals")
	status, answer := w.call(t, http.MethodPost, certificatesPath, token, body)
	text, _ := answer["certificate"].(string)
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if status != http.StatusOK || err != nil {
		t.Fatalf("certificate: %d %v %v\n%s", status, answer, err, w.logs)
	}
	certificate := parsed.(*ssh.Certificate)
	validity := time.Duration(certificate.ValidBefore-certificate.ValidAfter) * time.Second
	if !samePrincipals(certificate.ValidPrincipals, guidePeoplePrincipals) || certificate.KeyId != "ada client="+testBasic ||
		certificate.CertType != ssh.UserCert || validity <= 0 || validity > longestClientCertificate {
		t.Errorf("principals %v, key ID %q, type %d, valid for %s", certificate.ValidPrincipals, certificate.KeyId, certificate.CertType, validity)
	}
}

// clientsVaultLogin logs in on the role for people via clients with jwt and answers the status.
func clientsVaultLogin(t *testing.T, addr, jwt string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"role": guideClientsRole, "jwt": jwt})
	response, err := http.Post(addr+"/v1/auth/"+guideClientsMount+"/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode
}

// personSigned is a token signed by the relay's own key, as its login token for ada via basic-app is, with changes
// (a nil value removes the claim): what the recipes' bindings on the audience, token_use and act alone must refuse.
func (w *clientWorld) personSigned(t *testing.T, changes map[string]any) string {
	t.Helper()
	keys, ok := w.authority.JWKS()
	if !ok {
		t.Fatal("the relay's key is not ready")
	}
	jti := make([]byte, 12)
	_, _ = rand.Read(jti)
	now := time.Now().Unix()
	claims := map[string]any{"iss": w.relay, "sub": "ada", "aud": guideClientsAudience, "iat": now, "nbf": now, "exp": now + 60,
		"jti": base64.RawURLEncoding.EncodeToString(jti), "token_use": agentauth.IssuerTokenUsePerson, "act": map[string]string{"sub": testBasic},
		"client_id": testBasic, "principals": strings.Join(guidePeoplePrincipals, ","), "registration": "corp"}
	for name, value := range changes {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	return signES256(t, w.signingKey, keys["keys"].([]map[string]string)[0]["kid"], claims)
}

// refusedPersonTokens are the tokens the path for people via clients must refuse: the access token, the agents'
// login token, a person's own token, and relay-signed tokens that each lack one binding.
func (w *clientWorld) refusedPersonTokens(t *testing.T, accessToken string) map[string]string {
	t.Helper()
	agents, err := w.authority.IssuerToken(context.Background(), agentauth.Agent{Name: "deploy", Registration: "agents", Principal: "agent-deploy"}, guideClientsAudience)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"the access token":                          accessToken,
		"the agents' login token":                   agents,
		"a person's token":                          personToken(t),
		"a relay-signed token for another audience": w.personSigned(t, map[string]any{"aud": guideAudience}),
		"a relay-signed token without token_use":    w.personSigned(t, map[string]any{"token_use": nil}),
		"a relay-signed agents' login token_use":    w.personSigned(t, map[string]any{"token_use": agentauth.IssuerTokenUse}),
		"a relay-signed token without act":          w.personSigned(t, map[string]any{"act": nil}),
		"a relay-signed token whose act names none": w.personSigned(t, map[string]any{"act": map[string]string{}}),
	}
}

// personSigning is a request to sign a fresh key with the relay's login token for ada via basic-app.
func (w *clientWorld) personSigning(t *testing.T) certs.Request {
	t.Helper()
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewPublicKey(public)
	return certs.Request{PublicKey: key, User: "ada", Client: testBasic, IDToken: w.personSigned(t, nil), TokenExpires: time.Now().Add(time.Minute)}
}

// checkRealStepCAForClients sets a step-ca up, adds the provisioner for people via clients as the GUIDE says, and has
// the relay sign a person via a client's certificate there.
func checkRealStepCAForClients(t *testing.T) {
	insecure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- only to see that the test's own step-ca is up; signing pins its root.
	id, port := startIssuer(t, realIssuer{name: config.IssuerStepCA, client: insecure,
		env: func(port int) []string {
			return []string{"DOCKER_STEPCA_INIT_NAME=shellsetu-test", "DOCKER_STEPCA_INIT_DNS_NAMES=localhost,127.0.0.1", "DOCKER_STEPCA_INIT_SSH=true",
				fmt.Sprintf("DOCKER_STEPCA_INIT_ADDRESS=127.0.0.1:%d", port)}
		},
		health: func(port int) string { return fmt.Sprintf("https://127.0.0.1:%d/health", port) }})
	addr := fmt.Sprintf("https://127.0.0.1:%d", port)
	fingerprint := docker(t, "", "exec", id, "step", "certificate", "fingerprint", "/home/step/certs/root_ca.crt")
	issuerFor := func(principals []string) certs.Issuer {
		return certs.NewStepCA(certs.StepCAOptions{URL: addr, Provisioner: guideClientsProvisioner, RootFingerprint: fingerprint, Principals: principals})
	}
	w := clientWorldOn(t, issuerFor(guidePeoplePrincipals))
	docker(t, guideBlock(t, guideClientsStepCA, w.server.URL), "exec", "-i", "-w", "/home/step", id, "bash", "-eu")
	docker(t, "", "restart", id)
	if !waitForIssuer(t, insecure, addr+"/health", id) {
		t.Fatalf("step-ca did not start again:\n%s", containerLog(id))
	}

	token := w.tokenVia(t, testBasic, testBasicValue)
	checkClientCertificate(t, w, token)
	request := w.personSigning(t)
	for name, jwt := range w.refusedPersonTokens(t, token) {
		request.IDToken = jwt
		if _, err := issuerFor(guidePeoplePrincipals).Sign(context.Background(), request); err == nil {
			t.Errorf("%s was taken by the provisioner for people via clients", name)
		}
	}
	request.IDToken = w.personSigned(t, nil)
	if _, err := issuerFor(guidePeoplePrincipals).Sign(context.Background(), request); err != nil {
		t.Fatalf("a relay-signed token with every binding was refused: %v", err)
	}
	signed, err := issuerFor([]string{"root"}).Sign(context.Background(), w.personSigning(t))
	if err == nil && !samePrincipals(signed.ValidPrincipals, guidePeoplePrincipals) {
		t.Errorf("asked for root with a login token for ops and deploy: %v", signed.ValidPrincipals)
	}
}

// samePrincipals: the two hold the same principals, in any order.
func samePrincipals(a, b []string) bool {
	return strings.Join(slices.Sorted(slices.Values(a)), ",") == strings.Join(slices.Sorted(slices.Values(b)), ",")
}
