// Command mcpclient is the end-to-end suite's AI agent for the remote MCP service (scripts/e2e/wag.cjs): it gets a
// grant from the stand-in platform, exchanges it at the relay for an access token, and uses `shellsetu mcp serve
// --http` with it as an MCP client (the go-sdk's), printing one line per check: PASS or FAIL, a tab, the check, a
// tab, the detail.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// argServer is the tools' argument that names a server; toolRun and argCommand are the tool that runs a command and
// its argument.
const (
	// formGrantType and tokenPath are the token request's grant type parameter and the relay's token endpoint.
	formGrantType = "grant_type"
	tokenPath     = "/api/v1/oauth/token"
	argServer     = "server"
	toolRun       = "run_command"
	argCommand    = "command"
)

type options struct {
	resource, relay, mint, target, unmapped, otherResource, ca string
	// person, when set, runs the ID-JAG checks instead: as ada via each client (basicClient with basicSecret,
	// keyClient with a client assertion), on the server person.
	person, basicClient, basicSecret, keyClient string
	// gateway, when set, runs the gateway mode checks instead: tokens from this minter of a stand-in wag-gateway.
	gateway string
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "cert" {
		if err := writeCertificate(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	var o options
	flag.StringVar(&o.resource, "mcp", "", "the remote MCP service's resource (where MCP is served)")
	flag.StringVar(&o.relay, "relay", "", "the relay")
	flag.StringVar(&o.mint, "mint", "", "where the stand-in platform mints grants")
	flag.StringVar(&o.target, "target", "agentbox", "the server the agent's mapping allows")
	flag.StringVar(&o.unmapped, "unmapped", "dev", "a server it does not")
	flag.StringVar(&o.otherResource, "other-resource", "https://other.e2e.test/mcp", "another resource of the registration's")
	flag.StringVar(&o.ca, "ca", "", "the service's TLS certificate (made by `mcpclient cert`), trusted for it")
	flag.StringVar(&o.person, "person", "", "ID-JAG: the server ada reaches through a client")
	flag.StringVar(&o.basicClient, "basic-client", "", "ID-JAG: the client_secret_basic client")
	flag.StringVar(&o.basicSecret, "basic-secret", "", "ID-JAG: its secret (the suite's own, nothing real)")
	flag.StringVar(&o.keyClient, "key-client", "", "ID-JAG: the private_key_jwt client")
	flag.StringVar(&o.gateway, "gateway", "", "gateway mode: where the stand-in wag-gateway's tokens are minted")
	flag.Parse()
	if err := trust(o.ca); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	failed := false
	report := func(name string, err error, detail string) {
		if err != nil {
			failed = true
			fmt.Printf("FAIL\t%s\t%v\n", name, err)
			return
		}
		fmt.Printf("PASS\t%s\t%s\n", name, detail)
	}
	switch {
	case o.gateway != "":
		runGateway(ctx, o, report)
	case o.person != "":
		runPerson(ctx, o, report)
	default:
		run(ctx, o, report)
	}
	if failed {
		os.Exit(1)
	}
}

// run makes every check, in order: those without a token first, then a session as the agent.
func run(ctx context.Context, o options, report func(string, error, string)) {
	report("no token: 401 with the metadata's address", unauthorized(o.resource, ""), "")
	report("the protected resource metadata names the relay", metadataNamesRelay(o.resource, o.relay), "")
	other, err := accessToken(o, o.otherResource)
	if err == nil {
		err = unauthorized(o.resource, other)
	}
	report("a token for another resource: 401 invalid_token", err, "")
	token, err := accessToken(o, o.resource)
	if err != nil {
		report("an access token for the service", err, "")
		return
	}
	session, err := connect(ctx, o.resource, token)
	if err != nil {
		report("an MCP session with the agent's token", err, "")
		return
	}
	defer session.Close()
	agentChecks(ctx, o, session, report)
}

// agentChecks are the tools, as the agent.
func agentChecks(ctx context.Context, o options, session *mcp.ClientSession, report func(string, error, string)) {
	listed, err := call(ctx, session, "list_servers", nil)
	if err == nil && !strings.Contains(listed, `"name":"`+o.target+`"`) || strings.Contains(listed, `"name":"`+o.unmapped+`"`) {
		err = fmt.Errorf("listed %s", listed)
	}
	report("list_servers lists only the mapped servers", err, "")
	ran, err := call(ctx, session, toolRun, map[string]any{argServer: o.target, argCommand: "echo agent-was-here"})
	if err == nil && !strings.Contains(ran, "agent-was-here") {
		err = fmt.Errorf("answered %s", ran)
	}
	report("run_command on the mapped server", err, "")
	content := "written by the remote MCP service\n"
	_, err = call(ctx, session, "write_file", map[string]any{argServer: o.target, "path": "agent-note.txt", "content": content})
	report("write_file", err, "")
	read, err := call(ctx, session, "read_file", map[string]any{argServer: o.target, "path": "agent-note.txt"})
	if err == nil && !strings.Contains(read, `"content":"written by the remote MCP service\n"`) {
		err = fmt.Errorf("read %s", read)
	}
	report("read_file reads what write_file wrote", err, "")
	refused, err := call(ctx, session, toolRun, map[string]any{argServer: o.unmapped, argCommand: "echo should-not-run"})
	if err == nil || strings.Contains(refused, "should-not-run") {
		err = errors.New("a server outside the mapping was reached")
	} else {
		err = nil
	}
	report("an unmapped server is refused", err, "")
}

// unauthorized: a request with token (none when empty) is answered 401, with the metadata's address, and
// invalid_token when a token was given.
func unauthorized(resource, token string) error {
	req, _ := http.NewRequest(http.MethodPost, resource, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	response.Body.Close()
	challenge := response.Header.Get("WWW-Authenticate")
	parsed, _ := url.Parse(resource)
	want := fmt.Sprintf(`resource_metadata="%s://%s/.well-known/oauth-protected-resource%s"`, parsed.Scheme, parsed.Host, parsed.Path)
	if response.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, want) || (token != "") != strings.Contains(challenge, `error="invalid_token"`) {
		return fmt.Errorf("%d %q", response.StatusCode, challenge)
	}
	return nil
}

// metadataNamesRelay: the metadata names the resource, the relay as its one authorization server, and the header.
func metadataNamesRelay(resource, relay string) error {
	parsed, _ := url.Parse(resource)
	response, err := http.Get(parsed.Scheme + "://" + parsed.Host + "/.well-known/oauth-protected-resource" + parsed.Path)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var metadata struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		BearerMethods        []string `json:"bearer_methods_supported"`
	}
	if json.NewDecoder(response.Body).Decode(&metadata) != nil || metadata.Resource != resource || len(metadata.AuthorizationServers) != 1 ||
		metadata.AuthorizationServers[0] != strings.TrimSuffix(relay, "/") || len(metadata.BearerMethods) != 1 || metadata.BearerMethods[0] != "header" {
		return fmt.Errorf("%d %+v", response.StatusCode, metadata)
	}
	return nil
}

// accessToken gets a grant from the stand-in platform and exchanges it at the relay for resource.
func accessToken(o options, resource string) (string, error) {
	response, err := http.Get(o.mint + "?agent_id=agent-1")
	if err != nil {
		return "", err
	}
	grant, _ := io.ReadAll(response.Body)
	response.Body.Close()
	form := url.Values{formGrantType: {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {string(grant)}, "resource": {resource}}
	response, err = http.PostForm(strings.TrimSuffix(o.relay, "/")+tokenPath, form)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4<<10))
	var answer struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &answer) != nil || answer.AccessToken == "" {
		return "", fmt.Errorf("the relay answered %d to the grant: %s", response.StatusCode, body)
	}
	return answer.AccessToken, nil
}

// connect opens an MCP session at resource with the bearer token.
func connect(ctx context.Context, resource, token string) (*mcp.ClientSession, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{Endpoint: resource, HTTPClient: &http.Client{Transport: bearer{token}}}
	return client.Connect(ctx, transport, nil)
}

type bearer struct{ token string }

func (b bearer) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(req)
}

// call calls tool and answers its structured result as JSON; a tool's error is an error.
func call(ctx context.Context, session *mcp.ClientSession, tool string, arguments map[string]any) (string, error) {
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: arguments})
	if err != nil {
		return "", err
	}
	text := ""
	for _, content := range result.Content {
		if t, ok := content.(*mcp.TextContent); ok {
			text += t.Text
		}
	}
	if result.IsError {
		return text, errors.New(text)
	}
	structured, _ := json.Marshal(result.StructuredContent)
	return string(structured), nil
}

// writeCertificate writes cert.pem and key.pem into dir: a self-signed certificate for 127.0.0.1, which the remote MCP
// service serves TLS with in the suite (a resource is https).
func writeCertificate(dir string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0o600)
}

// trust makes the default transport trust the certificate in file (and nothing else) for TLS.
func trust(file string) error {
	if file == "" {
		return nil
	}
	text, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(text) {
		return errors.New(file + " holds no certificate")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	http.DefaultTransport = transport
	http.DefaultClient = &http.Client{Transport: transport}
	return nil
}

// runPerson makes the ID-JAG checks: a client without its secret is refused, and each client gets a token for ada
// and runs a command as ada through the MCP service.
func runPerson(ctx context.Context, o options, report func(string, error, string)) {
	status, challenge, _, err := exchangeIDJAG(o, o.basicClient, o.basicSecret+"x", false)
	if err == nil && (status != http.StatusUnauthorized || challenge != `Basic realm="shellsetu"`) {
		err = fmt.Errorf("%d %q", status, challenge)
	}
	report("idjag: a client with the wrong secret: 401 invalid_client with a Basic challenge", err, "")
	status, _, _, err = exchangeIDJAG(o, o.keyClient, "", false)
	if err == nil && status == http.StatusOK {
		err = errors.New("a token without client authentication")
	}
	report("idjag: an ID-JAG without client authentication is refused", err, "")
	for _, client := range []struct {
		id, secret string
		assertion  bool
	}{{o.basicClient, o.basicSecret, false}, {o.keyClient, "", true}} {
		name := "idjag: ada via " + client.id
		status, _, token, err := exchangeIDJAG(o, client.id, client.secret, client.assertion)
		if err == nil && status != http.StatusOK {
			err = fmt.Errorf("the relay answered %d", status)
		}
		if err != nil {
			report(name+": an access token", err, "")
			continue
		}
		report(name+": runs a command on the person's server", personRuns(ctx, o, token), "")
	}
}

// personRuns opens an MCP session with token and runs a command on the person's server.
func personRuns(ctx context.Context, o options, token string) error {
	session, err := connect(ctx, o.resource, token)
	if err != nil {
		return err
	}
	defer session.Close()
	ran, err := call(ctx, session, toolRun, map[string]any{argServer: o.person, argCommand: "echo person-was-here"})
	if err == nil && !strings.Contains(ran, "person-was-here") {
		err = fmt.Errorf("answered %s", ran)
	}
	return err
}

// exchangeIDJAG gets an ID-JAG for ada to client and exchanges it at the relay: with Basic and secret when one is
// given, with a client assertion when withAssertion is set, else with no client authentication. It answers the
// status, the challenge and the access token.
func exchangeIDJAG(o options, client, secret string, withAssertion bool) (int, string, string, error) {
	grant, err := minted(o.mint + "?idjag=" + url.QueryEscape(client) + "&resource=" + url.QueryEscape(o.resource))
	if err != nil {
		return 0, "", "", err
	}
	form := url.Values{formGrantType: {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {grant}, "resource": {o.resource}}
	if withAssertion {
		assertion, err := minted(o.mint + "?assertion=1")
		if err != nil {
			return 0, "", "", err
		}
		form.Set("client_id", client)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	}
	req, _ := http.NewRequest(http.MethodPost, strings.TrimSuffix(o.relay, "/")+tokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(url.QueryEscape(client), url.QueryEscape(secret))
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer response.Body.Close()
	var answer struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(io.LimitReader(response.Body, 4<<10)).Decode(&answer)
	return response.StatusCode, response.Header.Get("WWW-Authenticate"), answer.AccessToken, nil
}

// minted is what the stand-in minter answers at address.
func minted(address string) (string, error) {
	response, err := http.Get(address)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 16<<10))
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the minter answered %d: %s", response.StatusCode, body)
	}
	return string(body), nil
}

// runGateway makes the gateway mode checks: the relay has no token endpoint; the gateway's agent uses the tools on
// its mapped server only; a person via a client runs a command on their server.
func runGateway(ctx context.Context, o options, report func(string, error, string)) {
	response, err := http.PostForm(strings.TrimSuffix(o.relay, "/")+tokenPath, url.Values{formGrantType: {"x"}})
	if err == nil {
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			err = fmt.Errorf("the relay answered %d", response.StatusCode)
		}
	}
	report("gateway: the relay has no token endpoint", err, "")
	agent, err := minted(o.gateway + "/agent?resource=" + url.QueryEscape(o.resource))
	if err != nil {
		report("gateway: an agent's token", err, "")
		return
	}
	session, err := connect(ctx, o.resource, agent)
	if err != nil {
		report("gateway: an MCP session with the gateway agent's token", err, "")
		return
	}
	agentChecks(ctx, o, session, func(name string, err error, detail string) { report("gateway: "+name, err, detail) })
	session.Close()
	person, err := minted(o.gateway + "/person?client=e2e-gateway-app&resource=" + url.QueryEscape(o.resource))
	if err == nil {
		err = personRuns(ctx, o, person)
	}
	report("gateway: a person via a client runs a command on their server", err, "")
}
