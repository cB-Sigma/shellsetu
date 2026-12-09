package logcontract

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/cb-sigma/shellsetu/internal/agentauth"
	"github.com/cb-sigma/shellsetu/internal/cli/mcphttp"
	"github.com/cb-sigma/shellsetu/internal/config"
)

// guidePath is the guide whose WAG section is checked here.
const guidePath = repoRoot + "/docs/GUIDE.md"

// guideSection is the text of the GUIDE's #### section called heading, up to the next heading of that level or above.
func guideSection(t *testing.T, heading string) string {
	t.Helper()
	guide, err := os.ReadFile(guidePath)
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(guide), "\n#### "+heading+"\n")
	if start < 0 {
		t.Fatalf("the GUIDE has no section %q", heading)
	}
	rest := string(guide)[start+1:]
	if end := regexp.MustCompile(`\n#{2,4} `).FindStringIndex(rest[1:]); end != nil {
		rest = rest[:end[0]+1]
	}
	return rest
}

// codeBlocks are a section's fenced blocks of language lang, in order.
func codeBlocks(section, lang string) []string {
	var blocks []string
	for _, found := range regexp.MustCompile("(?s)```"+lang+"\n(.*?)```").FindAllStringSubmatch(section, -1) {
		blocks = append(blocks, found[1])
	}
	return blocks
}

// blockWith is the first of blocks that holds text.
func blockWith(t *testing.T, blocks []string, text string) string {
	t.Helper()
	for _, block := range blocks {
		if strings.Contains(block, text) {
			return block
		}
	}
	t.Fatalf("no block holds %q", text)
	return ""
}

// settingsOf reads a block of KEY=value lines (comments and blank lines aside).
func settingsOf(block string) map[string]string {
	settings := map[string]string{}
	for _, line := range strings.Split(block, "\n") {
		line, _, _ = strings.Cut(line, "#")
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			settings[key] = strings.TrimSpace(value)
		}
	}
	return settings
}

// keyFiles writes the relay's signing key and the CA key the worked example makes, and answers their paths.
func keyFiles(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(signing)
	signingFile := filepath.Join(dir, "relay-signing.pem")
	if err := os.WriteFile(signingFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	_, ca, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(ca, "shellsetu-ca")
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca_key")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return signingFile, caFile
}

// TestTheWorkedExampleIsWhatTheRelayAndTheServiceTake: the GUIDE's worked example, its settings and WAG_CONFIG as
// written (with the files it makes put elsewhere), loads with WAG on and no warning, and its MCP service's command
// line is one the service takes; the token request names the relay's token endpoint and the service's resource.
func TestTheWorkedExampleIsWhatTheRelayAndTheServiceTake(t *testing.T) {
	section := guideSection(t, "A worked example")
	settings := settingsOf(blockWith(t, codeBlocks(section, "sh"), "WAG_ACCESS=on"))
	wagFile := filepath.Join(t.TempDir(), "wag.json")
	if err := os.WriteFile(wagFile, []byte(codeBlocks(section, "json")[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	signingFile, caFile := keyFiles(t)
	settings["WAG_CONFIG"], settings["LOCAL_CA_KEY_FILE"], settings["RELAY_SIGNING_KEY"] = wagFile, caFile, "file:"+signingFile
	cfg, warnings := config.Load(func(key string) string { return settings[key] })
	if len(warnings) != 0 || cfg.WAG == nil {
		t.Fatalf("the worked example does not load: %q", warnings)
	}
	resource := strings.Join(cfg.WAG.RelayResources, ",")
	if len(cfg.WAG.Agents) != 2 || cfg.WAG.Agents[0].Name != "deploy" || cfg.WAG.Agents[1].Name != "oncall" || len(cfg.WAG.Registrations) != 2 || resource == "" {
		t.Errorf("WAG as loaded: %d agents, %d registrations, relay resources %q", len(cfg.WAG.Agents), len(cfg.WAG.Registrations), resource)
	}
	service := serviceSettings(t, blockWith(t, codeBlocks(section, "sh"), "mcp serve"))
	if service.Resource != resource {
		t.Errorf("the service's resource %q is not WAG_RELAY_RESOURCES %q", service.Resource, resource)
	}
	if err := service.WithDefaults().Check(); err != nil {
		t.Errorf("the service's command line: %v", err)
	}
	checkTenantPins(t, codeBlocks(section, "json")[0])
	hosts := blockWith(t, codeBlocks(section, "sh"), "shellsetu ssh")
	if !strings.Contains(hosts, "known_hosts/") || !strings.Contains(hosts, service.KnownHostsFile) {
		t.Errorf("the example does not make the known hosts file %s the service reads", service.KnownHostsFile)
	}
	exchange := blockWith(t, codeBlocks(section, "sh"), "oauth")
	for _, want := range []string{cfg.WAG.TokenEndpoint, agentauth.GrantTypeJWTBearer, "resource=" + resource, `"name":"run_command"`} {
		if !strings.Contains(exchange, want) {
			t.Errorf("the token request and tool call do not say %q", want)
		}
	}
}

// checkTenantPins: every registration of the example pins its customer's tenant.
func checkTenantPins(t *testing.T, file string) {
	t.Helper()
	var wag struct {
		Registrations []struct {
			ID     string `json:"id"`
			Tenant struct {
				Claim string `json:"claim"`
				Value string `json:"value"`
			} `json:"tenant"`
		} `json:"registrations"`
	}
	if err := json.Unmarshal([]byte(file), &wag); err != nil {
		t.Fatal(err)
	}
	for _, registration := range wag.Registrations {
		if registration.Tenant.Claim != "tenant" || registration.Tenant.Value == "" {
			t.Errorf("registration %q pins no tenant", registration.ID)
		}
	}
}

// serviceSettings reads `shellsetu mcp serve` flags from a command line.
func serviceSettings(t *testing.T, command string) mcphttp.Settings {
	t.Helper()
	words := strings.Fields(strings.ReplaceAll(command, "\\\n", " "))
	var s mcphttp.Settings
	fields := map[string]*string{"--http": &s.Listen, "--relay": &s.Relay, "--resource": &s.Resource, "--tls-cert": &s.TLSCert,
		"--tls-key": &s.TLSKey, "--known-hosts": &s.KnownHostsFile, "--authorization-server": &s.AuthorizationServer}
	for i := 0; i+1 < len(words); i++ {
		if field, ok := fields[words[i]]; ok {
			*field = words[i+1]
		}
	}
	s.Gateway = slices.Contains(words, "--gateway")
	return s
}

// namedStrings are the string constants of the Go files in dir whose names match name.
func namedStrings(t *testing.T, dir string, name *regexp.Regexp) []string {
	t.Helper()
	packages, err := parser.ParseDir(token.NewFileSet(), dir, func(info os.FileInfo) bool { return !strings.HasSuffix(info.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, pkg := range packages {
		ast.Inspect(pkg, func(node ast.Node) bool {
			spec, ok := node.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, ident := range spec.Names {
				if literal, ok := valueAt(spec, i); ok && name.MatchString(ident.Name) {
					values = append(values, literal)
				}
			}
			return true
		})
	}
	return values
}

// valueAt is the i-th value of spec when it is a string literal.
func valueAt(spec *ast.ValueSpec, i int) (string, bool) {
	if i >= len(spec.Values) {
		return "", false
	}
	literal, ok := spec.Values[i].(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(literal.Value)
	return value, err == nil
}

// moduleDir is where the go command has module path.
func moduleDir(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", path).Output()
	if err != nil {
		t.Skipf("go list %s: %v", path, err)
	}
	return strings.TrimSpace(string(out))
}

// TestEveryWAGRefusalIsInTheTroubleshooting: each refusal the token endpoint, the relay's agent API and the remote MCP
// service can give, and each of their log lines, is in the GUIDE's troubleshooting, as `code`.
func TestEveryWAGRefusalIsInTheTroubleshooting(t *testing.T) {
	section := guideSection(t, "Troubleshooting WAG")
	wagDir := filepath.Join(moduleDir(t, "github.com/cB-Sigma/oauth-wag/go"), "wag")
	codes := namedStrings(t, wagDir, regexp.MustCompile(`^(Reason|Code)[A-Z]`))
	codes = append(codes, namedStrings(t, repoRoot+"/internal/http", regexp.MustCompile(`^(codeAgent|codeUserNameReserved$|codeSignInRequired$)`))...)
	codes = append(codes, string(agentauth.ReasonAgentNotMapped), "request_invalid", "unsupported_grant_type")
	if len(codes) < 40 {
		t.Fatalf("found only %d codes: is the scan looking at the code?", len(codes))
	}
	for _, code := range codes {
		if !strings.Contains(section, "`"+code+"`") {
			t.Errorf("the troubleshooting does not explain `%s`", code)
		}
	}
	checkServiceStatuses(t, section)
	for _, message := range append(wagLogLines(t), "sign-in refused: the name is reserved for agents") {
		if !strings.Contains(section, "`"+message+"`") {
			t.Errorf("the troubleshooting does not explain the log line %q", message)
		}
	}
}

// sdkStatuses are the statuses the MCP SDK answers for the service: no or a bad token, another agent's session, a
// session that ended.
var sdkStatuses = []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound}

// statusNames are the net/http names the service's own code answers with.
var statusNames = map[string]int{"StatusBadRequest": http.StatusBadRequest, "StatusMisdirectedRequest": http.StatusMisdirectedRequest,
	"StatusTooManyRequests": http.StatusTooManyRequests, "StatusServiceUnavailable": http.StatusServiceUnavailable}

// httpStatus is the name of a net/http status other than 200 that node names (http.StatusXxx).
func httpStatus(node ast.Node) (string, bool) {
	selector, ok := node.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	pkg, ok := selector.X.(*ast.Ident)
	name := selector.Sel.Name
	return name, ok && pkg.Name == "http" && strings.HasPrefix(name, "Status") && name != "StatusOK"
}

// checkServiceStatuses: every status the remote MCP service answers a request with has a row in the troubleshooting.
func checkServiceStatuses(t *testing.T, section string) {
	t.Helper()
	statuses := append([]int{}, sdkStatuses...)
	packages, err := parser.ParseDir(token.NewFileSet(), repoRoot+"/internal/cli/mcphttp", func(info os.FileInfo) bool { return !strings.HasSuffix(info.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range packages {
		ast.Inspect(pkg, func(node ast.Node) bool {
			if name, ok := httpStatus(node); ok {
				status, known := statusNames[name]
				if !known {
					t.Errorf("the service answers %s, which this test does not know", name)
				}
				statuses = append(statuses, status)
			}
			return true
		})
	}
	service := section[strings.Index(section, "**The MCP service:**"):]
	for _, status := range statuses {
		if !strings.Contains(service, "\n| "+strconv.Itoa(status)+" |") {
			t.Errorf("the MCP service's table has no row for %d", status)
		}
	}
}

// wagLogLines are the messages LOGS.md documents under "AI agents with WAG" and "The remote MCP service".
func wagLogLines(t *testing.T) []string {
	t.Helper()
	logs, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	var messages []string
	inWAG := false
	for _, line := range strings.Split(string(logs), "\n") {
		switch {
		case strings.HasPrefix(line, "## "):
			inWAG = line == "## AI agents with WAG" || line == "## The remote MCP service"
		case inWAG && strings.HasPrefix(line, "### `"):
			messages = append(messages, strings.TrimSuffix(strings.TrimPrefix(line, "### `"), "`"))
		}
	}
	if len(messages) < 10 {
		t.Fatalf("found only %d WAG log lines in LOGS.md", len(messages))
	}
	return messages
}
