package httpapi

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/cb-sigma/shellsetu/internal/accessapi"
)

// exampleToken is the static token the relay and the reference access service share in this test.
const exampleToken = "example-token-0123456789abcdef0123456789abcdef"

// exampleConfig lets the test user open one of two servers.
const exampleConfig = `
servers:
  - id: srv-0042
    name: web-1
    host: 100.64.0.20
  - id: srv-0043
    name: db-1
    host: 100.64.0.21
groups:
  ops: [` + testUser + `]
rules:
  - groups: [ops]
    servers: [web-1]
`

// TestTheReferenceAccessServiceWorksWithTheRelay builds examples/access-service (its own module, which imports
// nothing of the relay) and puts it behind the relay with a static token: the host list, a ticket, a carried session
// and its end in a heartbeat all go through the four operations of the OpenAPI document.
func TestTheReferenceAccessServiceWorksWithTheRelay(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the example service")
	}
	address, output := startExampleService(t)
	s := newSignedIn(t, signedInOptions{heartbeatEvery: 30 * time.Millisecond, wrap: func(Directory) Directory {
		return accessapi.New(accessapi.Options{APIURL: "http://" + address, Token: func() string { return exampleToken }})
	}})

	status, body := s.request(http.MethodGet, targetsPath, s.issuer.UserToken(), "")
	listed, _ := body["targets"].([]any)
	if status != http.StatusOK || len(listed) != 1 || listed[0].(map[string]any)["id"] != "srv-0042" {
		t.Fatalf("targets: %d %v\n%s", status, body, output)
	}
	if status, body := s.ticketAnswer("srv-0043"); status != http.StatusForbidden || body["reason"] != "NOT_REACHABLE" {
		t.Errorf("a server the rules do not allow: %d %v", status, body)
	}
	socket := s.open("srv-0042")
	_ = socket.Close(websocket.StatusNormalClosure, "")
	waitFor(t, output, `"msg":"session ended"`)
	if !strings.Contains(output.String(), `"msg":"session opened"`) || !strings.Contains(output.String(), `"reason":"CLIENT_CLOSED"`) {
		t.Errorf("the service's record:\n%s", output)
	}
}

// startExampleService builds and starts the reference service on a free port, and returns its address and output.
func startExampleService(t *testing.T) (string, *lockedBuffer) {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command to build the example with")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "access-service")
	build := exec.Command(goTool, "build", "-o", binary, ".")
	build.Dir = filepath.Join("..", "..", "examples", "access-service")
	build.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the example: %v\n%s", err, out)
	}
	config := filepath.Join(dir, "access.yaml")
	if err := os.WriteFile(config, []byte(exampleConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	address := freeAddress(t)
	output := &lockedBuffer{}
	service := exec.Command(binary)
	service.Env = append(os.Environ(), "ACCESS_API_TOKEN="+exampleToken, "CONFIG="+config, "LISTEN="+address)
	service.Stdout, service.Stderr = output, output
	if err := service.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = service.Process.Kill()
		_ = service.Wait()
	})
	waitFor(t, output, `"msg":"listening"`)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if conn, err := net.Dial("tcp", address); err == nil {
			_ = conn.Close()
			return address, output
		}
		if time.Now().After(deadline) {
			t.Fatalf("the example does not listen at %s:\n%s", address, output)
		}
	}
}

// freeAddress is a local address nothing listens on now.
func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

// waitFor waits until output holds text.
func waitFor(t *testing.T, output *lockedBuffer, text string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for !strings.Contains(output.String(), text) {
		if ctx.Err() != nil {
			t.Fatalf("no %s in:\n%s", text, output)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
