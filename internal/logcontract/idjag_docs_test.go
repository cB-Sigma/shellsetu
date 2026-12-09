package logcontract

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestEveryIDJAGRefusalIsInTheTroubleshooting: each refusal reason of ID-JAG's (oauth-wag's idjag and cimd packages,
// and the relay's own), each code the relay answers a person via a client with, and each ID-JAG log line, is in the
// GUIDE's ID-JAG troubleshooting, as `code`.
func TestEveryIDJAGRefusalIsInTheTroubleshooting(t *testing.T) {
	section := guideSection(t, "Troubleshooting ID-JAG")
	module := moduleDir(t, "github.com/cB-Sigma/oauth-wag/go")
	reason := regexp.MustCompile(`^Reason[A-Z]`)
	codes := append(namedStrings(t, filepath.Join(module, "idjag"), reason), namedStrings(t, filepath.Join(module, "cimd"), reason)...)
	codes = append(codes, namedStrings(t, repoRoot+"/internal/agentauth", regexp.MustCompile(`^Reason(IDJAGOff|Client|ResourceNotRelays)`))...)
	codes = append(codes, namedStrings(t, repoRoot+"/internal/http", regexp.MustCompile(`^(codeViaClient|codeClientCertificates)`))...)
	codes = append(codes, "invalid_client", "access_denied", "sign_in_required")
	if len(codes) < 25 {
		t.Fatalf("found only %d codes: is the scan looking at the code?", len(codes))
	}
	for _, code := range codes {
		if !strings.Contains(section, "`"+code+"`") {
			t.Errorf("the troubleshooting does not explain `%s`", code)
		}
	}
	for _, message := range logLinesOf(t, "## People acting through a client (ID-JAG)") {
		if !strings.Contains(section, "`"+message+"`") {
			t.Errorf("the troubleshooting does not explain the log line %q", message)
		}
	}
}

// logLinesOf are the messages docs/LOGS.md documents under the ## heading.
func logLinesOf(t *testing.T, heading string) []string {
	t.Helper()
	logs, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	var messages []string
	in := false
	for _, line := range strings.Split(string(logs), "\n") {
		switch {
		case strings.HasPrefix(line, "## "):
			in = line == heading
		case in && strings.HasPrefix(line, "### `"):
			messages = append(messages, strings.TrimSuffix(strings.TrimPrefix(line, "### `"), "`"))
		}
	}
	if len(messages) < 5 {
		t.Fatalf("found only %d log lines under %q in LOGS.md", len(messages), heading)
	}
	return messages
}
