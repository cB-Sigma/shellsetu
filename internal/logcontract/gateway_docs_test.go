package logcontract

import (
	"regexp"
	"strings"
	"testing"
)

// TestEveryGatewayRefusalIsInTheTroubleshooting: each reason a gateway token is refused for, and each gateway mode log
// line, is in the GUIDE's gateway troubleshooting.
func TestEveryGatewayRefusalIsInTheTroubleshooting(t *testing.T) {
	section := guideSection(t, "Troubleshooting gateway mode")
	reasons := namedStrings(t, repoRoot+"/internal/agentauth", regexp.MustCompile(`^gateway(Malformed|KeyUnknown|KeysDown|Signature|ClaimsBad|Audience|Expired|Shape|AgentNotMapped|PersonUnlinked)$`))
	if len(reasons) != 10 {
		t.Fatalf("found %d reasons: is the scan looking at the code?", len(reasons))
	}
	for _, reason := range reasons {
		if !strings.Contains(section, "`"+reason+"`") {
			t.Errorf("the troubleshooting does not explain `%s`", reason)
		}
	}
	for _, message := range logLinesOf(t, "## WAG through wag-gateway") {
		if !strings.Contains(section, "`"+message+"`") {
			t.Errorf("the troubleshooting does not explain the log line %q", message)
		}
	}
}
