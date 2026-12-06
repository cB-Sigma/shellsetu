package events

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/logcontract"
)

// TestTheDroppedLineMatchesDocsLOGS: the warning for a dropped event, with a status and with an error, against
// docs/LOGS.md.
func TestTheDroppedLineMatchesDocsLOGS(t *testing.T) {
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	refusing, logs := newWebhook(t, &receiver{answers: []int{http.StatusGone}}, Options{})
	refusing.Emit(sample())
	waitFor(t, "the dropped line", func() bool { return strings.Contains(logs.String(), LogDropped) })
	unreachable := New(Options{URL: "http://127.0.0.1:1/", Logger: refusing.options.Logger, Attempts: 1})
	unreachable.Emit(sample())
	waitFor(t, "the second dropped line", func() bool { return strings.Count(logs.String(), LogDropped) == 2 })
	unreachable.Close(t.Context())
	seen := logcontract.Seen{}
	for _, problem := range doc.Check(logs.String(), seen) {
		t.Error(problem)
	}
	for _, missing := range doc.Missing(seen, LogDropped) {
		t.Errorf("not produced: %s", missing)
	}
}
