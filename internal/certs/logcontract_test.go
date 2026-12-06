package certs

import (
	"context"
	"log/slog"
	"testing"

	"github.com/cb-sigma/shellsetu/internal/logcontract"
)

// TestTheCheckLinesMatchDocsLOGS: the issuer check's lines, reachable and unreachable, as JSON, against docs/LOGS.md.
func TestTheCheckLinesMatchDocsLOGS(t *testing.T) {
	doc, err := logcontract.Load("../../docs/LOGS.md")
	if err != nil {
		t.Fatal(err)
	}
	vault, addr := fakeVault(t)
	logs := &lockedBuffer{}
	service := NewService(vaultAt(addr, nil), slog.New(slog.NewJSONHandler(logs, nil)))
	service.CheckNow(context.Background())
	vault.SetDown(true)
	service.CheckNow(context.Background())
	seen := logcontract.Seen{}
	for _, problem := range doc.Check(logs.String(), seen) {
		t.Error(problem)
	}
	for _, missing := range doc.Missing(seen, "certificate issuer reachable", "certificate issuer unreachable") {
		t.Errorf("not produced: %s", missing)
	}
}
