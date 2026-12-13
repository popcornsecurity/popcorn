package waiver_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/popcornsecurity/popcorn/internal/waiver"
)

func TestWaiverLifecycleAndValidation(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	// 1. Draft valid 30-day waiver
	w, path, err := waiver.WriteDraft(tmp, waiver.DraftInput{
		ID:         "sandbox-network-ci-vpc",
		KernelID:   "aws/block-default-vpc-creation",
		Targets:    []string{"sandbox"},
		Principals: []string{"arn:aws:iam::111122223333:role/network-ci"},
		Owner:      "neteng@example.com",
		Ticket:     "SEC-101",
		Now:        now,
	})
	if err != nil {
		t.Fatalf("WriteDraft failed: %v", err)
	}
	if w.IsExpired(now) {
		t.Fatalf("newly drafted waiver should not be expired")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected waiver file at %s", path)
	}

	// 2. Write an already-expired waiver
	expiredYAML := `id: old-expired-waiver
kernel: aws/protect-cloudtrail
targets: [sandbox]
principals:
  - arn:aws:iam::111122223333:role/legacy-migrator
owner: secops@example.com
ticket: SEC-050
reason: Old migration
expires_at: 2026-11-01T00:00:00Z
`
	if err := os.WriteFile(filepath.Join(tmp, "old-expired-waiver.yaml"), []byte(expiredYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	ws, err := waiver.LoadDir(tmp, now)
	if err != nil {
		t.Fatalf("LoadDir failed: %v", err)
	}
	if len(ws.Active) != 1 || ws.Active[0].ID != "sandbox-network-ci-vpc" {
		t.Fatalf("expected 1 active waiver, got %+v", ws.Active)
	}
	if len(ws.Expired) != 1 || ws.Expired[0].ID != "old-expired-waiver" {
		t.Fatalf("expected 1 expired waiver, got %+v", ws.Expired)
	}

	// 3. Reject unscoped wildcard principal
	_, _, err = waiver.WriteDraft(tmp, waiver.DraftInput{
		ID:         "bad-wildcard",
		KernelID:   "aws/protect-cloudtrail",
		Principals: []string{"*"},
		Owner:      "secops@example.com",
		Ticket:     "SEC-999",
		Now:        now,
	})
	if err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("expected wildcard rejection error, got %v", err)
	}
}
