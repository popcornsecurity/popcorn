package app_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/popcornsecurity/popcorn/internal/app"
	"github.com/popcornsecurity/popcorn/internal/waiver"
)

func TestFiveStepGuidedRolloutStateMachine(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "popcorn.yaml")
	fixedNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	_, err := app.InitWorkspace(ctx, app.InitOptions{
		ConfigPath:            cfgPath,
		Demo:                  true,
		InstallSkill:          true,
		InstallGitHubWorkflow: true,
		EmbeddedSkill:         "# /popcorn skill test",
		Now:                   fixedNow,
	})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	svc, err := app.Open(ctx, app.Options{
		ConfigPath: cfgPath,
		Now:        func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Step 1: Safety Setup
	st1, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status 1: %v", err)
	}
	if st1.Checkpoint != app.CheckpointSafetySetup || st1.CheckpointNumber != 1 {
		t.Fatalf("expected Checkpoint 1, got %s (%d)", st1.Checkpoint, st1.CheckpointNumber)
	}

	confirmed := true
	if err := svc.Configure(app.ConfigureUpdate{SafetyConfirmed: &confirmed}); err != nil {
		t.Fatalf("Configure safety: %v", err)
	}

	// Step 2: Scope & Goal
	st2, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status 2: %v", err)
	}
	if st2.Checkpoint != app.CheckpointScopeAndGoal || st2.CheckpointNumber != 2 {
		t.Fatalf("expected Checkpoint 2, got %s", st2.Checkpoint)
	}

	if err := svc.Configure(app.ConfigureUpdate{Packs: []string{"day-1-quick-wins"}}); err != nil {
		t.Fatalf("Configure pack: %v", err)
	}

	// Step 3/4: Simulation auto-runs and surfaces 1 Conflict Card (network-ci on block-default-vpc-creation) + 3 clean rules
	st4, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status 4: %v", err)
	}
	if st4.Checkpoint != app.CheckpointResolveHits || st4.UnresolvedCount != 1 || st4.CleanRuleCount != 3 {
		t.Fatalf("expected Checkpoint 4 with 1 conflict and 3 clean rules, got %+v", st4)
	}
	if st4.NextConflictCard == nil || st4.NextConflictCard.KernelID != "aws/block-default-vpc-creation" {
		t.Fatalf("unexpected conflict card: %+v", st4.NextConflictCard)
	}

	// Grant 30-day waiver for network-ci
	_, _, err = svc.DraftWaiver(waiver.DraftInput{
		KernelID:   st4.NextConflictCard.KernelID,
		Principals: st4.NextConflictCard.SuggestedPrincipals,
		Owner:      "neteng@example.com",
		Ticket:     "SEC-404",
	}, false)
	if err != nil {
		t.Fatalf("DraftWaiver: %v", err)
	}

	// Step 5: Pre-Flight & PR
	st5, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status 5: %v", err)
	}
	if st5.Checkpoint != app.CheckpointPreflightPR {
		t.Fatalf("expected Checkpoint 5 preflight, got %s", st5.Checkpoint)
	}

	receipt, written, err := svc.Compile(app.CompileRequest{WithAlerting: true})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(written) == 0 || receipt.SCPSlotsUsed != 1 {
		t.Fatalf("unexpected compile output: written=%v slots=%d", written, receipt.SCPSlotsUsed)
	}

	// Verify --check succeeds
	if _, _, err := svc.Compile(app.CompileRequest{CheckOnly: true, WithAlerting: true}); err != nil {
		t.Fatalf("Compile CheckOnly failed: %v", err)
	}

	// Returning user sees Welcome Back Rollout Ladder
	stLadder, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status Ladder: %v", err)
	}
	if stLadder.Checkpoint != app.CheckpointRolloutLadder {
		t.Fatalf("expected rollout_ladder after compilation, got %s", stLadder.Checkpoint)
	}
}
