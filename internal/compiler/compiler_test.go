package compiler_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/popcornsecurity/popcorn/internal/compiler"
	"github.com/popcornsecurity/popcorn/internal/config"
	"github.com/popcornsecurity/popcorn/internal/kernel"
	"github.com/popcornsecurity/popcorn/internal/terraform"
	"github.com/popcornsecurity/popcorn/internal/waiver"
	popcornkernels "github.com/popcornsecurity/popcorn/popcorn-kernels"
)

func TestCompilerLockoutBinPackingAndTerraformCheck(t *testing.T) {
	cat, err := kernel.LoadCatalogFromFS(popcornkernels.FS)
	if err != nil {
		t.Fatalf("LoadCatalogFromFS: %v", err)
	}

	cfg := config.DefaultDemoConfig("demo/cloudtrail_events.json")
	sandbox, _ := cfg.Target("sandbox")

	tmp := t.TempDir()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	_, _, err = waiver.WriteDraft(filepath.Join(tmp, "waivers"), waiver.DraftInput{
		ID:         "sandbox-network-ci",
		KernelID:   "aws/block-default-vpc-creation",
		Targets:    []string{"sandbox"},
		Principals: []string{"arn:aws:iam::111122223333:role/network-ci"},
		Owner:      "neteng@example.com",
		Ticket:     "SEC-101",
		Now:        now,
	})
	if err != nil {
		t.Fatal(err)
	}
	ws, err := waiver.LoadDir(filepath.Join(tmp, "waivers"), now)
	if err != nil {
		t.Fatal(err)
	}

	allStarter, err := cat.ListKernels("")
	if err != nil {
		t.Fatal(err)
	}

	out, err := compiler.Compile(compiler.CompileInput{
		Target:               *sandbox,
		Kernels:              allStarter,
		Parameters:           cfg.EffectiveParameters("sandbox"),
		ActiveWaivers:        ws,
		BreakGlassPrincipals: cfg.BreakGlassPrincipals,
		Budget:               cfg.Budget,
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if !out.BreakGlassVerified {
		t.Fatalf("expected BreakGlassVerified=true")
	}
	if out.SCPSlotsUsed != 2 || out.RCPSlotsUsed != 1 {
		t.Fatalf("expected all 29 kernels (~7.4KB) to pack into 2 SCP slots + 1 RCP slot, got scp=%d rcp=%d", out.SCPSlotsUsed, out.RCPSlotsUsed)
	}
	for _, p := range out.Policies {
		if p.ByteLength > cfg.Budget.EffectivePayloadBytes() {
			t.Fatalf("policy %s byte length %d exceeded 4920 payload budget", p.Name, p.ByteLength)
		}
	}
	foundWaiver := false
	for _, p := range out.Policies {
		if strings.Contains(p.MinifiedJSON, "arn:aws:iam::111122223333:role/network-ci") {
			foundWaiver = true
		}
	}
	if !foundWaiver {
		t.Fatalf("expected waiver ArnNotLike principal injected into compiled SCP JSON")
	}

	// Verify lockout check catches dangerous sts:AssumeRole deny
	badKernel, err := kernel.ParseKernel(`---
id: aws/bad-lockout
title: Dangerous Lockout Rule
provider: aws
target: scp
category: identity
confidence: Exact
severity: critical
byte_cost: 49
---
# Dangerous Lockout Rule
Blocks everything.
## Policy Statement
`+"```json policy\n{\"Effect\":\"Deny\",\"Action\":\"sts:*\",\"Resource\":\"*\"}\n```\n"+`
## Dry-Run Matcher
`+"```sql matcher\nerrorCode IS NULL AND eventSource = 'sts.amazonaws.com'\n```\n"+`
## Rollout Playbook
- Test lockout detection.
`, "bad/SKILL.md")
	if err != nil {
		t.Fatalf("ParseKernel badKernel: %v", err)
	}

	_, lockoutErr := compiler.Compile(compiler.CompileInput{
		Target:               *sandbox,
		Kernels:              []*kernel.Kernel{badKernel},
		BreakGlassPrincipals: cfg.BreakGlassPrincipals,
		Budget:               cfg.Budget,
	})
	if lockoutErr == nil || !strings.Contains(lockoutErr.Error(), "admin lockout check failed") {
		t.Fatalf("expected lockout failure for sts:* deny, got: %v", lockoutErr)
	}

	// Render Terraform + Alerting and verify CheckModule
	tfDir := filepath.Join(tmp, "popcorn_guardrails")
	files, err := terraform.RenderModule(out, terraform.RenderOptions{WithAlerting: true})
	if err != nil {
		t.Fatalf("RenderModule: %v", err)
	}
	if _, err := terraform.WriteModule(tfDir, files); err != nil {
		t.Fatalf("WriteModule: %v", err)
	}
	diffs, err := terraform.CheckModule(tfDir, files)
	if err != nil || len(diffs) != 0 {
		t.Fatalf("expected clean CheckModule, got diffs=%v err=%v", diffs, err)
	}
}
