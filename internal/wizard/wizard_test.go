package wizard_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/popcornsecurity/popcorn/internal/wizard"
	"github.com/popcornsecurity/popcorn/skills"
)

func TestWizardFullInteractiveRolloutAndLadderPromotion(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "popcorn.yaml")

	// Session 1:
	// 1 -> init demo
	// Y -> confirm break-glass
	// 1 -> day-1-quick-wins
	// 1 -> waive network-ci
	// neteng@acme.com -> owner
	// SEC-777 -> ticket
	// Y -> confirm Pre-Flight Safety Receipt & write Terraform
	input1 := strings.Join([]string{
		"1",
		"Y",
		"1",
		"1",
		"neteng@acme.com",
		"SEC-777",
		"Y",
	}, "\n") + "\n"

	var out1 bytes.Buffer
	if err := wizard.Run(context.Background(), cfgPath, skills.PopcornSkillMarkdown, strings.NewReader(input1), &out1); err != nil {
		t.Fatalf("Wizard session 1 failed: %v\nOutput:\n%s", err, out1.String())
	}

	rendered := out1.String()
	if !strings.Contains(rendered, "POPCORN PRE-FLIGHT SAFETY RECEIPT") {
		t.Fatalf("expected Pre-Flight Safety Receipt in wizard output:\n%s", rendered)
	}
	if _, err := os.Stat(filepath.Join(tmp, "popcorn_guardrails", "policies.tf")); err != nil {
		t.Fatalf("expected generated policies.tf: %v", err)
	}

	// Session 2 ("Welcome back!" -> Promote sandbox pack to production, where network-ci has 0 hits -> straight to Pre-Flight & PR!)
	// 1 -> promote sandbox to production
	// Y -> confirm the new target and recovery principals
	// Y -> write production Terraform
	input2 := "1\nY\nY\n"
	var out2 bytes.Buffer
	if err := wizard.Run(context.Background(), cfgPath, skills.PopcornSkillMarkdown, strings.NewReader(input2), &out2); err != nil {
		t.Fatalf("Wizard session 2 (promotion to production) failed: %v\nOutput:\n%s", err, out2.String())
	}
	if !strings.Contains(out2.String(), "Welcome back!") || !strings.Contains(out2.String(), "Production OU") {
		t.Fatalf("expected Welcome back & Production OU in session 2 output:\n%s", out2.String())
	}
}

func TestWizardRequiresExplicitDecisions(t *testing.T) {
	for _, input := range []string{"\n", "oops\n", "1\n\n", "1\ny\n\n", "1\ny\n1\n\n", "1\ny\n1\ninvalid\n", "1\ny\n1\n1\n\n", "1\ny\n1\n1\nteam\n\n", "1\ny\n1\n1\nteam\nABC-1\n\n"} {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "popcorn.yaml")
		var out bytes.Buffer
		if err := wizard.Run(context.Background(), cfg, "", strings.NewReader(input), &out); err != nil {
			t.Fatalf("input %q: %v", input, err)
		}
		if !strings.HasPrefix(input, "1") {
			if _, err := os.Stat(cfg); !os.IsNotExist(err) {
				t.Fatal("unexpected workspace")
			}
		}
		if files, _ := os.ReadDir(filepath.Join(dir, "waivers")); len(files) > 0 && !strings.Contains(input, "ABC-1") {
			t.Fatalf("unexpected exception for %q", input)
		}
		if _, err := os.Stat(filepath.Join(dir, "popcorn_guardrails")); !os.IsNotExist(err) {
			t.Fatal("unexpected Terraform write")
		}
	}
}
