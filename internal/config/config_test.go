package config

import (
	"path/filepath"
	"testing"
)

func TestConfigRoundTripAndBudgets(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "popcorn.yaml")

	cfg := DefaultDemoConfig("demo/cloudtrail_events.json")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.Budget.MaxPolicyBytes != 5120 {
		t.Fatalf("expected max_policy_bytes 5120, got %d", loaded.Budget.MaxPolicyBytes)
	}
	if loaded.Budget.HeadroomBytes != 200 {
		t.Fatalf("expected headroom_bytes 200, got %d", loaded.Budget.HeadroomBytes)
	}
	if loaded.Budget.EffectivePayloadBytes() != 4920 {
		t.Fatalf("expected effective payload 4920, got %d", loaded.Budget.EffectivePayloadBytes())
	}

	sandbox, err := loaded.Target("sandbox")
	if err != nil {
		t.Fatalf("Target(sandbox) failed: %v", err)
	}
	if got := sandbox.AvailableSlots("scp", loaded.Budget.MaxAttachments); got != 4 {
		t.Fatalf("expected 4 available SCP slots (5 - 1 FullAWSAccess), got %d", got)
	}
	if got := sandbox.AvailableSlots("rcp", loaded.Budget.MaxAttachments); got != 4 {
		t.Fatalf("expected 4 available RCP slots (5 - 1 RCPFullAWSAccess), got %d", got)
	}
}
