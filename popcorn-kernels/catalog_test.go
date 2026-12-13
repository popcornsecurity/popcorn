package popcornkernels_test

import (
	"testing"

	"github.com/popcornsecurity/popcorn/internal/compiler"
	"github.com/popcornsecurity/popcorn/internal/config"
	"github.com/popcornsecurity/popcorn/internal/kernel"
	popcornkernels "github.com/popcornsecurity/popcorn/popcorn-kernels"
)

func TestFullCatalogFixturesAndTop25BinPacking(t *testing.T) {
	cat, err := kernel.LoadCatalogFromFS(popcornkernels.FS)
	if err != nil {
		t.Fatalf("LoadCatalogFromFS failed: %v", err)
	}
	all, err := cat.ListKernels("")
	if err != nil {
		t.Fatalf("ListKernels failed: %v", err)
	}
	if len(all) != 29 {
		t.Fatalf("expected 29 total Kernels (25 SCP + 4 RCP), got %d", len(all))
	}

	top25, err := cat.ListKernels("aws-top-25")
	if err != nil || len(top25) != 25 {
		t.Fatalf("expected 25 Kernels in aws-top-25, got %d (err=%v)", len(top25), err)
	}
	rcpPreview, err := cat.ListKernels("aws-rcp-preview")
	if err != nil || len(rcpPreview) != 4 {
		t.Fatalf("expected 4 Kernels in aws-rcp-preview, got %d (err=%v)", len(rcpPreview), err)
	}

	// Execute every Kernel's DuckDB fixture test suite (140+ fixture cases)
	reports, err := kernel.RunAllFixtures(cat)
	if err != nil {
		t.Fatalf("RunAllFixtures failed: %v", err)
	}
	totalCases := 0
	for _, r := range reports {
		totalCases += r.CasesPassed
	}
	t.Logf("Verified all %d Kernels across %d DuckDB fixture test cases", len(reports), totalCases)

	// Verify all 25 SCP Kernels + all 4 RCP Preview Kernels compile, pass break-glass lockout checks,
	// and pack comfortably inside Popcorn v1's conservative 5,120B (200B headroom = 4,920B) / 4-slot budget!
	cfg := config.DefaultDemoConfig("demo/cloudtrail_events.json")
	sandbox, _ := cfg.Target("sandbox")
	compiled, err := compiler.Compile(compiler.CompileInput{
		Target:               *sandbox,
		Kernels:              all,
		Parameters:           cfg.EffectiveParameters("sandbox"),
		BreakGlassPrincipals: cfg.BreakGlassPrincipals,
		Budget:               cfg.Budget,
	})
	if err != nil {
		t.Fatalf("Compile all 29 Kernels failed: %v", err)
	}
	t.Logf("Packed 25 SCP Kernels into %d/%d SCP slots and 4 RCP Kernels into %d/%d RCP slots (%d total bytes)",
		compiled.SCPSlotsUsed, compiled.SCPSlotsAvailable, compiled.RCPSlotsUsed, compiled.RCPSlotsAvailable, compiled.TotalBytesUsed)
}
