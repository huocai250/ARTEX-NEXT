package next

import (
	"testing"

	"github.com/Autumn-27/artex/config"
)

// The settings-center contract is about real readers, not only an overlay
// stored on disk. Update a running manager's environment overlay and verify
// the same execution-mode manager immediately resolves the new admission caps.
func TestRuntimeSettingsHotBudgetUpdateReachesRealReader(t *testing.T) {
	for name, value := range map[string]string{
		"ARTEX_NEXT_BUDGET_SAVER_TOKENS":    "120000",
		"ARTEX_NEXT_BUDGET_SAVER_OUTPUT":    "2048",
		"ARTEX_NEXT_BUDGET_SAVER_COST":      "0.20",
		"ARTEX_NEXT_BUDGET_BALANCED_TOKENS": "800000",
		"ARTEX_NEXT_BUDGET_BALANCED_OUTPUT": "8192",
		"ARTEX_NEXT_BUDGET_BALANCED_COST":   "2.00",
	} {
		t.Setenv(name, value)
	}
	manager := NewExecutionModeManager(ModeFast)
	if mode, err := manager.SetBudget(BudgetBalanced, "test"); err != nil || mode != BudgetBalanced {
		t.Fatalf("set budget mode=%q err=%v", mode, err)
	}
	if before := manager.BudgetLimits(); before.MaxTokensPerTask != 800000 || before.MaxOutputTokens != 8192 || before.MaxCostPerTask != 2 {
		t.Fatalf("unexpected baseline limits: %+v", before)
	}

	settings := config.NewRuntimeSettings(t.TempDir())
	if err := settings.Load(); err != nil {
		t.Fatal(err)
	}
	value := func(s string) *string { return &s }
	view, err := settings.Update(0, map[string]*string{
		"ARTEX_NEXT_BUDGET_BALANCED_TOKENS": value("640000"),
		"ARTEX_NEXT_BUDGET_BALANCED_OUTPUT": value("4096"),
		"ARTEX_NEXT_BUDGET_BALANCED_COST":   value("1.25"),
	})
	if err != nil {
		t.Fatalf("update live budget: %v", err)
	}
	if view.Revision != 1 {
		t.Fatalf("revision=%d, want 1", view.Revision)
	}
	after := manager.BudgetLimits()
	if after.MaxTokensPerTask != 640000 || after.MaxOutputTokens != 4096 || after.MaxCostPerTask != 1.25 {
		t.Fatalf("real reader did not observe hot update: %+v", after)
	}

	// Profiles advertised by the HTTP snapshot must agree with admission, not
	// keep serving startup values that contradict the limits actually enforced.
	snapshot := manager.BudgetSnapshot()
	found := false
	for _, profile := range snapshot.Profiles {
		if profile.ID != BudgetBalanced {
			continue
		}
		found = true
		if profile.Limits != after {
			t.Fatalf("snapshot profile=%+v, admission limits=%+v", profile.Limits, after)
		}
	}
	if !found {
		t.Fatal("balanced profile missing from snapshot")
	}

	// A malformed hot value is rejected before setenv; the reader must keep
	// using the previously saved, functioning limits.
	if _, err := settings.Update(1, map[string]*string{
		"ARTEX_NEXT_BUDGET_BALANCED_COST": value("-1"),
	}); err == nil {
		t.Fatal("negative live cost was accepted")
	}
	if kept := manager.BudgetLimits(); kept != after {
		t.Fatalf("rejected update changed admission limits: before=%+v after=%+v", after, kept)
	}
}
