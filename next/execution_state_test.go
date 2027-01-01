package next

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type memoryExecutionState struct {
	policy         PersistedExecutionPolicy
	hasPolicy      bool
	usage          map[string]BudgetUsage
	failPolicySave bool
}

func newMemoryExecutionState() *memoryExecutionState {
	return &memoryExecutionState{usage: map[string]BudgetUsage{}}
}

func (m *memoryExecutionState) SaveExecutionPolicy(_ context.Context, p PersistedExecutionPolicy) error {
	if m.failPolicySave {
		return errors.New("injected policy write failure")
	}
	m.policy, m.hasPolicy = p, true
	return nil
}

func (m *memoryExecutionState) LoadExecutionPolicy(_ context.Context) (PersistedExecutionPolicy, bool, error) {
	return m.policy, m.hasPolicy, nil
}

func (m *memoryExecutionState) ListBudgetUsage(_ context.Context) ([]BudgetUsage, error) {
	out := make([]BudgetUsage, 0, len(m.usage))
	for _, u := range m.usage {
		out = append(out, u)
	}
	return out, nil
}

func (m *memoryExecutionState) SaveBudgetUsage(_ context.Context, u BudgetUsage) error {
	m.usage[u.TaskID] = u
	return nil
}

func (m *memoryExecutionState) DeleteBudgetUsage(_ context.Context, taskID string) error {
	if taskID == "" {
		m.usage = map[string]BudgetUsage{}
	} else {
		delete(m.usage, taskID)
	}
	return nil
}

func TestExecutionPolicySurvivesRestartAndLeavesUnlimitedForBalanced(t *testing.T) {
	ctx := context.Background()
	store := newMemoryExecutionState()
	first := NewExecutionModeManager(ModeFast)
	if err := first.RestorePersistedState(ctx, store); err != nil {
		t.Fatal(err)
	}
	if first.Mode() != ModeFast || first.BudgetMode() != BudgetBalanced {
		t.Fatalf("fresh policy = %s/%s", first.Mode(), first.BudgetMode())
	}
	if mode, budget, err := first.UpdatePolicy(ModeUltimate, nil, "alice"); err != nil || mode != ModeUltimate || budget != BudgetMax {
		t.Fatalf("ultimate update = %s/%s err=%v", mode, budget, err)
	}
	if store.policy.Mode != ModeUltimate || store.policy.Budget != BudgetMax || store.policy.UpdatedBy != "alice" {
		t.Fatalf("durable policy = %+v", store.policy)
	}
	restarted := NewExecutionModeManager(ModeFast)
	if err := restarted.RestorePersistedState(ctx, store); err != nil {
		t.Fatal(err)
	}
	if restarted.Mode() != ModeUltimate || restarted.BudgetMode() != BudgetMax {
		t.Fatalf("restored policy = %s/%s", restarted.Mode(), restarted.BudgetMode())
	}
	if _, _, err := restarted.UpdatePolicy(ModeUltimate, nil, "alice"); err != nil {
		t.Fatalf("no-op update should succeed: %v", err)
	}
	if mode, budget, err := restarted.UpdatePolicy(ModeFast, nil, "bob"); err != nil || mode != ModeFast || budget != BudgetBalanced {
		t.Fatalf("ordinary update = %s/%s err=%v", mode, budget, err)
	}
	if store.policy.Mode != ModeFast || store.policy.Budget != BudgetBalanced {
		t.Fatalf("leaving unlimited persisted %+v", store.policy)
	}
}

func TestExecutionPolicyValidationAndStorageFailureKeepOldState(t *testing.T) {
	ctx := context.Background()
	store := newMemoryExecutionState()
	m := NewExecutionModeManager(ModeFast)
	if err := m.RestorePersistedState(ctx, store); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.UpdatePolicy(ModeUltimate, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	saver := BudgetSaver
	if _, _, err := m.UpdatePolicy(ModeUltimate, &saver, "mallory"); err == nil {
		t.Fatal("unlimited mode accepted a finite budget")
	}
	if _, _, err := m.UpdatePolicy("bogus", nil, "mallory"); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if m.Mode() != ModeUltimate || m.BudgetMode() != BudgetMax || store.policy.Mode != ModeUltimate {
		t.Fatalf("invalid requests changed state: %s/%s durable=%+v", m.Mode(), m.BudgetMode(), store.policy)
	}
	store.failPolicySave = true
	if _, _, err := m.UpdatePolicy(ModeFast, nil, "bob"); err == nil {
		t.Fatal("storage failure was swallowed")
	}
	if m.Mode() != ModeUltimate || m.BudgetMode() != BudgetMax || store.policy.Mode != ModeUltimate {
		t.Fatalf("failed write changed live or durable state: %s/%s durable=%+v", m.Mode(), m.BudgetMode(), store.policy)
	}
}

func TestSettledBudgetUsageAndRejectionsSurviveRestartAndCanBeReset(t *testing.T) {
	ctx := context.Background()
	t.Setenv("ARTEX_NEXT_BUDGET_BALANCED_TOKENS", "1000")
	t.Setenv("ARTEX_NEXT_BUDGET_BALANCED_OUTPUT", "128")
	t.Setenv("ARTEX_NEXT_BUDGET_BALANCED_COST", "0")
	store := newMemoryExecutionState()
	m := NewExecutionModeManager(ModeFast)
	if err := m.RestorePersistedState(ctx, store); err != nil {
		t.Fatal(err)
	}
	p1, err := m.BeginTaskCall("durable-task", 100, 128)
	if err != nil {
		t.Fatal(err)
	}
	if got := store.usage["durable-task"]; got.CompletedCalls != 0 || got.ReservedTokens != 0 {
		t.Fatalf("reservation must remain transient: %+v", got)
	}
	p1.Settle(BudgetSettlement{InputTokens: 500, OutputTokens: 100, Cost: 0.02, Priced: true})
	p2, err := m.BeginTaskCall("durable-task", 100, 128)
	if err != nil {
		t.Fatal(err)
	}
	p2.Settle(BudgetSettlement{InputTokens: 500, OutputTokens: 200})
	if _, err := m.BeginTaskCall("durable-task", 100, 128); err == nil {
		t.Fatal("over-limit call was admitted")
	}

	restarted := NewExecutionModeManager(ModeFast)
	if err := restarted.RestorePersistedState(ctx, store); err != nil {
		t.Fatal(err)
	}
	s := restarted.BudgetSnapshot()
	if len(s.Usage) != 1 {
		t.Fatalf("restored usage = %+v", s.Usage)
	}
	u := s.Usage[0]
	if u.TaskID != "durable-task" || u.InputTokens != 1000 || u.OutputTokens != 300 || u.UsedTokens != 1300 ||
		u.ReservedTokens != 0 || u.Cost != 0.02 || u.PricedCalls != 1 || u.UnpricedCalls != 1 ||
		u.CompletedCalls != 2 || u.RejectedCalls != 1 || u.LastRejectReason == "" {
		t.Fatalf("restored usage = %+v", u)
	}
	if err := restarted.ResetBudgetUsage("durable-task"); err != nil {
		t.Fatal(err)
	}
	if len(restarted.BudgetSnapshot().Usage) != 0 || len(store.usage) != 0 {
		t.Fatalf("reset left usage behind: memory=%+v durable=%+v", restarted.BudgetSnapshot().Usage, store.usage)
	}
	again := NewExecutionModeManager(ModeFast)
	if err := again.RestorePersistedState(ctx, store); err != nil {
		t.Fatal(err)
	}
	if len(again.BudgetSnapshot().Usage) != 0 {
		t.Fatalf("reset usage resurrected on restart: %+v", again.BudgetSnapshot().Usage)
	}
}

func TestExecutionModeAPIPersistsAtomicallyAndReportsStorageFailure(t *testing.T) {
	ctx := context.Background()
	store := newMemoryExecutionState()
	m := NewExecutionModeManager(ModeFast)
	if err := m.RestorePersistedState(ctx, store); err != nil {
		t.Fatal(err)
	}
	h := (&ExecutionModeAPI{Manager: m}).Handler()
	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/execution-mode", strings.NewReader(body)))
		return rec
	}
	store.failPolicySave = true
	rec := post(`{"mode":"ultimate","confirm":true}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("storage failure status=%d body=%s", rec.Code, rec.Body.String())
	}
	var problem map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || problem["error"] == "" {
		t.Fatalf("storage failure must be valid JSON: err=%v body=%s", err, rec.Body.String())
	}
	if m.Mode() != ModeFast || m.BudgetMode() != BudgetBalanced || store.hasPolicy {
		t.Fatalf("failed API write changed state: %s/%s durable=%v", m.Mode(), m.BudgetMode(), store.hasPolicy)
	}
	store.failPolicySave = false
	rec = post(`{"mode":"fast","budget":"saver","confirm":true}`)
	if rec.Code != http.StatusOK || m.Mode() != ModeFast || m.BudgetMode() != BudgetSaver ||
		store.policy.Mode != ModeFast || store.policy.Budget != BudgetSaver {
		t.Fatalf("atomic update status=%d body=%s memory=%s/%s durable=%+v", rec.Code, rec.Body.String(), m.Mode(), m.BudgetMode(), store.policy)
	}
	reloaded := NewExecutionModeManager(ModeFast)
	if err := reloaded.RestorePersistedState(ctx, store); err != nil {
		t.Fatal(err)
	}
	if reloaded.Mode() != ModeFast || reloaded.BudgetMode() != BudgetSaver {
		t.Fatalf("API policy did not survive restart: %s/%s", reloaded.Mode(), reloaded.BudgetMode())
	}
}
