package next

import (
	"context"
	"fmt"
	"strings"
)

// RestorePersistedState attaches durable storage and restores the last
// committed policy plus settled per-task accounts. It is called once during
// server wiring, after schema migration and before tasks start.
func (m *ExecutionModeManager) RestorePersistedState(ctx context.Context, store ExecutionStateStore) error {
	if m == nil || store == nil {
		return nil
	}
	m.mu.Lock()
	m.state = store
	m.mu.Unlock()

	policy, found, err := store.LoadExecutionPolicy(ctx)
	if err != nil {
		return fmt.Errorf("next: load execution policy: %w", err)
	}
	if found {
		mode, parseErr := ParseExecutionMode(string(policy.Mode))
		if parseErr != nil || string(mode) != string(policy.Mode) {
			return fmt.Errorf("next: stored execution mode is invalid")
		}
		budget, budgetErr := ParseBudgetModeStrict(string(policy.Budget))
		if budgetErr != nil || budget.String() != string(policy.Budget) || (mode == ModeUltimate && budget != BudgetMax) {
			return fmt.Errorf("next: stored budget is invalid for execution mode")
		}
		m.mu.Lock()
		m.mode.Store(mode)
		m.budget.Store(budget)
		m.mu.Unlock()
	}

	usage, err := store.ListBudgetUsage(ctx)
	if err != nil {
		return fmt.Errorf("next: load budget usage: %w", err)
	}
	restored := make(map[string]*BudgetUsage, len(usage))
	for _, item := range usage {
		if err := validateSettledBudgetUsage(item); err != nil {
			return fmt.Errorf("next: stored budget usage invalid: %w", err)
		}
		u := item
		u.ReservedTokens = 0 // reservations belong to the old process only
		restored[u.TaskID] = &u
	}
	m.bmu.Lock()
	m.usage = restored
	m.nextID = 0
	m.bmu.Unlock()
	return nil
}

func (b BudgetMode) String() string { return string(b) }

// UpdatePolicy validates a desired policy, commits it to durable storage when
// changed, and only then publishes it in memory. A nil requestedBudget means
// "keep the current profile unless the mode transition requires a change":
// unrestricted mode always means max; leaving unrestricted starts balanced.
func (m *ExecutionModeManager) UpdatePolicy(requested ExecutionMode, requestedBudget *BudgetMode, by string) (ExecutionMode, BudgetMode, error) {
	if m == nil {
		return ModeFast, BudgetBalanced, fmt.Errorf("next: execution mode manager is nil")
	}
	mode, err := ParseExecutionMode(string(requested))
	if err != nil {
		return m.Mode(), m.BudgetMode(), err
	}
	var explicit *BudgetMode
	if requestedBudget != nil {
		parsed, parseErr := ParseBudgetModeStrict(string(*requestedBudget))
		if parseErr != nil {
			return m.Mode(), m.BudgetMode(), parseErr
		}
		explicit = &parsed
	}

	m.mu.Lock()
	fromMode, fromBudget := m.Mode(), m.BudgetMode()
	toBudget := fromBudget
	switch {
	case mode == ModeUltimate:
		if explicit != nil && *explicit != BudgetMax {
			m.mu.Unlock()
			return fromMode, fromBudget, fmt.Errorf("next: 无限制模式不设任务预算；请先切换为普通模式")
		}
		toBudget = BudgetMax
	case explicit != nil:
		// Ordinary mode may deliberately select any profile, including max
		// when the operator explicitly asks for it.
		toBudget = *explicit
	case fromMode == ModeUltimate:
		toBudget = BudgetBalanced
	}
	if mode == ModeUltimate && toBudget != BudgetMax {
		m.mu.Unlock()
		return fromMode, fromBudget, fmt.Errorf("next: 无限制模式必须使用 max 预算")
	}
	changed := fromMode != mode || fromBudget != toBudget
	if changed && m.state != nil {
		rec := PersistedExecutionPolicy{Mode: mode, Budget: toBudget, UpdatedBy: strings.TrimSpace(by)}
		if err := m.state.SaveExecutionPolicy(context.Background(), rec); err != nil {
			m.mu.Unlock()
			return fromMode, fromBudget, fmt.Errorf("next: persist execution policy: %w", err)
		}
	}
	m.mode.Store(mode)
	m.budget.Store(toBudget)
	cb, logger := m.OnChange, m.Logger
	m.mu.Unlock()

	if changed {
		if logger != nil {
			if fromMode != mode {
				logger.WithCategory(LogAudit).Warn(context.Background(), "execution mode changed", "from", fromMode, "to", mode, "by", by)
			}
			if fromBudget != toBudget {
				logger.WithCategory(LogAudit).Warn(context.Background(), "task budget changed", "from", fromBudget, "to", toBudget, "by", by)
			}
		}
		if cb != nil && fromMode != mode {
			cb(fromMode, mode, by)
		}
	}
	return mode, toBudget, nil
}

// persistUsage serializes durable snapshots with reset operations. It is
// called without bmu held, so a slow database never blocks admission checks.
func (m *ExecutionModeManager) persistUsage(snapshot BudgetUsage) {
	if m == nil {
		return
	}
	m.mu.Lock()
	store := m.state
	m.mu.Unlock()
	if store == nil {
		return
	}
	if err := store.SaveBudgetUsage(context.Background(), snapshot); err != nil && m.Logger != nil {
		m.Logger.WithCategory(LogAudit).Error(context.Background(), "budget usage persistence failed", "task", snapshot.TaskID, "error", err.Error())
	}
}
