package next

import (
	"context"
	"fmt"
	"math"
	"strings"
)

// SaveExecutionPolicy writes the single policy row in one statement. The
// manager calls this before updating its in-memory mode/budget.
func (s *PGStore) SaveExecutionPolicy(ctx context.Context, policy PersistedExecutionPolicy) error {
	mode, err := ParseExecutionMode(string(policy.Mode))
	if err != nil {
		return err
	}
	if string(mode) != string(policy.Mode) {
		return fmt.Errorf("next: persisted execution mode must be canonical")
	}
	budget, err := ParseBudgetModeStrict(string(policy.Budget))
	if err != nil {
		return err
	}
	if budget != policy.Budget {
		return fmt.Errorf("next: persisted budget must be canonical")
	}
	if mode == ModeUltimate && budget != BudgetMax {
		return fmt.Errorf("next: unrestricted mode requires the max budget")
	}
	return s.exec(ctx, `INSERT INTO next_execution_policy (id, mode, budget, updated_by, updated_at)
		VALUES (1, $1, $2, $3, now())
		ON CONFLICT (id) DO UPDATE SET mode=EXCLUDED.mode, budget=EXCLUDED.budget,
			updated_by=EXCLUDED.updated_by, updated_at=now()`, string(mode), string(budget), strings.TrimSpace(policy.UpdatedBy))
}

func (s *PGStore) LoadExecutionPolicy(ctx context.Context) (PersistedExecutionPolicy, bool, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT mode, budget, COALESCE(updated_by, '') FROM next_execution_policy WHERE id=1`)
	if err != nil {
		return PersistedExecutionPolicy{}, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return PersistedExecutionPolicy{}, false, rows.Err()
	}
	var rawMode, rawBudget, by string
	if err := rows.Scan(&rawMode, &rawBudget, &by); err != nil {
		return PersistedExecutionPolicy{}, false, err
	}
	mode, err := ParseExecutionMode(rawMode)
	if err != nil || string(mode) != rawMode {
		return PersistedExecutionPolicy{}, false, fmt.Errorf("next: stored execution mode is invalid")
	}
	budget, err := ParseBudgetModeStrict(rawBudget)
	if err != nil || string(budget) != rawBudget || (mode == ModeUltimate && budget != BudgetMax) {
		return PersistedExecutionPolicy{}, false, fmt.Errorf("next: stored budget is invalid for execution mode")
	}
	return PersistedExecutionPolicy{Mode: mode, Budget: budget, UpdatedBy: by}, true, rows.Err()
}

// ListBudgetUsage restores only settled counters. In-flight reservations are
// deliberately transient and are not brought back after a restart.
func (s *PGStore) ListBudgetUsage(ctx context.Context) ([]BudgetUsage, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT task_id, input_tokens, output_tokens, cost,
		priced_calls, unpriced_calls, completed_calls, rejected_calls, COALESCE(last_reject_reason, '')
		FROM next_budget_usage ORDER BY task_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BudgetUsage
	for rows.Next() {
		var u BudgetUsage
		if err := rows.Scan(&u.TaskID, &u.InputTokens, &u.OutputTokens, &u.Cost,
			&u.PricedCalls, &u.UnpricedCalls, &u.CompletedCalls, &u.RejectedCalls, &u.LastRejectReason); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func validateSettledBudgetUsage(u BudgetUsage) error {
	if strings.TrimSpace(u.TaskID) == "" {
		return fmt.Errorf("next: budget usage task id is empty")
	}
	if u.InputTokens < 0 || u.OutputTokens < 0 || u.PricedCalls < 0 || u.UnpricedCalls < 0 || u.CompletedCalls < 0 || u.RejectedCalls < 0 {
		return fmt.Errorf("next: budget usage counters must not be negative")
	}
	if math.IsNaN(u.Cost) || math.IsInf(u.Cost, 0) || u.Cost < 0 {
		return fmt.Errorf("next: budget usage cost is invalid")
	}
	return nil
}

// SaveBudgetUsage upserts the complete settled account, never a delta. Retrying
// the same snapshot is therefore idempotent.
func (s *PGStore) SaveBudgetUsage(ctx context.Context, u BudgetUsage) error {
	if err := validateSettledBudgetUsage(u); err != nil {
		return err
	}
	return s.exec(ctx, `INSERT INTO next_budget_usage (task_id, input_tokens, output_tokens, cost,
		priced_calls, unpriced_calls, completed_calls, rejected_calls, last_reject_reason, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now())
		ON CONFLICT (task_id) DO UPDATE SET input_tokens=EXCLUDED.input_tokens, output_tokens=EXCLUDED.output_tokens,
			cost=EXCLUDED.cost, priced_calls=EXCLUDED.priced_calls, unpriced_calls=EXCLUDED.unpriced_calls,
			completed_calls=EXCLUDED.completed_calls, rejected_calls=EXCLUDED.rejected_calls,
			last_reject_reason=EXCLUDED.last_reject_reason, updated_at=now()`,
		u.TaskID, u.InputTokens, u.OutputTokens, u.Cost, u.PricedCalls, u.UnpricedCalls, u.CompletedCalls, u.RejectedCalls, u.LastRejectReason)
}

// DeleteBudgetUsage clears one task, or all tasks when taskID is empty.
func (s *PGStore) DeleteBudgetUsage(ctx context.Context, taskID string) error {
	if taskID == "" {
		return s.exec(ctx, `DELETE FROM next_budget_usage`)
	}
	return s.exec(ctx, `DELETE FROM next_budget_usage WHERE task_id=$1`, taskID)
}
