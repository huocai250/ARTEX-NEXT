package next

import "context"

// PersistedExecutionPolicy is the operator's last successfully committed
// execution policy. It intentionally excludes transient reservations.
type PersistedExecutionPolicy struct {
	Mode      ExecutionMode `json:"mode"`
	Budget    BudgetMode    `json:"budget"`
	UpdatedBy string        `json:"updated_by,omitempty"`
}

// ExecutionStateStore persists the execution policy and settled task usage.
// Implementations must make SaveExecutionPolicy atomic for the single policy
// row so a failed write never changes what the next process start restores.
type ExecutionStateStore interface {
	SaveExecutionPolicy(ctx context.Context, policy PersistedExecutionPolicy) error
	LoadExecutionPolicy(ctx context.Context) (policy PersistedExecutionPolicy, found bool, err error)
	ListBudgetUsage(ctx context.Context) ([]BudgetUsage, error)
	SaveBudgetUsage(ctx context.Context, usage BudgetUsage) error
	DeleteBudgetUsage(ctx context.Context, taskID string) error
}
