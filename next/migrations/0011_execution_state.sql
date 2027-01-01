-- 执行策略与已结算预算用量：重启后继续使用管理员最后确认的策略，并延续任务成本控制。
CREATE TABLE IF NOT EXISTS next_execution_policy (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL CHECK (mode IN ('fast', 'ultimate')),
    budget TEXT NOT NULL CHECK (budget IN ('saver', 'balanced', 'max')),
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (mode <> 'ultimate' OR budget = 'max')
);

CREATE TABLE IF NOT EXISTS next_budget_usage (
    task_id TEXT PRIMARY KEY,
    input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cost DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (cost >= 0),
    priced_calls INT NOT NULL DEFAULT 0 CHECK (priced_calls >= 0),
    unpriced_calls INT NOT NULL DEFAULT 0 CHECK (unpriced_calls >= 0),
    completed_calls INT NOT NULL DEFAULT 0 CHECK (completed_calls >= 0),
    rejected_calls INT NOT NULL DEFAULT 0 CHECK (rejected_calls >= 0),
    last_reject_reason TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
