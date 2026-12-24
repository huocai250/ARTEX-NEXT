-- ARTEX NEXT 后端全接线（作者：火柴(huocai250)，AGPL-3.0）
-- LLM 管理中心配置（Key 只存环境变量名）、审批流、usage 全字段、工具审计 started 状态。
CREATE TABLE IF NOT EXISTS next_llm_config (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    config JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS next_approvals (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    plan_id TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    risk TEXT NOT NULL DEFAULT 'HIGH',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','executed')),
    requested_by TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    plan JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_next_approvals_task ON next_approvals(task_id, status);
ALTER TABLE next_usage ADD COLUMN IF NOT EXISTS gateway TEXT NOT NULL DEFAULT '';
ALTER TABLE next_usage ADD COLUMN IF NOT EXISTS agent TEXT NOT NULL DEFAULT '';
ALTER TABLE next_usage ADD COLUMN IF NOT EXISTS cached_tokens INT NOT NULL DEFAULT 0;
ALTER TABLE next_usage ADD COLUMN IF NOT EXISTS cache_write_tokens INT NOT NULL DEFAULT 0;
ALTER TABLE next_usage ADD COLUMN IF NOT EXISTS duration_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE next_usage ADD COLUMN IF NOT EXISTS retry_count INT NOT NULL DEFAULT 0;
ALTER TABLE next_usage ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'ok';
ALTER TABLE next_migration_backups ADD COLUMN IF NOT EXISTS snapshot TEXT NOT NULL DEFAULT '';
ALTER TABLE next_tool_executions DROP CONSTRAINT IF EXISTS next_tool_executions_status_check;
ALTER TABLE next_tool_executions ADD CONSTRAINT next_tool_executions_status_check
    CHECK (status IN ('ok','error','denied','timeout','unavailable','started'));
CREATE TABLE IF NOT EXISTS next_shared_context (
    task_id TEXT PRIMARY KEY,
    context JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
