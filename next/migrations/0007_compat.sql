-- ARTEX NEXT Phase 9 数据/API 兼容（作者：火柴(huocai250)，参考 ARTEX 旧库，AGPL-3.0）
-- 只新增 next_ 前缀对象，不改旧 63 表；幂等。
CREATE TABLE IF NOT EXISTS next_migration_backups (
    id BIGSERIAL PRIMARY KEY,
    applied_versions JSONB NOT NULL DEFAULT '[]',
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_surface_sev ON next_surface_entries(task_id, severity);
CREATE INDEX IF NOT EXISTS idx_next_advisor_kind ON next_advisor_records(task_id, kind);
CREATE INDEX IF NOT EXISTS idx_next_followup_status ON next_followup_chain(task_id, status);
CREATE INDEX IF NOT EXISTS idx_next_tool_exec_status ON next_tool_executions(task_id, status);
CREATE INDEX IF NOT EXISTS idx_next_usage_purpose ON next_usage(purpose, created_at);
