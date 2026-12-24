-- 回滚 0008（作者：火柴(huocai250)）：只删 0008 新增对象。
DROP TABLE IF EXISTS next_shared_context;
DROP TABLE IF EXISTS next_approvals;
DROP TABLE IF EXISTS next_llm_config;
ALTER TABLE next_usage DROP COLUMN IF EXISTS gateway;
ALTER TABLE next_usage DROP COLUMN IF EXISTS agent;
ALTER TABLE next_usage DROP COLUMN IF EXISTS cached_tokens;
ALTER TABLE next_usage DROP COLUMN IF EXISTS cache_write_tokens;
ALTER TABLE next_usage DROP COLUMN IF EXISTS duration_ms;
ALTER TABLE next_usage DROP COLUMN IF EXISTS retry_count;
ALTER TABLE next_usage DROP COLUMN IF EXISTS status;
ALTER TABLE next_migration_backups DROP COLUMN IF EXISTS snapshot;
ALTER TABLE next_tool_executions DROP CONSTRAINT IF EXISTS next_tool_executions_status_check;
ALTER TABLE next_tool_executions ADD CONSTRAINT next_tool_executions_status_check
    CHECK (status IN ('ok','error','denied','timeout','unavailable'));
