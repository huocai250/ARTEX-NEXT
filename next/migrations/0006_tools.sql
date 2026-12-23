-- Phase 7 工具系统表。作者：火柴(huocai250)，参考 ARTEX 工具执行层思路，AGPL-3.0。
-- 执行审计只记参数键名与脱敏摘要，禁止凭据明文列。
CREATE TABLE IF NOT EXISTS next_tools (
  name TEXT PRIMARY KEY, category TEXT NOT NULL, description TEXT,
  version TEXT, path TEXT, params JSONB NOT NULL DEFAULT '[]',
  platforms JSONB NOT NULL DEFAULT '[]', arch JSONB NOT NULL DEFAULT '[]',
  exec_mode TEXT NOT NULL DEFAULT 'adapter', timeout_ms BIGINT,
  risk TEXT NOT NULL CHECK (risk IN ('LOW','MEDIUM','HIGH','CRITICAL')),
  applicable_targets TEXT, output_format TEXT NOT NULL DEFAULT 'json',
  permissions TEXT, error_handling TEXT, argv JSONB NOT NULL DEFAULT '[]',
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS next_tool_executions (
  id BIGSERIAL PRIMARY KEY, task_id TEXT NOT NULL, tool_name TEXT NOT NULL,
  source TEXT, target TEXT, risk TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok','error','denied','timeout','unavailable')),
  reason TEXT, evidence JSONB NOT NULL DEFAULT '[]',
  arg_keys JSONB NOT NULL DEFAULT '[]', exit_code INT,
  duration_ms BIGINT, raw_output TEXT, parsed_output JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_next_tool_exec_task ON next_tool_executions(task_id, created_at);
