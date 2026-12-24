-- 回滚 0009（作者：火柴(huocai250)，AGPL-3.0）
DROP TABLE IF EXISTS next_llm_request_log;
DROP TABLE IF EXISTS next_emergency_stops;
DROP TABLE IF EXISTS next_unified_tasks;
DROP TABLE IF EXISTS next_cluster_tasks;
DROP TABLE IF EXISTS next_prompt_debug;
DROP TABLE IF EXISTS next_reports;
DROP TABLE IF EXISTS next_projects;
ALTER TABLE next_approvals DROP COLUMN IF EXISTS args_hash;
ALTER TABLE next_approvals DROP COLUMN IF EXISTS expires_at;
ALTER TABLE next_approvals DROP COLUMN IF EXISTS consumed;
ALTER TABLE next_tool_executions DROP COLUMN IF EXISTS raw_output;
ALTER TABLE next_tasks DROP COLUMN IF EXISTS project_id;
ALTER TABLE llm_profiles DROP COLUMN IF EXISTS api_key_enc;
