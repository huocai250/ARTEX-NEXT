-- ARTEX NEXT 第一轮复审修复（作者：火柴(huocai250)，AGPL-3.0）
-- 项目实体、报告持久化、Prompt 调试、审批绑定、审计原始输出、
-- 集群任务、统一任务映射、紧急停止持久化、外键与事务一致性。
CREATE TABLE IF NOT EXISTS next_projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    subject TEXT NOT NULL,
    record TEXT NOT NULL,
    scope JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS next_reports (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    format TEXT NOT NULL DEFAULT 'md',
    content TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_reports_task ON next_reports(task_id, created_at);
CREATE TABLE IF NOT EXISTS next_prompt_debug (
    id BIGSERIAL PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    agent TEXT NOT NULL DEFAULT '',
    template TEXT NOT NULL DEFAULT '',
    version INT NOT NULL DEFAULT 0,
    system TEXT NOT NULL DEFAULT '',
    user_text TEXT NOT NULL DEFAULT '',
    tokens_est INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_prompt_debug_task ON next_prompt_debug(task_id, created_at);
CREATE TABLE IF NOT EXISTS next_cluster_tasks (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}',
    labels JSONB NOT NULL DEFAULT '{}',
    node_id TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending','assigned','running','done','failed','cancelled')),
    result JSONB,
    error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS next_unified_tasks (
    legacy_id TEXT PRIMARY KEY,
    next_id TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS next_emergency_stops (
    id TEXT PRIMARY KEY,
    stopped BOOLEAN NOT NULL DEFAULT true,
    reason TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS next_llm_request_log (
    id BIGSERIAL PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    gateway TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    error TEXT NOT NULL DEFAULT '',
    duration_ms BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE next_approvals ADD COLUMN IF NOT EXISTS args_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE next_approvals ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE next_approvals ADD COLUMN IF NOT EXISTS consumed BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE next_tool_executions ADD COLUMN IF NOT EXISTS raw_output TEXT NOT NULL DEFAULT '';
ALTER TABLE next_tasks ADD COLUMN IF NOT EXISTS project_id TEXT NOT NULL DEFAULT '';
-- 旧 llm_profiles 加密迁移标记列（api_key 存 enc:v1: 密文或 env: 引用）
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS api_key_enc BOOLEAN NOT NULL DEFAULT false;
