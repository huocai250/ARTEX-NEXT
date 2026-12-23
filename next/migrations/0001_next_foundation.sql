-- ARTEX NEXT Phase 2 基础表（作者：火柴(huocai250)，参考 ARTEX/ARTEX-Pro）
-- 幂等：全部 IF NOT EXISTS，可重复执行。
CREATE TABLE IF NOT EXISTS next_schema_migrations (
    version    INT PRIMARY KEY,
    name       TEXT NOT NULL,
    checksum   TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS next_tasks (
    id         TEXT PRIMARY KEY,
    title      TEXT NOT NULL DEFAULT '',
    scope      JSONB NOT NULL DEFAULT '{}',
    state      TEXT NOT NULL DEFAULT 'pending',
    quota      JSONB NOT NULL DEFAULT '{}',
    rounds     INT NOT NULL DEFAULT 0,
    tokens     INT NOT NULL DEFAULT 0,
    cost       DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS next_usage (
    id            BIGSERIAL PRIMARY KEY,
    task_id       TEXT NOT NULL DEFAULT '',
    purpose       TEXT NOT NULL DEFAULT '',
    model         TEXT NOT NULL DEFAULT '',
    provider      TEXT NOT NULL DEFAULT '',
    input_tokens  INT NOT NULL DEFAULT 0,
    output_tokens INT NOT NULL DEFAULT 0,
    cost          DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_usage_task ON next_usage(task_id, created_at);
CREATE TABLE IF NOT EXISTS next_agent_events (
    id           BIGSERIAL PRIMARY KEY,
    task_id      TEXT NOT NULL,
    kind         TEXT NOT NULL,
    type         TEXT NOT NULL,
    evidence_ref TEXT NOT NULL DEFAULT '',
    payload      JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_events_task ON next_agent_events(task_id, kind, created_at);
CREATE TABLE IF NOT EXISTS next_prompts (
    name       TEXT NOT NULL,
    version    INT NOT NULL,
    body       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (name, version)
);
CREATE TABLE IF NOT EXISTS next_models (
    id               TEXT PRIMARY KEY,
    provider         TEXT NOT NULL,
    upstream_model   TEXT NOT NULL,
    context_tokens   INT NOT NULL DEFAULT 0,
    input_price_m    DOUBLE PRECISION NOT NULL DEFAULT 0,
    output_price_m   DOUBLE PRECISION NOT NULL DEFAULT 0,
    capabilities     JSONB NOT NULL DEFAULT '[]',
    priority         INT NOT NULL DEFAULT 0,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
