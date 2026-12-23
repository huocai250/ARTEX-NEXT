-- ARTEX NEXT Phase 3 AI 自动攻击面表（作者：火柴(huocai250)，参考 ARTEX-Pro，AGPL-3.0）
-- 幂等：全部 IF NOT EXISTS。
CREATE TABLE IF NOT EXISTS next_surface_entries (
    id           TEXT PRIMARY KEY,
    task_id      TEXT NOT NULL,
    asset_id     TEXT NOT NULL,
    category     TEXT NOT NULL DEFAULT '',
    title        TEXT NOT NULL DEFAULT '',
    severity     TEXT NOT NULL DEFAULT 'info',
    confidence   TEXT NOT NULL DEFAULT 'insufficient',
    evidence_ref TEXT NOT NULL,
    rationale    TEXT NOT NULL DEFAULT '',
    priority     INT NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_surface_task ON next_surface_entries(task_id, priority);
CREATE TABLE IF NOT EXISTS next_asset_history (
    id         BIGSERIAL PRIMARY KEY,
    task_id    TEXT NOT NULL,
    asset_id   TEXT NOT NULL,
    kind       TEXT NOT NULL DEFAULT '',
    target     TEXT NOT NULL DEFAULT '',
    attrs      JSONB NOT NULL DEFAULT '{}',
    evidence   TEXT NOT NULL DEFAULT '',
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_asset_hist ON next_asset_history(task_id, asset_id, seen_at);
CREATE TABLE IF NOT EXISTS next_agent_quota (
    task_id    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    used       INT NOT NULL DEFAULT 0,
    quota_limit INT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, kind)
);
