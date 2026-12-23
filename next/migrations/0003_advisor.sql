-- ARTEX NEXT Phase 4 AI 自动参谋表（作者：火柴(huocai250)，参考 ARTEX-Pro，AGPL-3.0）
-- 幂等：全部 IF NOT EXISTS。配额复用 0002 的 next_agent_quota（kind='advisor'），此处兜底建表。
CREATE TABLE IF NOT EXISTS next_advisor_records (
    id                TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL,
    kind              TEXT NOT NULL DEFAULT 'plan',
    title             TEXT NOT NULL DEFAULT '',
    rationale         TEXT NOT NULL DEFAULT '',
    evidence_refs     JSONB NOT NULL DEFAULT '[]',
    priority          INT NOT NULL DEFAULT 0,
    risk_level        TEXT NOT NULL DEFAULT 'LOW',
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    confidence        TEXT NOT NULL DEFAULT 'insufficient',
    plan              JSONB,
    degraded          BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_advisor_task ON next_advisor_records(task_id, priority);
CREATE TABLE IF NOT EXISTS next_advisor_hypotheses (
    id            TEXT PRIMARY KEY,
    task_id       TEXT NOT NULL,
    title         TEXT NOT NULL DEFAULT '',
    rationale     TEXT NOT NULL DEFAULT '',
    evidence_refs JSONB NOT NULL DEFAULT '[]',
    status        TEXT NOT NULL DEFAULT 'PENDING',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_hypo_task ON next_advisor_hypotheses(task_id, status);
CREATE TABLE IF NOT EXISTS next_agent_quota (
    task_id     TEXT NOT NULL,
    kind        TEXT NOT NULL,
    used        INT NOT NULL DEFAULT 0,
    quota_limit INT NOT NULL DEFAULT 0,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, kind)
);
