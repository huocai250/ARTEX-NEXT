-- ARTEX NEXT Phase 5 AI 自动续跳表（作者：火柴(huocai250)，参考 ARTEX-Pro，AGPL-3.0）
-- 幂等：全部 IF NOT EXISTS。配额复用 next_agent_quota（kind='followup'），此处兜底建表。
-- 中断恢复：按 task_id 读 next_followup_chain 重建链与指纹集。
CREATE TABLE IF NOT EXISTS next_followup_chain (
    id                TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL,
    parent_task_id    TEXT NOT NULL DEFAULT '',
    depth             INT NOT NULL DEFAULT 1,
    fingerprint       TEXT NOT NULL,
    reason            TEXT NOT NULL DEFAULT '',
    evidence_refs     JSONB NOT NULL DEFAULT '[]',
    confidence        TEXT NOT NULL DEFAULT 'insufficient',
    requires_approval BOOLEAN NOT NULL DEFAULT TRUE,
    status            TEXT NOT NULL DEFAULT 'WAITING_APPROVAL',
    plan              JSONB NOT NULL DEFAULT '{}',
    degraded          BOOLEAN NOT NULL DEFAULT FALSE,
    stop_reason       TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_next_followup_task ON next_followup_chain(task_id, depth, created_at);
CREATE TABLE IF NOT EXISTS next_agent_quota (
    task_id     TEXT NOT NULL,
    kind        TEXT NOT NULL,
    used        INT NOT NULL DEFAULT 0,
    quota_limit INT NOT NULL DEFAULT 0,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, kind)
);
