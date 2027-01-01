-- FOFA 批量目标导入台账：target 为规范化后的 host:port，跨任务去重。
CREATE TABLE IF NOT EXISTS next_fofa_targets (
    target TEXT PRIMARY KEY,
    host TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    port INT NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    source_query TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    imported_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_next_fofa_targets_task ON next_fofa_targets(task_id);
CREATE INDEX IF NOT EXISTS idx_next_fofa_targets_imported ON next_fofa_targets(imported_at);
