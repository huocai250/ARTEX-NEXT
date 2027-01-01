-- Durable task intent, runner checkpoint and successful action fingerprints.
-- Existing rows receive safe defaults and remain readable after upgrade.
ALTER TABLE next_tasks ADD COLUMN IF NOT EXISTS project_id TEXT NOT NULL DEFAULT '';
ALTER TABLE next_tasks ADD COLUMN IF NOT EXISTS objective TEXT NOT NULL DEFAULT '';
ALTER TABLE next_tasks ADD COLUMN IF NOT EXISTS legacy_id TEXT NOT NULL DEFAULT '';
ALTER TABLE next_tasks ADD COLUMN IF NOT EXISTS automation JSONB;
ALTER TABLE next_tasks ADD COLUMN IF NOT EXISTS executed_keys JSONB NOT NULL DEFAULT '[]'::jsonb;
CREATE UNIQUE INDEX IF NOT EXISTS idx_next_tasks_legacy_id ON next_tasks(legacy_id) WHERE legacy_id <> '';
CREATE INDEX IF NOT EXISTS idx_next_tasks_state ON next_tasks(state, updated_at DESC);
