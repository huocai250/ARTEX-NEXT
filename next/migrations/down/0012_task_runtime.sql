DROP INDEX IF EXISTS idx_next_tasks_state;
DROP INDEX IF EXISTS idx_next_tasks_legacy_id;
ALTER TABLE next_tasks DROP COLUMN IF EXISTS executed_keys;
ALTER TABLE next_tasks DROP COLUMN IF EXISTS automation;
ALTER TABLE next_tasks DROP COLUMN IF EXISTS legacy_id;
ALTER TABLE next_tasks DROP COLUMN IF EXISTS objective;
ALTER TABLE next_tasks DROP COLUMN IF EXISTS project_id;
