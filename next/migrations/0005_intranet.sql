-- Phase 6 内网评估表。作者：火柴(huocai250)，参考 artex-Intranet-Extended-Edition 表结构思路，AGPL-3.0。
-- 凭据表只存暴露位置/类型/账户引用，禁止明文列。
CREATE TABLE IF NOT EXISTS next_intranet_nodes (
  id TEXT NOT NULL, task_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL,
  attrs JSONB NOT NULL DEFAULT '{}', critical BOOLEAN NOT NULL DEFAULT FALSE,
  exposure TEXT, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (task_id, id));
CREATE TABLE IF NOT EXISTS next_intranet_edges (
  task_id TEXT NOT NULL, from_id TEXT NOT NULL, to_id TEXT NOT NULL, kind TEXT NOT NULL,
  evidence TEXT NOT NULL, confidence TEXT NOT NULL DEFAULT 'suspected',
  PRIMARY KEY (task_id, from_id, to_id, kind));
CREATE TABLE IF NOT EXISTS next_intranet_paths (
  id TEXT NOT NULL, task_id TEXT NOT NULL, steps JSONB NOT NULL, target TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('theoretical','confirmed-config','controlled-verified','verified')),
  risk TEXT, feasibility TEXT, evidence JSONB NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'WAITING_APPROVAL', created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (task_id, id));
CREATE TABLE IF NOT EXISTS next_cred_exposures (
  id TEXT NOT NULL, task_id TEXT NOT NULL, host_id TEXT, location TEXT NOT NULL,
  kind TEXT NOT NULL, account_ref TEXT NOT NULL, severity TEXT, evidence TEXT NOT NULL,
  remediation TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (task_id, id));
