// Phase 9 PG 实现：Store/Quota/Audit/Task/Usage 落库 + 查询（作者：火柴(huocai250)）
// 参考 ARTEX 旧库（database/sql + pgx 驱动）；只写 next_ 表，不改旧表。
// DBI 抽象便于无 PG 环境用 fake 验证 SQL 与参数（真实 PG 联调见 Phase 9 报告阻塞项）。
package next

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// RowsI / TxI / DBI 是 database/sql 的最小抽象。
type RowsI interface {
	Next() bool
	Scan(dest ...any) error
	Close() error
	Err() error
}
type TxI interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (RowsI, error)
	Commit() error
	Rollback() error
}
type DBI interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (RowsI, error)
	BeginTx(ctx context.Context, opts *sql.TxOptions) (TxI, error)
}

type sqlRows struct{ *sql.Rows }

type sqlTx struct{ *sql.Tx }

func (t sqlTx) QueryContext(ctx context.Context, q string, args ...any) (RowsI, error) {
	r, err := t.Tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return sqlRows{r}, nil
}

// SQLAdapter 把 *sql.DB 适配为 DBI。
type SQLAdapter struct{ DB *sql.DB }

func (a SQLAdapter) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return a.DB.ExecContext(ctx, q, args...)
}
func (a SQLAdapter) QueryContext(ctx context.Context, q string, args ...any) (RowsI, error) {
	r, err := a.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return sqlRows{r}, nil
}
func (a SQLAdapter) BeginTx(ctx context.Context, opts *sql.TxOptions) (TxI, error) {
	tx, err := a.DB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return sqlTx{tx}, nil
}

// PGStore 实现全部持久化接口。
type PGStore struct{ DB DBI }

func NewPGStore(db *sql.DB) *PGStore { return &PGStore{DB: SQLAdapter{DB: db}} }

func (s *PGStore) exec(ctx context.Context, q string, args ...any) error {
	_, err := s.DB.ExecContext(ctx, q, args...)
	return err
}

// --- 迁移 Execer + 事务应用/回滚/备份点 ---

func (s *PGStore) Exec(ctx context.Context, query string, args ...any) error {
	return s.exec(ctx, query, args...)
}

func (s *PGStore) Applied(ctx context.Context) (map[int]string, error) {
	if err := s.exec(ctx, `CREATE TABLE IF NOT EXISTS next_schema_migrations (
		version INT PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT version, checksum FROM next_schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]string{}
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			return nil, err
		}
		out[v] = sum
	}
	return out, rows.Err()
}

// BackupPoint 记录当前已应用版本快照（回滚参照）；表由 0007 建，未建时先建。
func (s *PGStore) BackupPoint(ctx context.Context, note string) error {
	if err := s.exec(ctx, `CREATE TABLE IF NOT EXISTS next_migration_backups (
		id BIGSERIAL PRIMARY KEY, applied_versions JSONB NOT NULL DEFAULT '[]',
		note TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	applied, err := s.Applied(ctx)
	if err != nil {
		return err
	}
	versions := make([]int, 0, len(applied))
	for v := range applied {
		versions = append(versions, v)
	}
	sort.Ints(versions)
	raw, _ := json.Marshal(versions)
	return s.exec(ctx, `INSERT INTO next_migration_backups(applied_versions,note) VALUES($1,$2)`, string(raw), note)
}

// Migrate 事务化应用待执行迁移：先记备份点，每条迁移 SQL+记录同事务。
func (s *PGStore) Migrate(ctx context.Context) ([]int, error) {
	all, err := LoadMigrations()
	if err != nil {
		return nil, err
	}
	applied, err := s.Applied(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := Plan(applied, all)
	if err != nil {
		return nil, err
	}
	if len(pending) == 0 {
		return nil, nil
	}
	if err := s.BackupPoint(ctx, "pre-migrate"); err != nil {
		return nil, fmt.Errorf("next: 备份点失败: %w", err)
	}
	var done []int
	for _, m := range pending {
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return done, err
		}
		if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
			_ = tx.Rollback()
			return done, fmt.Errorf("next: 迁移 %d (%s) 执行失败: %w", m.Version, m.Name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO next_schema_migrations(version,name,checksum) VALUES($1,$2,$3) ON CONFLICT(version) DO NOTHING`,
			m.Version, m.Name, m.Checksum); err != nil {
			_ = tx.Rollback()
			return done, fmt.Errorf("next: 迁移 %d 记录失败: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return done, fmt.Errorf("next: 迁移 %d 提交失败: %w", m.Version, err)
		}
		done = append(done, m.Version)
	}
	return done, nil
}

// RollbackTo 事务化回滚到目标版本（先记备份点）。
func (s *PGStore) RollbackTo(ctx context.Context, toVersion int) ([]int, error) {
	if err := s.BackupPoint(ctx, fmt.Sprintf("pre-rollback-to-%d", toVersion)); err != nil {
		return nil, err
	}
	return Rollback(ctx, s, toVersion)
}

// --- Quota ---

func (s *PGStore) Consume(ctx context.Context, taskID string, kind AgentKind, limit int) (int, error) {
	if limit <= 0 {
		rows, err := s.DB.QueryContext(ctx, `INSERT INTO next_agent_quota(task_id,kind,used,quota_limit)
			VALUES($1,$2,1,0) ON CONFLICT(task_id,kind) DO UPDATE
			SET used=next_agent_quota.used+1, updated_at=now() RETURNING used`, taskID, string(kind))
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		if rows.Next() {
			var used int
			if err := rows.Scan(&used); err != nil {
				return 0, err
			}
			return used, rows.Err()
		}
		return 0, rows.Err()
	}
	rows, err := s.DB.QueryContext(ctx, `INSERT INTO next_agent_quota(task_id,kind,used,quota_limit)
		VALUES($1,$2,1,$3) ON CONFLICT(task_id,kind) DO UPDATE
		SET used=next_agent_quota.used+1, quota_limit=EXCLUDED.quota_limit, updated_at=now()
		WHERE next_agent_quota.used < $3 RETURNING used`, taskID, string(kind), limit)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return limit, ErrQuotaExceeded
	}
	var used int
	if err := rows.Scan(&used); err != nil {
		return 0, err
	}
	return used, rows.Err()
}

// --- Surface / Advisor / Followup / Intranet / Tool audit ---

func (s *PGStore) SaveEntries(ctx context.Context, taskID string, entries []SurfaceEntry) error {
	for _, e := range entries {
		if err := s.exec(ctx, `INSERT INTO next_surface_entries
			(id,task_id,asset_id,category,title,severity,confidence,evidence_ref,rationale,priority)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT(id) DO UPDATE SET severity=EXCLUDED.severity, confidence=EXCLUDED.confidence,
			rationale=EXCLUDED.rationale, priority=EXCLUDED.priority`,
			e.ID, taskID, e.AssetID, e.Category, e.Title, e.Severity, string(e.Confidence),
			e.EvidenceRef, e.Rationale, e.Priority); err != nil {
			return err
		}
	}
	return nil
}

func (s *PGStore) SaveHistory(ctx context.Context, taskID string, assets []Asset, at time.Time) error {
	for _, a := range assets {
		attrs, _ := json.Marshal(a.Attrs)
		if err := s.exec(ctx, `INSERT INTO next_asset_history(task_id,asset_id,kind,target,attrs,evidence,seen_at)
			VALUES($1,$2,$3,$4,$5,$6,$7)`, taskID, a.ID, string(a.Kind), a.Target, string(attrs), a.Evidence, at); err != nil {
			return err
		}
	}
	return nil
}

func (s *PGStore) SaveAdvice(ctx context.Context, taskID string, recs []Recommendation, at time.Time) error {
	for _, r := range recs {
		refs, _ := json.Marshal(r.EvidenceRefs)
		var plan any
		if r.Plan != nil {
			raw, _ := json.Marshal(r.Plan)
			plan = string(raw)
		}
		if err := s.exec(ctx, `INSERT INTO next_advisor_records
			(id,task_id,kind,title,rationale,evidence_refs,priority,risk_level,requires_approval,confidence,plan,created_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			ON CONFLICT(id) DO UPDATE SET rationale=EXCLUDED.rationale, priority=EXCLUDED.priority`,
			r.ID, taskID, string(r.Kind), r.Title, r.Rationale, string(refs), r.Priority,
			r.RiskLevel, r.RequiresApproval, string(r.Confidence), plan, at); err != nil {
			return err
		}
		if r.Kind == AdviceHypothesis {
			if err := s.exec(ctx, `INSERT INTO next_advisor_hypotheses(id,task_id,title,rationale,evidence_refs,status,created_at)
				VALUES($1,$2,$3,$4,$5,'PENDING',$6) ON CONFLICT(id) DO NOTHING`,
				r.ID, taskID, r.Title, r.Rationale, string(refs), at); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *PGStore) SaveFollowups(ctx context.Context, taskID string, tasks []FollowupTask, at time.Time) error {
	for _, t := range tasks {
		refs, _ := json.Marshal(t.EvidenceRefs)
		plan, _ := json.Marshal(t.Plan)
		status := string(t.Plan.Status)
		if status == "" {
			status = string(PlanWaitingApproval)
		}
		if err := s.exec(ctx, `INSERT INTO next_followup_chain
			(id,task_id,parent_task_id,depth,fingerprint,reason,evidence_refs,confidence,requires_approval,status,plan,created_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			ON CONFLICT(task_id,fingerprint) DO NOTHING`,
			t.Plan.TaskID, taskID, t.Plan.ParentTaskID, t.Depth, t.Fingerprint, t.Reason,
			string(refs), string(t.Confidence), t.RequiresApproval, status, string(plan), at); err != nil {
			return err
		}
	}
	return nil
}

func (s *PGStore) LoadChain(ctx context.Context, taskID string) ([]FollowupTask, []string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT depth,fingerprint,reason,evidence_refs,confidence,
		requires_approval,plan FROM next_followup_chain WHERE task_id=$1 ORDER BY depth,created_at`, taskID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var tasks []FollowupTask
	var fps []string
	for rows.Next() {
		var t FollowupTask
		var refs, plan string
		var conf string
		if err := rows.Scan(&t.Depth, &t.Fingerprint, &t.Reason, &refs, &conf, &t.RequiresApproval, &plan); err != nil {
			return nil, nil, err
		}
		t.Confidence = Confidence(conf)
		_ = json.Unmarshal([]byte(refs), &t.EvidenceRefs)
		_ = json.Unmarshal([]byte(plan), &t.Plan)
		tasks = append(tasks, t)
		fps = append(fps, t.Fingerprint)
	}
	return tasks, fps, rows.Err()
}

func (s *PGStore) SaveIntranet(ctx context.Context, taskID string, res *IntranetResult) error {
	if res == nil {
		return errors.New("next: 内网结果为空")
	}
	for _, n := range res.Nodes {
		attrs, _ := json.Marshal(n.Attrs)
		if err := s.exec(ctx, `INSERT INTO next_intranet_nodes(id,task_id,kind,label,attrs,critical,exposure,updated_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,now())
			ON CONFLICT(task_id,id) DO UPDATE SET label=EXCLUDED.label, attrs=EXCLUDED.attrs,
			critical=EXCLUDED.critical, exposure=EXCLUDED.exposure, updated_at=now()`,
			n.ID, taskID, n.Kind, n.Label, string(attrs), n.Critical, n.Exposure); err != nil {
			return err
		}
	}
	for _, e := range res.Edges {
		if err := s.exec(ctx, `INSERT INTO next_intranet_edges(task_id,from_id,to_id,kind,evidence,confidence)
			VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(task_id,from_id,to_id,kind)
			DO UPDATE SET evidence=EXCLUDED.evidence, confidence=EXCLUDED.confidence`,
			taskID, e.From, e.To, e.Kind, e.Evidence, string(e.Confidence)); err != nil {
			return err
		}
	}
	for _, p := range res.Paths {
		steps, _ := json.Marshal(p.Steps)
		ev, _ := json.Marshal(p.Evidence)
		status := p.Status
		if status == "" {
			status = string(PlanWaitingApproval)
		}
		if err := s.exec(ctx, `INSERT INTO next_intranet_paths
			(id,task_id,steps,target,kind,risk,feasibility,evidence,status)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT(task_id,id) DO UPDATE SET steps=EXCLUDED.steps, kind=EXCLUDED.kind, status=EXCLUDED.status`,
			p.ID, taskID, string(steps), p.Target, string(p.Kind), p.Risk, p.Feasibility, string(ev), status); err != nil {
			return err
		}
	}
	for _, c := range res.Cred {
		// 只存暴露位置引用与修复建议，绝不存明文（CredFinding 本身无明文字段）。
		if err := s.exec(ctx, `INSERT INTO next_cred_exposures
			(id,task_id,host_id,location,kind,account_ref,severity,evidence,remediation)
			VALUES($1,$2,'',$3,$4,'',$5,$6,$7)
			ON CONFLICT(task_id,id) DO UPDATE SET severity=EXCLUDED.severity, remediation=EXCLUDED.remediation`,
			c.ExposureID, taskID, c.Detail, c.Kind, c.Severity, c.Evidence, c.Remediation); err != nil {
			return err
		}
	}
	return nil
}

func (s *PGStore) SaveToolAudit(ctx context.Context, rec ToolAuditRecord) error {
	ev, _ := json.Marshal(rec.Evidence)
	keys, _ := json.Marshal(rec.ArgKeys)
	at := rec.At
	if at.IsZero() {
		at = time.Now()
	}
	return s.exec(ctx, `INSERT INTO next_tool_executions
		(task_id,tool_name,source,target,risk,status,reason,evidence,arg_keys,exit_code,duration_ms,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		rec.TaskID, rec.ToolName, rec.Source, rec.Target, rec.Risk, rec.Status, Redact(rec.Reason),
		string(ev), string(keys), rec.ExitCode, rec.DurationMS, at)
}

// --- Task / Usage ---

func (s *PGStore) Save(t *Task) error {
	scope, _ := json.Marshal(t.Scope)
	quota, _ := json.Marshal(t.Quota)
	return s.exec(context.Background(), `INSERT INTO next_tasks
		(id,title,scope,state,quota,rounds,tokens,cost,created_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT(id) DO UPDATE SET title=EXCLUDED.title, scope=EXCLUDED.scope,
		state=EXCLUDED.state, quota=EXCLUDED.quota, rounds=EXCLUDED.rounds,
		tokens=EXCLUDED.tokens, cost=EXCLUDED.cost, updated_at=EXCLUDED.updated_at`,
		t.ID, t.Title, string(scope), string(t.State), string(quota),
		t.Rounds, t.Tokens, t.Cost, t.CreatedAt, t.UpdatedAt)
}

func (s *PGStore) Load(id string) (*Task, error) {
	rows, err := s.DB.QueryContext(context.Background(),
		`SELECT id,title,scope,state,quota,rounds,tokens,cost,created_at,updated_at
		 FROM next_tasks WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("next: 任务 %s 不存在", id)
	}
	var t Task
	var scope, quota, state string
	if err := rows.Scan(&t.ID, &t.Title, &scope, &state, &quota, &t.Rounds, &t.Tokens, &t.Cost, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, err
	}
	t.State = TaskState(state)
	_ = json.Unmarshal([]byte(scope), &t.Scope)
	_ = json.Unmarshal([]byte(quota), &t.Quota)
	return &t, rows.Err()
}

func (s *PGStore) SaveUsage(r UsageRecord) error {
	at := r.At
	if at.IsZero() {
		at = time.Now()
	}
	return s.exec(context.Background(), `INSERT INTO next_usage
		(task_id,purpose,model,provider,input_tokens,output_tokens,cost,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		r.TaskID, r.Purpose, r.Model, r.Provider, r.Usage.InputTokens, r.Usage.OutputTokens, r.Cost, at)
}

// SaveEvent 供 Coordinator.Sink 落库。
func (s *PGStore) SaveEvent(ev AgentEvent) error {
	payload, _ := json.Marshal(ev.Payload)
	at := ev.At
	if at.IsZero() {
		at = time.Now()
	}
	return s.exec(context.Background(), `INSERT INTO next_agent_events(task_id,kind,type,evidence_ref,payload,created_at)
		VALUES($1,$2,$3,$4,$5,$6)`, ev.TaskID, string(ev.Kind), ev.Type, ev.EvidenceRef, string(payload), at)
}

// --- 查询（前端列表/统计/配额/用量，Phase 9 mock 转真实） ---

func (s *PGStore) ListSurfaceEntries(ctx context.Context, taskID string, limit int) ([]SurfaceEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,asset_id,category,title,severity,confidence,evidence_ref,rationale,priority
		FROM next_surface_entries WHERE ($1='' OR task_id=$1) ORDER BY priority,created_at LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SurfaceEntry
	for rows.Next() {
		var e SurfaceEntry
		var conf string
		if err := rows.Scan(&e.ID, &e.AssetID, &e.Category, &e.Title, &e.Severity, &conf, &e.EvidenceRef, &e.Rationale, &e.Priority); err != nil {
			return nil, err
		}
		e.Confidence = Confidence(conf)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *PGStore) ListAdvice(ctx context.Context, taskID string, limit int) ([]Recommendation, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,kind,title,rationale,evidence_refs,priority,risk_level,
		requires_approval,confidence,plan FROM next_advisor_records
		WHERE ($1='' OR task_id=$1) ORDER BY priority,created_at LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Recommendation
	for rows.Next() {
		var r Recommendation
		var kind, conf, refs string
		var plan sql.NullString
		if err := rows.Scan(&r.ID, &kind, &r.Title, &r.Rationale, &refs, &r.Priority, &r.RiskLevel, &r.RequiresApproval, &conf, &plan); err != nil {
			return nil, err
		}
		r.Kind = AdviceKind(kind)
		r.Confidence = Confidence(conf)
		_ = json.Unmarshal([]byte(refs), &r.EvidenceRefs)
		if plan.Valid && plan.String != "" {
			var p PlanTask
			if json.Unmarshal([]byte(plan.String), &p) == nil {
				r.Plan = &p
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type QuotaRow struct {
	TaskID string `json:"task_id"`
	Kind   string `json:"kind"`
	Used   int    `json:"used"`
	Limit  int    `json:"limit"`
}

func (s *PGStore) ListQuota(ctx context.Context, taskID string) ([]QuotaRow, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT task_id,kind,used,quota_limit FROM next_agent_quota
		WHERE ($1='' OR task_id=$1) ORDER BY task_id,kind`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QuotaRow
	for rows.Next() {
		var r QuotaRow
		if err := rows.Scan(&r.TaskID, &r.Kind, &r.Used, &r.Limit); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) UsageSummary(ctx context.Context, taskID string) (map[string]any, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT count(*),coalesce(sum(input_tokens),0),
		coalesce(sum(output_tokens),0),coalesce(sum(cost),0) FROM next_usage
		WHERE ($1='' OR task_id=$1)`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]any{"calls": 0, "input_tokens": 0, "output_tokens": 0, "cost": 0.0}
	if rows.Next() {
		var calls, in, outTok int
		var cost float64
		if err := rows.Scan(&calls, &in, &outTok, &cost); err != nil {
			return nil, err
		}
		out = map[string]any{"calls": calls, "input_tokens": in, "output_tokens": outTok, "cost": cost}
	}
	return out, rows.Err()
}

func (s *PGStore) Stats(ctx context.Context) (map[string]any, error) {
	tables := map[string]string{
		"tasks": "next_tasks", "surface_entries": "next_surface_entries",
		"advisor_records": "next_advisor_records", "followup_chain": "next_followup_chain",
		"intranet_nodes": "next_intranet_nodes", "intranet_paths": "next_intranet_paths",
		"cred_exposures": "next_cred_exposures", "tool_executions": "next_tool_executions",
		"usage_records": "next_usage", "agent_events": "next_agent_events",
	}
	out := map[string]any{}
	for key, table := range tables {
		rows, err := s.DB.QueryContext(ctx, `SELECT count(*) FROM `+table)
		if err != nil {
			return nil, err
		}
		n := 0
		if rows.Next() {
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return nil, err
			}
		}
		rows.Close()
		out[key] = n
	}
	applied, err := s.Applied(ctx)
	if err != nil {
		return nil, err
	}
	versions := make([]int, 0, len(applied))
	for v := range applied {
		versions = append(versions, v)
	}
	sort.Ints(versions)
	out["migration_versions"] = versions
	return out, nil
}

func (s *PGStore) ListToolExecutions(ctx context.Context, taskID string, limit int) ([]ToolAuditRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT task_id,tool_name,coalesce(source,''),coalesce(target,''),
		risk,status,coalesce(reason,''),evidence,arg_keys,coalesce(exit_code,0),coalesce(duration_ms,0),created_at
		FROM next_tool_executions WHERE ($1='' OR task_id=$1) ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolAuditRecord
	for rows.Next() {
		var r ToolAuditRecord
		var ev, keys string
		if err := rows.Scan(&r.TaskID, &r.ToolName, &r.Source, &r.Target, &r.Risk, &r.Status, &r.Reason,
			&ev, &keys, &r.ExitCode, &r.DurationMS, &r.At); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ev), &r.Evidence)
		_ = json.Unmarshal([]byte(keys), &r.ArgKeys)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) ListIntranet(ctx context.Context, taskID string) (map[string]any, error) {
	nodes := []TopoNode{}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,kind,label,attrs,critical,coalesce(exposure,''),updated_at
		FROM next_intranet_nodes WHERE ($1='' OR task_id=$1) ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n TopoNode
		var attrs string
		if err := rows.Scan(&n.ID, &n.Kind, &n.Label, &attrs, &n.Critical, &n.Exposure, &n.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(attrs), &n.Attrs)
		nodes = append(nodes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	edges := []TopoEdge{}
	rows, err = s.DB.QueryContext(ctx, `SELECT from_id,to_id,kind,evidence,confidence
		FROM next_intranet_edges WHERE ($1='' OR task_id=$1) ORDER BY from_id,to_id`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e TopoEdge
		var conf string
		if err := rows.Scan(&e.From, &e.To, &e.Kind, &e.Evidence, &conf); err != nil {
			rows.Close()
			return nil, err
		}
		e.Confidence = Confidence(conf)
		edges = append(edges, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	paths := []AttackPath{}
	rows, err = s.DB.QueryContext(ctx, `SELECT id,steps,target,kind,coalesce(risk,''),coalesce(feasibility,''),evidence,status
		FROM next_intranet_paths WHERE ($1='' OR task_id=$1) ORDER BY created_at`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p AttackPath
		var steps, ev, kind string
		if err := rows.Scan(&p.ID, &steps, &p.Target, &kind, &p.Risk, &p.Feasibility, &ev, &p.Status); err != nil {
			rows.Close()
			return nil, err
		}
		p.Kind = PathKind(kind)
		_ = json.Unmarshal([]byte(steps), &p.Steps)
		_ = json.Unmarshal([]byte(ev), &p.Evidence)
		paths = append(paths, p)
	}
	rows.Close()
	return map[string]any{"nodes": nodes, "edges": edges, "paths": paths}, rows.Err()
}

var (
	_ SurfaceStore   = (*PGStore)(nil)
	_ AdvisorStore   = (*PGStore)(nil)
	_ FollowupStore  = (*PGStore)(nil)
	_ IntranetStore  = (*PGStore)(nil)
	_ ToolAuditStore = (*PGStore)(nil)
	_ QuotaStore     = (*PGStore)(nil)
	_ TaskStore      = (*PGStore)(nil)
	_ Execer         = (*PGStore)(nil)
)
