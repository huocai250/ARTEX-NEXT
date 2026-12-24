// PG 实体补齐（复审 #19）：项目/报告/Prompt 调试/紧急停止/统一映射落库，
// 事务写入。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

func (s *PGStore) SaveProject(ctx context.Context, p *Project) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.ID == "" {
		p.ID = newID("proj_")
	}
	now := time.Now()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	p.Scope.Subject = p.Subject
	p.Scope.Record = p.Record
	scopeRaw, _ := json.Marshal(p.Scope)
	return s.exec(ctx, `INSERT INTO next_projects(id,name,subject,record,scope,created_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name, subject=EXCLUDED.subject,
		record=EXCLUDED.record, scope=EXCLUDED.scope, updated_at=EXCLUDED.updated_at`,
		p.ID, p.Name, p.Subject, p.Record, string(scopeRaw), p.CreatedAt, p.UpdatedAt)
}

func (s *PGStore) ListProjects(ctx context.Context) ([]Project, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,subject,record,scope,created_at,updated_at FROM next_projects ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		var p Project
		var scopeRaw string
		if err := rows.Scan(&p.ID, &p.Name, &p.Subject, &p.Record, &scopeRaw, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(scopeRaw), &p.Scope)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PGStore) GetProject(ctx context.Context, id string) (*Project, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,subject,record,scope,created_at,updated_at FROM next_projects WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, fmt.Errorf("next: 项目 %s 不存在", id)
	}
	var p Project
	var scopeRaw string
	if err := rows.Scan(&p.ID, &p.Name, &p.Subject, &p.Record, &scopeRaw, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(scopeRaw), &p.Scope)
	return &p, rows.Err()
}

// ReportRecord 报告持久化记录。
type ReportRecord struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	ProjectID string    `json:"project_id,omitempty"`
	Title     string    `json:"title"`
	Format    string    `json:"format"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *PGStore) SaveReport(ctx context.Context, r *ReportRecord) error {
	if r.ID == "" {
		r.ID = newID("report_")
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	if r.Format == "" {
		r.Format = "md"
	}
	return s.exec(ctx, `INSERT INTO next_reports(id,task_id,project_id,title,format,content,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(id) DO UPDATE SET content=EXCLUDED.content, title=EXCLUDED.title`,
		r.ID, r.TaskID, r.ProjectID, r.Title, r.Format, r.Content, r.CreatedAt)
}

func (s *PGStore) ListReports(ctx context.Context, taskID string, limit int) ([]ReportRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,task_id,project_id,title,format,content,created_at
		FROM next_reports WHERE ($1='' OR task_id=$1) ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportRecord
	for rows.Next() {
		var r ReportRecord
		if err := rows.Scan(&r.ID, &r.TaskID, &r.ProjectID, &r.Title, &r.Format, &r.Content, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) SavePromptDebug(ctx context.Context, rec PromptDebugRecord) error {
	if rec.At.IsZero() {
		rec.At = time.Now()
	}
	return s.exec(ctx, `INSERT INTO next_prompt_debug(task_id,agent,template,version,system,user_text,tokens_est,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		rec.TaskID, rec.Agent, rec.Template, rec.Version, rec.System, rec.User, rec.TokensEst, rec.At)
}

func (s *PGStore) ListPromptDebug(ctx context.Context, taskID string, limit int) ([]PromptDebugRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT task_id,agent,template,version,system,user_text,tokens_est,created_at
		FROM next_prompt_debug WHERE ($1='' OR task_id=$1) ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PromptDebugRecord
	for rows.Next() {
		var r PromptDebugRecord
		if err := rows.Scan(&r.TaskID, &r.Agent, &r.Template, &r.Version, &r.System, &r.User, &r.TokensEst, &r.At); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveEmergencyStop 紧急停止持久化（重启仍停）。
func (s *PGStore) SaveEmergencyStop(ctx context.Context, id string, stopped bool, reason string) error {
	return s.exec(ctx, `INSERT INTO next_emergency_stops(id,stopped,reason,updated_at)
		VALUES($1,$2,$3,now()) ON CONFLICT(id) DO UPDATE SET stopped=EXCLUDED.stopped,
		reason=EXCLUDED.reason, updated_at=now()`, id, stopped, reason)
}

// LoadEmergencyStops 启动恢复紧急停止注册表。
func (s *PGStore) LoadEmergencyStops(ctx context.Context) (int, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id FROM next_emergency_stops WHERE stopped`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return n, err
		}
		StopEmergency(id)
		n++
	}
	return n, rows.Err()
}

// SaveUnifiedMapping 统一任务映射持久化。
func (s *PGStore) SaveUnifiedMapping(ctx context.Context, legacyID, nextID string) error {
	return s.exec(ctx, `INSERT INTO next_unified_tasks(legacy_id,next_id) VALUES($1,$2)
		ON CONFLICT(legacy_id) DO UPDATE SET next_id=EXCLUDED.next_id`, legacyID, nextID)
}

// LoadUnifiedMappings 读取全部统一任务映射（启动恢复）。
func (s *PGStore) LoadUnifiedMappings(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT legacy_id, next_id FROM next_unified_tasks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var legacyID, nextID string
		if err := rows.Scan(&legacyID, &nextID); err != nil {
			return nil, err
		}
		out[legacyID] = nextID
	}
	return out, rows.Err()
}

var (
	_ ProjectStore     = (*PGStore)(nil)
	_ PromptDebugStore = (*PGStore)(nil)
)

// RestoreSnapshot 从备份快照前缀恢复 next_ 业务表（事务内 TRUNCATE+INSERT，
// 快照表不存在的跳过）。prefix 须为 BackupSnapshot 返回值，格式校验防注入。
func (s *PGStore) RestoreSnapshot(ctx context.Context, prefix string) (int, error) {
	for _, c := range prefix {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return 0, fmt.Errorf("next: 快照前缀格式无效")
		}
	}
	tables := []string{
		"next_tasks", "next_usage", "next_agent_events", "next_surface_entries",
		"next_asset_history", "next_agent_quota", "next_advisor_records",
		"next_advisor_hypotheses", "next_followup_chain", "next_intranet_nodes",
		"next_intranet_edges", "next_intranet_paths", "next_cred_exposures",
		"next_tools", "next_tool_executions", "next_llm_config", "next_approvals",
		"next_shared_context", "next_models", "next_prompts",
		"next_projects", "next_reports", "next_prompt_debug", "next_cluster_tasks",
		"next_unified_tasks", "next_emergency_stops",
	}
	restored := 0
	for _, table := range tables {
		if err := s.exec(ctx, fmt.Sprintf(
			`TRUNCATE TABLE %s; INSERT INTO %s SELECT * FROM %s%s`, table, table, prefix, table)); err != nil {
			continue // 快照缺表跳过
		}
		restored++
	}
	if restored == 0 {
		return 0, fmt.Errorf("next: 快照 %s 无可恢复表", prefix)
	}
	return restored, nil
}
