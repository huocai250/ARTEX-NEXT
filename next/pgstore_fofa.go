package next

import (
	"context"
	"encoding/json"
	"fmt"
)

// FofaLedger 是跨导入去重所需的持久台账。检查失败时导入应 fail closed，避免重复开任务。
type FofaLedger interface {
	ExistingFofaTargets(ctx context.Context, targets []string) (map[string]bool, error)
	SaveFofaTargets(ctx context.Context, records []FofaTargetRecord) error
}

type FofaTargetRecord struct {
	Target      string
	Host        string
	IP          string
	Port        int
	Protocol    string
	Title       string
	SourceQuery string
	TaskID      string
}

func (s *PGStore) ExistingFofaTargets(ctx context.Context, targets []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(targets) == 0 {
		return out, nil
	}
	raw, err := json.Marshal(targets)
	if err != nil {
		return nil, err
	}
	// 单参数 JSONB 数组展开，避免拼接 SQL 或把目标当标识符。
	rows, err := s.DB.QueryContext(ctx, `SELECT target FROM next_fofa_targets
		WHERE target IN (SELECT jsonb_array_elements_text($1::jsonb))`, string(raw))
	if err != nil {
		return nil, fmt.Errorf("读取 FOFA 导入台账失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var target string
		if err := rows.Scan(&target); err != nil {
			return nil, fmt.Errorf("读取 FOFA 目标失败: %w", err)
		}
		out[target] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历 FOFA 导入台账失败: %w", err)
	}
	return out, nil
}

func (s *PGStore) SaveFofaTargets(ctx context.Context, records []FofaTargetRecord) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("开始保存 FOFA 导入台账失败: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	for _, rec := range records {
		if rec.Target == "" || rec.TaskID == "" {
			return fmt.Errorf("FOFA 台账记录缺少目标或任务 ID")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO next_fofa_targets
			(target,host,ip,port,protocol,title,source_query,task_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(target) DO NOTHING`,
			rec.Target, rec.Host, rec.IP, rec.Port, rec.Protocol, rec.Title, rec.SourceQuery, rec.TaskID); err != nil {
			return fmt.Errorf("写入 FOFA 导入台账失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交 FOFA 导入台账失败: %w", err)
	}
	committed = true
	return nil
}

var _ FofaLedger = (*PGStore)(nil)
