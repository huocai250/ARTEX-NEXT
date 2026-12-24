// 集群队列落库 PG 实现（第二轮修复）：next_cluster_tasks（0009）
// 真实读写，重启恢复未完成任务。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// SaveClusterTask 入队落库（幂等 upsert）。
func (s *PGStore) SaveClusterTask(ctx context.Context, t ClusterTask) error {
	payload := string(t.Payload)
	if payload == "" {
		payload = "{}"
	}
	labels, _ := json.Marshal(t.Labels)
	return s.exec(ctx, `INSERT INTO next_cluster_tasks
		(id, task_id, kind, payload, labels, node_id, state, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
		ON CONFLICT (id) DO UPDATE SET state=EXCLUDED.state, node_id=EXCLUDED.node_id,
			updated_at=now()`,
		t.ID, t.TaskID, t.Kind, payload, string(labels), t.NodeID,
		string(t.State), t.CreatedAt)
}

// UpdateClusterTaskState 状态流转落库（claim/complete/fail/cancel）。
func (s *PGStore) UpdateClusterTaskState(ctx context.Context, t ClusterTask) error {
	var result any
	if len(t.Result) > 0 {
		result = string(t.Result)
	}
	return s.exec(ctx, `UPDATE next_cluster_tasks SET state=$2, node_id=$3,
		result=$4, error=$5, updated_at=now() WHERE id=$1`,
		t.ID, string(t.State), t.NodeID, result, t.Error)
}

// LoadClusterTasks 恢复全部集群任务（重启时）。
func (s *PGStore) LoadClusterTasks(ctx context.Context) ([]ClusterTask, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, task_id, kind, payload, labels,
		node_id, state, result, error, created_at FROM next_cluster_tasks
		ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("next: 集群任务恢复查询失败: %w", err)
	}
	defer rows.Close()
	var out []ClusterTask
	for rows.Next() {
		var t ClusterTask
		var payload, labels, result []byte
		var state string
		var created time.Time
		if err := rows.Scan(&t.ID, &t.TaskID, &t.Kind, &payload, &labels,
			&t.NodeID, &state, &result, &t.Error, &created); err != nil {
			return nil, err
		}
		t.State = ClusterTaskState(state)
		t.CreatedAt = created
		if len(payload) > 0 {
			t.Payload = json.RawMessage(payload)
		}
		_ = json.Unmarshal(labels, &t.Labels)
		if len(result) > 0 {
			t.Result = json.RawMessage(result)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
