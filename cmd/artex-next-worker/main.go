// artex-next-worker 原生 Worker（作者：火柴(huocai250)，AGPL-3.0）：
// 注册/心跳 -> 领取集群任务 -> 本地 ToolSystem 全门控执行 -> 回报结果。
// 环境：ARTEX_CLUSTER_CONTROL_URL / ARTEX_CLUSTER_TOKEN / ARTEX_WORKER_ID /
// ARTEX_NEXT_SCOPE_DOMAINS 等（本地 Scope 门控，凭据只传引用不下发）。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/next"
)

func post(client *http.Client, base, token, path string, body any) (int, []byte, error) {
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Cluster-Token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, data, nil
}

func main() {
	base := strings.TrimSuffix(os.Getenv("ARTEX_CLUSTER_CONTROL_URL"), "/")
	if base == "" {
		fmt.Fprintln(os.Stderr, "ARTEX_CLUSTER_CONTROL_URL 必填")
		os.Exit(2)
	}
	token := os.Getenv("ARTEX_CLUSTER_TOKEN")
	workerID := os.Getenv("ARTEX_WORKER_ID")
	if workerID == "" {
		workerID, _ = os.Hostname()
	}
	client := &http.Client{Timeout: 30 * time.Second}
	labels := map[string]string{}
	for _, pair := range strings.Split(os.Getenv("ARTEX_WORKER_LABELS"), ",") {
		if k, v, ok := strings.Cut(pair, "="); ok {
			labels[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	// 注册失败处理（第五轮低项）：addr 缺省用 workerID（控制面要求
	// addr 必填，空 addr 必然 400）；注册非 200/网络错误退避重试
	// 直至成功，不带病进领取循环假装在线（未注册节点 TryAssign
	// 恒失败、永远领不到任务）。
	addr := os.Getenv("ARTEX_WORKER_ADDR")
	if addr == "" {
		addr = workerID
	}
	register := func() bool {
		code, data, err := post(client, base, token, "/api/next/cluster/register", map[string]any{
			"id": workerID, "addr": addr, "capacity": 2, "labels": labels,
		})
		if err != nil || code != http.StatusOK {
			fmt.Printf("[worker] register %s 失败 -> %d %v %s，5s 后重试\n",
				workerID, code, err, strings.TrimSpace(string(data)))
			return false
		}
		fmt.Printf("[worker] register %s ok\n", workerID)
		return true
	}
	for !register() {
		time.Sleep(5 * time.Second)
	}

	// 本地工具系统（全门控：Scope 来自环境，审批经控制面记录）。
	reg := next.NewToolRegistry()
	// CRITICAL 口径与控制面一致：同一环境开关，默认关（第四轮 H3）。
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_NEXT_ENABLE_CRITICAL"))); v == "on" || v == "true" || v == "1" || v == "yes" {
		reg.SetCritical(true)
		fmt.Println("[worker] CRITICAL 已显式开启（ARTEX_NEXT_ENABLE_CRITICAL，仍须控制面审批）")
	}
	// Approver 经控制面校验 approval_id 绑定+一次性消费，不自报放行。
	reg.Approver = func(ctx context.Context, tool string, risk next.RiskLevel, args map[string]any) (bool, error) {
		approvalID, _ := args["_approval_id"].(string)
		planID, _ := args["_plan_id"].(string)
		if approvalID == "" && planID == "" {
			return false, fmt.Errorf("next: %s 无 approval_id，拒绝（先经控制面审批）", tool)
		}
		clean := map[string]any{}
		target := ""
		for k, v := range args {
			if strings.HasPrefix(k, "_") {
				continue
			}
			clean[k] = v
			if k == "target" {
				target, _ = v.(string)
			}
		}
		taskID, _ := args["_task_id"].(string)
		code, data, err := post(client, base, token, "/api/next/cluster/approvals/verify", map[string]any{
			"approval_id": approvalID, "plan_id": planID, "tool": tool,
			"target": target, "args": clean, "consume": true,
			// 第六轮 H2：任务与风险下限一并绑定校验/消费。
			"task_id": taskID, "risk": risk.String(),
		})
		if err != nil {
			return false, fmt.Errorf("next: 控制面审批校验失败: %w", err)
		}
		var out struct {
			Approved bool   `json:"approved"`
			Reason   string `json:"reason"`
		}
		if code != http.StatusOK || json.Unmarshal(data, &out) != nil || !out.Approved {
			return false, fmt.Errorf("next: %s 审批未通过（HTTP %d %s）", tool, code, out.Reason)
		}
		return true, nil
	}
	tools := next.NewToolSystem(reg)
	// 真实执行器：与控制面同口径，第九轮 M2 默认开
	// （ARTEX_NEXT_TOOL_EXEC=off 显式关）；关时外部命令工具
	// 明确 unavailable，不假装执行。
	if next.ExecEnabledFromEnv(os.Getenv) {
		tools.Runner = next.ExecRunner{}
		fmt.Println("[worker] 真实工具执行器已开启（默认开，仍受本地 Scope 门控）")
	} else {
		fmt.Println("[worker] ARTEX_NEXT_TOOL_EXEC=off：外部命令工具将报 unavailable")
	}
	if err := tools.RegisterBuiltinsFromEnv(os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "register tools:", err)
		os.Exit(1)
	}
	scope := next.ScopeFromEnv(os.Getenv)
	tasks := next.NewTaskManager(nil)

	for {
		// 心跳失败（控制面重启丢注册表 404 等）先重注册再领取。
		if code, _, herr := post(client, base, token, "/api/next/cluster/heartbeat",
			map[string]any{"id": workerID}); herr != nil || code != http.StatusOK {
			fmt.Printf("[worker] heartbeat 失败 -> %d %v，尝试重注册\n", code, herr)
			if !register() {
				time.Sleep(5 * time.Second)
				continue
			}
		}
		code, data, err := post(client, base, token, "/api/next/cluster/tasks/claim", map[string]any{
			"node_id": workerID, "labels": labels,
		})
		if err != nil || code != http.StatusOK {
			fmt.Printf("[worker] claim error: %d %v %s\n", code, err,
				strings.TrimSpace(string(data)))
			time.Sleep(5 * time.Second)
			continue
		}
		var claim struct {
			Task *next.ClusterTask `json:"task"`
		}
		if json.Unmarshal(data, &claim) != nil || claim.Task == nil {
			time.Sleep(3 * time.Second)
			continue
		}
		t := claim.Task
		fmt.Printf("[worker] claimed %s kind=%s\n", t.ID, t.Kind)
		result, runErr := execute(context.Background(), tools, tasks, scope, *t)
		errText := ""
		if runErr != nil {
			errText = runErr.Error()
		}
		if code, data, cerr := post(client, base, token, "/api/next/cluster/tasks/complete", map[string]any{
			"id": t.ID, "node_id": workerID, "result": result, "error": errText,
		}); cerr != nil || code != http.StatusOK {
			// 回报失败留痕：任务在控制面仍 running，靠心跳过期/人工处理，
			// 不静默吞掉。
			fmt.Printf("[worker] complete %s 回报失败 -> %d %v %s\n",
				t.ID, code, cerr, strings.TrimSpace(string(data)))
		}
	}
}

func execute(ctx context.Context, tools *next.ToolSystem, tasks *next.TaskManager,
	scope next.Scope, t next.ClusterTask) (json.RawMessage, error) {
	if scope.Empty() {
		return nil, fmt.Errorf("worker 本地 Scope 未配置（ARTEX_NEXT_SCOPE_*），拒绝执行")
	}
	// 第六轮 H3：Worker 本地 Scope 与任务 Scope 取交集；任务未带
	// Scope 或交集为空拒绝，不只凭本地 Scope 放行。
	if t.Scope.Empty() {
		return nil, fmt.Errorf("集群任务未带授权 Scope，拒绝执行（提交方须带 scope）")
	}
	effective := next.IntersectScopes(scope, t.Scope)
	if effective.Empty() {
		return nil, fmt.Errorf("worker 本地 Scope 与任务 Scope 无交集，拒绝执行")
	}
	task, err := tasks.Create("cluster:"+t.ID, effective, next.Quota{})
	if err != nil {
		return nil, err
	}
	_ = tasks.Transition(task.ID, next.TaskRunning)
	running, _ := tasks.Get(task.ID)
	// 审批绑定任务 ID 用控制面任务 ID（第六轮 H2），不用本地随机 ID。
	running.ID = t.TaskID
	var sug next.ToolSuggestion
	if err := json.Unmarshal(t.Payload, &sug); err != nil {
		return nil, fmt.Errorf("载荷非 ToolSuggestion: %w", err)
	}
	// 第六轮 H3：证据不自动伪造——载荷无 evidence_refs 时由
	// ExecuteSuggestion 以 ErrEvidenceMissing 拒绝，不再补
	// cluster:<id> 冒充证据锚定。
	res, err := tools.ExecuteSuggestion(ctx, running, sug)
	raw, _ := json.Marshal(res)
	return raw, err
}
