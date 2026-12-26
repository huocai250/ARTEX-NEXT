// artex-next-worker 原生 Worker（作者：火柴(huocai250)，AGPL-3.0）：
// 本地工具就绪 -> 注册/心跳 -> 领取集群任务 -> 本地 ToolSystem
// 参数校验后直接执行（无范围/审批门控）-> 回报结果。
// 环境：ARTEX_CLUSTER_CONTROL_URL / ARTEX_CLUSTER_TOKEN /
// ARTEX_WORKER_ID / ARTEX_WORKER_CAPACITY（注册容量，默认 2；
// 本进程领取循环为串行执行，容量是控制面分发上限）等。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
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
	// 先备好本地工具再注册：注册 ok 必须意味着能领任务执行，
	// 不能先报注册成功再因工具注册失败退出。
	reg := next.NewToolRegistry()
	tools := next.NewToolSystem(reg)
	// 外部二进制执行器默认开（ARTEX_NEXT_TOOL_EXEC=off 关）；
	// 关时无适配器的外部工具报 unavailable，内置适配器照常执行。
	if next.ExecEnabledFromEnv(os.Getenv) {
		tools.Runner = next.ExecRunner{}
		fmt.Println("[worker] 外部工具执行器已开启（外部命令优先于内置适配器）")
	} else {
		fmt.Println("[worker] ARTEX_NEXT_TOOL_EXEC=off：外部命令工具将报 unavailable，内置适配器照常执行")
	}
	if err := tools.RegisterBuiltinsFromEnv(os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "register tools:", err)
		os.Exit(1)
	}
	for _, d := range tools.Defs() {
		if ok, msg := tools.Health(d.Name); !ok {
			fmt.Printf("[worker] 警告: 工具 %s 健康检查不通过: %s\n", d.Name, msg)
		}
	}
	capacity := workerCapacity(os.Getenv("ARTEX_WORKER_CAPACITY"))
	// 注册失败处理：addr 缺省用 workerID（控制面要求 addr 必填，
	// 空 addr 必然 400）；注册非 200/网络错误退避重试直至成功，
	// 不带病进领取循环假装在线。
	addr := os.Getenv("ARTEX_WORKER_ADDR")
	if addr == "" {
		addr = workerID
	}
	register := func() bool {
		code, data, err := post(client, base, token, "/api/next/cluster/register", map[string]any{
			"id": workerID, "addr": addr, "capacity": capacity, "labels": labels,
		})
		if err != nil || code != http.StatusOK {
			fmt.Printf("[worker] register %s 失败 -> %d %v %s，5s 后重试\n",
				workerID, code, err, strings.TrimSpace(string(data)))
			return false
		}
		fmt.Printf("[worker] register %s ok (capacity=%d, tools=%d)\n", workerID, capacity, len(tools.Defs()))
		return true
	}
	for !register() {
		time.Sleep(5 * time.Second)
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
		if err := json.Unmarshal(data, &claim); err != nil {
			// 响应损坏与无任务不可混为一谈：明示并退避重试。
			fmt.Printf("[worker] claim 响应 JSON 损坏（非空闲）: %v，5s 后重试\n", err)
			time.Sleep(5 * time.Second)
			continue
		}
		if claim.Task == nil {
			time.Sleep(3 * time.Second) // 无任务，空闲等待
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
	effective := next.IntersectScopes(scope, t.Scope)
	task, err := tasks.Create("cluster:"+t.ID, effective, next.Quota{})
	if err != nil {
		return nil, err
	}
	_ = tasks.Transition(task.ID, next.TaskRunning)
	running, _ := tasks.Get(task.ID)
	// 任务 ID 用控制面任务 ID（结果/审计归属一致），不用本地随机 ID。
	running.ID = t.TaskID
	var sug next.ToolSuggestion
	if err := json.Unmarshal(t.Payload, &sug); err != nil {
		return nil, fmt.Errorf("载荷非 ToolSuggestion: %w", err)
	}
	// 证据不自动伪造：载荷无 evidence_refs 时如实为空，
	// 不补 cluster:<id> 冒充证据锚定。
	res, err := tools.ExecuteSuggestion(ctx, running, sug)
	raw, _ := json.Marshal(res)
	return raw, err
}

// workerCapacity 解析 ARTEX_WORKER_CAPACITY（注册容量）：
// 缺省 2；填了无效值回 2 并警告，不静默忽略配置。
func workerCapacity(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 2
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		fmt.Printf("[worker] 警告: ARTEX_WORKER_CAPACITY=%q 无效，已按默认值 2 注册\n", raw)
		return 2
	}
	if n > 64 {
		fmt.Printf("[worker] 警告: ARTEX_WORKER_CAPACITY=%d 过大，已截断为 64\n", n)
		return 64
	}
	return n
}
