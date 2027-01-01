// 集群注册/分发测试（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func testRegistry(now *time.Time) *ClusterRegistry {
	r := NewClusterRegistry()
	r.Now = func() time.Time { return *now }
	r.HeartbeatTTL = 30 * time.Second
	return r
}

func TestClusterRegisterAndList(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := testRegistry(&now)
	if err := r.Register(Node{ID: "n2", Addr: "10.0.0.2:9000", Capacity: 2,
		Labels: map[string]string{"zone": "b"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(Node{ID: "n1", Addr: "10.0.0.1:9000"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(Node{ID: "", Addr: "x"}); err == nil {
		t.Fatal("空 ID 应报错")
	}
	nodes := r.List()
	if len(nodes) != 2 || nodes[0].ID != "n1" || nodes[1].ID != "n2" {
		t.Fatalf("List 应按 ID 排序: %+v", nodes)
	}
	if nodes[0].Capacity != 1 || nodes[0].Status != NodeOnline {
		t.Fatalf("默认值不对: %+v", nodes[0])
	}
	// 返回副本，改动不影响注册表。
	nodes[1].Labels["zone"] = "hacked"
	if r.List()[1].Labels["zone"] != "b" {
		t.Fatal("List 应返回副本")
	}
}

func TestClusterHeartbeatExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := testRegistry(&now)
	_ = r.Register(Node{ID: "n1", Addr: "a:1", Capacity: 1})
	_ = r.Register(Node{ID: "n2", Addr: "a:2", Capacity: 1})

	now = now.Add(20 * time.Second)
	if err := r.Heartbeat("n1"); err != nil {
		t.Fatal(err)
	}
	if err := r.Heartbeat("ghost"); err == nil {
		t.Fatal("未注册节点心跳应报错")
	}
	now = now.Add(20 * time.Second) // n1 心跳 20s 前（存活），n2 40s 前（过期）
	alive := r.Alive(now, 30*time.Second)
	if len(alive) != 1 || alive[0].ID != "n1" {
		t.Fatalf("Alive 应只剩 n1: %+v", alive)
	}
	// 过期节点不参与分发：n1 容量占满后无节点可用。
	if _, err := r.Dispatch("t1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Dispatch("t2", nil); !errors.Is(err, ErrNoNodeAvailable) {
		t.Fatalf("应无可用节点, got %v", err)
	}
}

func TestClusterDispatchSelection(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := testRegistry(&now)
	_ = r.Register(Node{ID: "gpu1", Addr: "a:1", Capacity: 2,
		Labels: map[string]string{"kind": "gpu", "zone": "a"}})
	_ = r.Register(Node{ID: "cpu1", Addr: "a:2", Capacity: 4,
		Labels: map[string]string{"kind": "cpu", "zone": "a"}})
	_ = r.Register(Node{ID: "drain1", Addr: "a:3", Capacity: 4, Status: NodeDraining,
		Labels: map[string]string{"kind": "gpu", "zone": "a"}})

	// 标签过滤：gpu 任务只能去 gpu1（drain1 不接新任务）。
	n, err := r.Dispatch("t-gpu", map[string]string{"kind": "gpu"})
	if err != nil || n.ID != "gpu1" || n.Load != 1 {
		t.Fatalf("gpu 分发不对: %+v err=%v", n, err)
	}
	// 同一 taskID 重复分发不重复计数。
	n, err = r.Dispatch("t-gpu", map[string]string{"kind": "gpu"})
	if err != nil || n.Load != 1 {
		t.Fatalf("重复分发应返回原节点且不计数: %+v err=%v", n, err)
	}
	// 无标签：负载率 cpu1=0 < gpu1=0.5，选 cpu1。
	n, err = r.Dispatch("t-any", nil)
	if err != nil || n.ID != "cpu1" {
		t.Fatalf("应选负载率最低的 cpu1: %+v err=%v", n, err)
	}
	// 释放后负载回落。
	if !r.Release("t-gpu") || r.Release("t-gpu") {
		t.Fatal("Release 应首次 true、重复 false")
	}
	for _, node := range r.List() {
		if node.ID == "gpu1" && node.Load != 0 {
			t.Fatalf("释放后 gpu1 Load 应为 0: %+v", node)
		}
	}
	// 标签无匹配报错。
	if _, err := r.Dispatch("t-x", map[string]string{"kind": "tpu"}); !errors.Is(err, ErrNoNodeAvailable) {
		t.Fatalf("标签无匹配应报错, got %v", err)
	}
}

func TestClusterDispatchCapacityFull(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := testRegistry(&now)
	_ = r.Register(Node{ID: "n1", Addr: "a:1", Capacity: 1})
	if _, err := r.Dispatch("t1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Dispatch("t2", nil); !errors.Is(err, ErrNoNodeAvailable) {
		t.Fatalf("容量满应报错, got %v", err)
	}
	r.Release("t1")
	if _, err := r.Dispatch("t2", nil); err != nil {
		t.Fatalf("释放后应可分发: %v", err)
	}
}

func TestClusterAPI(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := testRegistry(&now)
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()

	post := func(path, body string) (int, map[string]any) {
		resp, err := http.Post(srv.URL+path, "application/json", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	code, _ := post("/api/next/cluster/register",
		`{"id":"n1","addr":"10.0.0.1:9000","capacity":2,"labels":{"kind":"gpu"}}`)
	if code != 200 {
		t.Fatalf("register 应 200, got %d", code)
	}
	code, _ = post("/api/next/cluster/register", `{"id":"","addr":""}`)
	if code != 400 {
		t.Fatalf("无效 register 应 400, got %d", code)
	}
	code, _ = post("/api/next/cluster/heartbeat", `{"id":"n1"}`)
	if code != 200 {
		t.Fatalf("heartbeat 应 200, got %d", code)
	}
	code, _ = post("/api/next/cluster/heartbeat", `{"id":"ghost"}`)
	if code != 404 {
		t.Fatalf("未注册 heartbeat 应 404, got %d", code)
	}

	resp, err := http.Get(srv.URL + "/api/next/cluster/nodes")
	if err != nil {
		t.Fatal(err)
	}
	var listOut struct {
		Nodes []struct {
			ID    string `json:"id"`
			Alive bool   `json:"alive"`
		} `json:"nodes"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listOut)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(listOut.Nodes) != 1 || !listOut.Nodes[0].Alive {
		t.Fatalf("nodes 不对: %d %+v", resp.StatusCode, listOut)
	}

	code, out := post("/api/next/cluster/dispatch",
		`{"task_id":"t1","required_labels":{"kind":"gpu"}}`)
	node, _ := out["node"].(map[string]any)
	if code != 200 || node["id"] != "n1" {
		t.Fatalf("dispatch 不对: %d %+v", code, out)
	}
	code, _ = post("/api/next/cluster/dispatch",
		`{"task_id":"t2","required_labels":{"kind":"tpu"}}`)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("无节点 dispatch 应 503, got %d", code)
	}
}

func TestClusterTokenCompatibilityAndAudit(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := testRegistry(&now)
	r.AuthToken = "test-token"
	var events []ClusterAuditEvent
	r.Audit = func(ev ClusterAuditEvent) { events = append(events, ev) }
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()

	// AuthToken 是兼容配置字段，集群路由不从请求身份或令牌推导拒绝。
	resp, err := http.Get(srv.URL + "/api/next/cluster/nodes")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("集群兼容路由不应因无令牌拒绝，got %d", resp.StatusCode)
	}
	// 带 Bearer 的既有客户端仍可注册。
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/next/cluster/register",
		bytes.NewBufferString(`{"id":"n1","addr":"a:1","capacity":1}`))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("认证 register 应 200, got %d", resp.StatusCode)
	}
	if _, err := r.Dispatch("t1", nil); err != nil {
		t.Fatal(err)
	}
	r.Release("t1")
	types := map[string]bool{}
	for _, ev := range events {
		types[ev.Type] = true
	}
	for _, want := range []string{"register", "dispatch", "release"} {
		if !types[want] {
			t.Fatalf("审计缺 %s 事件: %+v", want, events)
		}
	}
	// 身份上下文保留给上层审计，不改变集群 Handler 的兼容行为。
	h := r.Handler()
	adminReq := httptest.NewRequest("GET", "/api/next/cluster/nodes", nil)
	adminReq = adminReq.WithContext(WithRole(context.Background(), RoleAdmin))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, adminReq)
	if rec.Code != 200 {
		t.Fatalf("admin JWT 访问集群 Handler 应 200, got %d", rec.Code)
	}
	opReq := httptest.NewRequest("GET", "/api/next/cluster/nodes", nil)
	opReq = opReq.WithContext(WithRole(context.Background(), RoleOperator))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, opReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator 使用兼容集群 Handler 应 200, got %d", rec.Code)
	}
}
