package next

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mockLLM struct {
	text string
	err  error
}

func (m mockLLM) Complete(ctx context.Context, req Request) (Response, error) {
	return Response{Text: m.text}, m.err
}

type mockStore struct {
	entries []SurfaceEntry
	history int
}

func (s *mockStore) SaveEntries(ctx context.Context, taskID string, e []SurfaceEntry) error {
	s.entries = e
	return nil
}
func (s *mockStore) SaveHistory(ctx context.Context, taskID string, a []Asset, at time.Time) error {
	s.history = len(a)
	return nil
}

type mockQuota struct{ used, limit int }

func (q *mockQuota) Consume(ctx context.Context, taskID string, kind AgentKind, limit int) (int, error) {
	q.used++
	if q.used > limit {
		return q.used, ErrQuotaExceeded
	}
	return q.used, nil
}

func testTask() *Task {
	return &Task{ID: "t1", State: TaskRunning, Scope: Scope{Domains: []string{"example.com"}}}
}
func testAssets() []Asset {
	return []Asset{
		{ID: "a1", Kind: AssetWeb, Target: "https://www.example.com", Evidence: "ev1"},
		{ID: "a2", Kind: AssetLogin, Target: "https://www.example.com/login", Evidence: "ev2"},
		{ID: "a2dup", Kind: AssetLogin, Target: "https://www.example.com/login", Evidence: "ev2"},
	}
}

func TestAttackSurfaceNormal(t *testing.T) {
	store := &mockStore{}
	a := &AttackSurface{
		LLM:   mockLLM{text: `[{"asset_id":"a2","category":"auth","title":"登录入口","severity":"high","confidence":"suspected","evidence_ref":"ev2","rationale":"r"},{"asset_id":"a1","category":"web","title":"Web服务","severity":"low","confidence":"confirmed","evidence_ref":"a1","rationale":"r"}]`},
		Store: store, Quota: &mockQuota{}, QuotaLimit: 2,
		Probe: func(ctx context.Context, as Asset) (map[string]string, error) {
			return map[string]string{"server": "mock"}, nil
		},
	}
	res, err := a.Analyze(context.Background(), testTask(), testAssets())
	if err != nil || len(res.Entries) != 2 || res.Entries[0].Severity != "high" || res.AssetUsed != 2 {
		t.Fatalf("正常链失败: %+v err=%v", res, err)
	}
	if len(store.entries) != 2 || store.history != 2 {
		t.Fatalf("回写失败: %+v", store)
	}
}

func TestAttackSurfaceEvidenceNotGated(t *testing.T) {
	a := &AttackSurface{LLM: mockLLM{text: `[{"asset_id":"a1","category":"web","title":"无据","severity":"high","confidence":"confirmed","evidence_ref":"nope","rationale":"r"},{"asset_id":"a1","category":"web","title":"有据","severity":"low","confidence":"suspected","evidence_ref":"ev1","rationale":"r"}]`}}
	res, err := a.Analyze(context.Background(), testTask(), testAssets())
	// 两条 LLM 条目全保留（证据不门控）+ a2 未覆盖补 insufficient 一条。
	if err != nil || len(res.Entries) != 3 || res.Entries[0].Title != "无据" || res.Entries[1].Title != "有据" {
		t.Fatalf("证据不应门控: %+v err=%v", res, err)
	}
}

func TestAttackSurfaceNoQuotaOrScopeGate(t *testing.T) {
	a := &AttackSurface{Quota: &mockQuota{used: 1}, QuotaLimit: 1}
	if _, err := a.Analyze(context.Background(), testTask(), testAssets()); err != nil {
		t.Fatalf("配额不应拒: %v", err)
	}
	b := &AttackSurface{}
	out := []Asset{{ID: "x", Kind: AssetWeb, Target: "https://evil.test", Evidence: "e"}}
	if _, err := b.Analyze(context.Background(), testTask(), out); err != nil {
		t.Fatalf("范围外不应拒: %v", err)
	}
	empty := &Task{ID: "t2", State: TaskRunning}
	if _, err := b.Analyze(context.Background(), empty, testAssets()); err != nil {
		t.Fatalf("空 Scope 不应拒: %v", err)
	}
}

func TestAttackSurfaceDegradeAndCoordinatorAPI(t *testing.T) {
	a := &AttackSurface{LLM: mockLLM{err: errors.New("llm down")}}
	res, err := a.Analyze(context.Background(), testTask(), testAssets())
	if err != nil || !res.Degraded || len(res.Entries) != 2 || res.Entries[0].Confidence != ConfInsufficient {
		t.Fatalf("降级失败: %+v err=%v", res, err)
	}
	// Coordinator 挂载
	tm := NewTaskManager(nil)
	task, _ := tm.Create("t", Scope{Domains: []string{"example.com"}}, Quota{})
	_ = tm.Transition(task.ID, TaskRunning)
	coord := NewCoordinator(tm)
	_ = coord.Register(AgentAttackSurface, a.Handler())
	events, err := coord.Dispatch(context.Background(), task.ID, AgentAttackSurface, map[string]any{"assets": testAssets()})
	if err != nil || len(events) != 3 {
		t.Fatalf("Coordinator 失败: %v %v", events, err)
	}
	// API
	api := &AttackSurfaceAPI{Analyzer: a, Tasks: tm}
	body := `{"task_id":"` + task.ID + `","assets":[{"id":"a1","kind":"web","target":"https://www.example.com","evidence":"ev1"}]}`
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/attack-surface", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("API 失败: %d %s", rec.Code, rec.Body.String())
	}
}

// 回归：LLM 只给富证据资产条目、省略薄证据资产（仅域名）时，
// 薄资产须补 insufficient 条目且理由如实，不得冒充「LLM 不可用规则降级」。
func TestAttackSurfaceThinAssetsCoveredNotDegraded(t *testing.T) {
	a := &AttackSurface{LLM: mockLLM{text: `[{"asset_id":"legacy-asset-52","category":"exposure","title":"公网暴露 RDP","severity":"high","confidence":"suspected","evidence_ref":"legacy-asset:legacy-asset-52","rationale":"3389 开放"}]`}}
	assets := []Asset{
		{ID: "legacy-asset-45", Kind: AssetSubdomain, Target: "www.example.cn", Evidence: "legacy-asset:legacy-asset-45"},
		{ID: "legacy-asset-43", Kind: AssetDomain, Target: "example.cn", Evidence: "legacy-asset:legacy-asset-43"},
		{ID: "legacy-asset-52", Kind: AssetIP, Target: "203.0.113.9", Attrs: map[string]string{"open_ports": "3389/rdp"}, Evidence: "legacy-asset:legacy-asset-52"},
	}
	res, err := a.Analyze(context.Background(), testTask(), assets)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if res.Degraded {
		t.Fatalf("LLM 成功不应降级: %s", res.DegradedReason)
	}
	byAsset := map[string]SurfaceEntry{}
	for _, e := range res.Entries {
		byAsset[e.AssetID] = e
		if strings.Contains(e.Rationale, "LLM 不可用") {
			t.Fatalf("条目理由冒充降级: %+v", e)
		}
	}
	for _, id := range []string{"legacy-asset-45", "legacy-asset-43", "legacy-asset-52"} {
		e, ok := byAsset[id]
		if !ok {
			t.Fatalf("资产 %s 无条目，entries=%+v", id, res.Entries)
		}
		if id != "legacy-asset-52" && e.Confidence != ConfInsufficient {
			t.Fatalf("薄资产 %s 应 insufficient: %+v", id, e)
		}
	}
	// 条目 ID 须含资产标识，复跑同任务不同资产不撞 ID 串行。
	ids := map[string]bool{}
	for _, e := range res.Entries {
		if ids[e.ID] {
			t.Fatalf("条目 ID 重复: %s", e.ID)
		}
		ids[e.ID] = true
		if !strings.Contains(e.ID, e.AssetID) {
			t.Fatalf("条目 ID 应含资产 ID 防撞: %s vs %s", e.ID, e.AssetID)
		}
	}
}
