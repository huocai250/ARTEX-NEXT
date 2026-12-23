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

func TestAttackSurfaceEvidenceRejected(t *testing.T) {
	a := &AttackSurface{LLM: mockLLM{text: `[{"asset_id":"a1","category":"web","title":"无据","severity":"high","confidence":"confirmed","evidence_ref":"nope","rationale":"r"},{"asset_id":"a1","category":"web","title":"有据","severity":"low","confidence":"suspected","evidence_ref":"ev1","rationale":"r"}]`}}
	res, err := a.Analyze(context.Background(), testTask(), testAssets())
	if err != nil || len(res.Entries) != 1 || len(res.Rejected) != 1 {
		t.Fatalf("证据校验失败: %+v err=%v", res, err)
	}
}

func TestAttackSurfaceQuotaAndScope(t *testing.T) {
	a := &AttackSurface{Quota: &mockQuota{used: 1}, QuotaLimit: 1}
	if _, err := a.Analyze(context.Background(), testTask(), testAssets()); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("配额超限未拒: %v", err)
	}
	b := &AttackSurface{}
	out := []Asset{{ID: "x", Kind: AssetWeb, Target: "https://evil.test", Evidence: "e"}}
	if _, err := b.Analyze(context.Background(), testTask(), out); err == nil || !strings.Contains(err.Error(), "不在授权范围") {
		t.Fatalf("范围外未拒: %v", err)
	}
	empty := &Task{ID: "t2", State: TaskRunning}
	if _, err := b.Analyze(context.Background(), empty, testAssets()); err == nil {
		t.Fatal("空 Scope 未拒")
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
