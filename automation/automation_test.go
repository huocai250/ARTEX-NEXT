package automation

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func strptr(s string) *string { return &s }
func intptr(n int) *int       { return &n }

// --- 17 ---

func TestBuildRunPlanSubstitutesVariables(t *testing.T) {
	plan, err := BuildRunPlan(
		TemplateFields{Name: "周常巡检", Description: "巡检 {{ target }}", Goal: "对 {{target}} 做 {{scope}} 检查", Remark: "模板复跑", WorkerCount: 3},
		RunOverrides{},
		map[string]string{"target": "example.com", "scope": "全量"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Description != "巡检 example.com" || plan.Goal != "对 example.com 做 全量 检查" {
		t.Fatalf("渲染错误: %+v", plan)
	}
	if plan.Name != "周常巡检" || plan.WorkerCount != 3 {
		t.Fatalf("默认值丢失: %+v", plan)
	}
	if strings.Join(plan.Variables, ",") != "scope,target" {
		t.Fatalf("variables = %v", plan.Variables)
	}
}

func TestBuildRunPlanMissingVariableFails(t *testing.T) {
	_, err := BuildRunPlan(
		TemplateFields{Description: "d", Goal: "测 {{target}} 与 {{port}}"},
		RunOverrides{}, map[string]string{"target": "example.com"},
	)
	var mv *MissingVariablesError
	if !errors.As(err, &mv) || len(mv.Missing) != 1 || mv.Missing[0] != "port" {
		t.Fatalf("应报缺 port，得到 %v", err)
	}
}

func TestBuildRunPlanOverridesWinAndRender(t *testing.T) {
	plan, err := BuildRunPlan(
		TemplateFields{Name: "t", Description: "d", Goal: "g", WorkerCount: 1},
		RunOverrides{Goal: strptr("只测 {{target}}"), WorkerCount: intptr(5)},
		map[string]string{"target": "a.example.com"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Goal != "只测 a.example.com" || plan.WorkerCount != 5 || plan.Description != "d" {
		t.Fatalf("覆盖错误: %+v", plan)
	}
	if _, err := BuildRunPlan(TemplateFields{Description: "d", Goal: "g"}, RunOverrides{WorkerCount: intptr(-1)}, nil); err == nil {
		t.Fatal("负 worker_count 应报错")
	}
	if _, err := BuildRunPlan(TemplateFields{Description: " ", Goal: "g"}, RunOverrides{}, nil); err == nil {
		t.Fatal("空 description 应报错")
	}
}

// --- 18 ---

func TestDecideRetestOutcomeClosure(t *testing.T) {
	cases := []struct {
		current, run, verdict string
		action, next          string
		change                bool
	}{
		{"pending", "completed", "fixed", "close", "fixed", true},
		{"fixed", "completed", "fixed", "close", "fixed", false},
		{"fixed", "completed", "reproduced", "reopen", "confirmed", true},
		{"resolved", "completed", "reproduced", "reopen", "confirmed", true},
		{"pending", "completed", "reproduced", "reopen", "confirmed", true},
		{"confirmed", "completed", "reproduced", "keep", "confirmed", false},
		{"in_progress", "completed", "reproduced", "keep", "in_progress", false},
		{"fixed", "completed", "inconclusive", "retry", "fixed", false},
		{"pending", "failed", "", "retry", "pending", false},
		{"pending", "stopped", "fixed", "retry", "pending", false}, // interrupted: verdict must not close
		{"pending", "running", "", "wait", "pending", false},
		{"pending", "completed", "", "retry", "pending", false},
	}
	for _, c := range cases {
		d := DecideRetestOutcome(c.current, c.run, c.verdict, time.Hour)
		if d.Action != c.action || d.NextStatus != c.next || d.ShouldChangeStatus != c.change {
			t.Errorf("%s/%s/%s = %+v, want action=%s next=%s change=%v", c.current, c.run, c.verdict, d, c.action, c.next, c.change)
		}
		if d.Action == "retry" && d.RetryAfter != time.Hour {
			t.Errorf("%s/%s/%s retry backoff = %v", c.current, c.run, c.verdict, d.RetryAfter)
		}
	}
}

func TestPlanRetests(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	week := 7 * 24 * time.Hour
	planned := PlanRetests([]RetestCandidate{
		{FindingID: 1, Status: "fixed", Severity: "low", LastRetestAt: now.Add(-8 * 24 * time.Hour)},          // due
		{FindingID: 2, Status: "fixed", Severity: "critical", LastRetestAt: now.Add(-time.Hour)},              // not due
		{FindingID: 3, Status: "confirmed", Severity: "high"},                                                 // never retested
		{FindingID: 4, Status: "fixed", Severity: "critical", ActiveRetest: true},                             // active: skip
		{FindingID: 5, Status: "false_positive", Severity: "critical"},                                        // terminal: skip
		{FindingID: 6, Status: "resolved", Severity: "critical", LastRetestAt: now.Add(-30 * 24 * time.Hour)}, // due, highest severity
		{FindingID: 7, Status: "pending", Severity: "critical"},                                               // not confirmed yet
	}, now, week, 0)
	if len(planned) != 3 || planned[0].FindingID != 6 || planned[1].FindingID != 3 || planned[2].FindingID != 1 {
		t.Fatalf("planned = %+v", planned)
	}
	if capped := PlanRetests([]RetestCandidate{
		{FindingID: 1, Status: "confirmed", Severity: "low"},
		{FindingID: 2, Status: "confirmed", Severity: "high"},
	}, now, week, 1); len(capped) != 1 || capped[0].FindingID != 2 {
		t.Fatalf("capped = %+v", capped)
	}
}

// --- 20 ---

func TestDiffSnapshots(t *testing.T) {
	oldSet := []AssetSnapshot{
		{Key: "a.example.com", Fields: map[string]any{"status_code": 200, "title": "A", "last_seen": "t1"}},
		{Key: "gone.example.com", Fields: map[string]any{"status_code": 200}},
		{Key: "same.example.com", Fields: map[string]any{"ports": []any{80.0, 443.0}}},
	}
	newSet := []AssetSnapshot{
		{Key: "a.example.com", Fields: map[string]any{"status_code": 403.0, "title": "A", "last_seen": "t2"}},
		{Key: "new.example.com", Fields: map[string]any{"status_code": 200}},
		{Key: "same.example.com", Fields: map[string]any{"ports": []int{80, 443}}},
	}
	added, removed, changed, unchanged := DiffSnapshots(oldSet, newSet, "last_seen")
	if len(added) != 1 || added[0].Key != "new.example.com" {
		t.Fatalf("added = %+v", added)
	}
	if len(removed) != 1 || removed[0].Key != "gone.example.com" {
		t.Fatalf("removed = %+v", removed)
	}
	if len(changed) != 1 || changed[0].Key != "a.example.com" || len(changed[0].Fields) != 1 || changed[0].Fields[0].Field != "status_code" {
		t.Fatalf("changed = %+v", changed)
	}
	if unchanged != 1 {
		t.Fatalf("unchanged = %d (int/float and slice forms must compare equal)", unchanged)
	}
}

func TestMonitorBaselineThenDiffAndHistory(t *testing.T) {
	m := NewMonitor(2, "last_seen")
	base := []AssetSnapshot{{Key: "a.example.com", Fields: map[string]any{"status_code": 200}}}
	cs := m.Observe("task:1", base)
	if !cs.Baseline || cs.Total() != 0 {
		t.Fatalf("first observe must baseline silently: %+v", cs)
	}
	cs = m.Observe("task:1", base)
	if cs.Baseline || cs.Total() != 0 || len(m.History("task:1")) != 0 {
		t.Fatalf("identical observe must be quiet: %+v", cs)
	}
	cs = m.Observe("task:1", []AssetSnapshot{
		{Key: "a.example.com", Fields: map[string]any{"status_code": 500}},
		{Key: "b.example.com"},
	})
	if cs.Total() != 2 || len(m.History("task:1")) != 1 {
		t.Fatalf("diff/history wrong: %+v history=%v", cs, m.History("task:1"))
	}
	if !strings.Contains(cs.Summary(), "新增 1") || !strings.Contains(cs.Summary(), "变更 1") {
		t.Fatalf("summary = %q", cs.Summary())
	}
	m.Reset("task:1")
	if cs := m.Observe("task:1", base); !cs.Baseline {
		t.Fatal("after Reset the next observe must re-baseline")
	}
	if got := m.Scopes(); len(got) != 1 || got[0] != "task:1" {
		t.Fatalf("scopes = %v", got)
	}
}

func TestFingerprintOrderIndependent(t *testing.T) {
	a := []AssetSnapshot{{Key: "x", Fields: map[string]any{"a": 1, "b": 2}}, {Key: "y"}}
	b := []AssetSnapshot{{Key: "y"}, {Key: "x", Fields: map[string]any{"b": 2, "a": 1}}}
	if Fingerprint(a) != Fingerprint(b) {
		t.Fatal("fingerprint must not depend on input order")
	}
}
