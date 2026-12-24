package next

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func intranetTask() *Task {
	return &Task{ID: "t1", State: TaskRunning, Scope: Scope{CIDRs: []string{"10.0.0.0/24"}}}
}
func intranetInput() IntranetInput {
	svcs := []ServiceInfo{}
	for i, n := range []string{"smb", "ssh", "rdp", "telnet", "ldap", "kerberos", "winrm", "mysql", "ftp", "http", "https", "dns", "snmp", "vnc", "mssql", "oracle"} {
		svcs = append(svcs, ServiceInfo{Port: 1000 + i, Name: n})
	}
	return IntranetInput{
		Hosts: []HostAsset{
			{ID: "ws1", IP: "10.0.0.10", Hostname: "ws1", Segment: "10.0.0.0/24", Domain: "corp.local", Role: "workstation", Evidence: "ev-ws"},
			{ID: "srv1", IP: "10.0.0.20", Hostname: "srv1", Segment: "10.0.0.0/24", Domain: "corp.local", Role: "server", Evidence: "ev-srv"},
			{ID: "dc1", IP: "10.0.0.30", Hostname: "dc1", Segment: "10.0.0.0/24", Domain: "corp.local", Role: "dc", Evidence: "ev-dc"},
			{ID: "hp1", IP: "10.0.0.99", Hostname: "hp1", Role: "unknown", Services: svcs, Evidence: "ev-hp"},
		},
		Identities: []Identity{
			{ID: "u1", Name: "alice", Kind: "user", Domain: "corp.local", Privileges: []string{"domain-admin"}, Evidence: "ev-u1"},
			{ID: "svc1", Name: "svc-backup", Kind: "service-account", Domain: "corp.local", Privileges: []string{"backup-operator"}, Evidence: "ev-svc"},
		},
		Relations: []Relation{
			{From: "ws1", To: "srv1", Kind: "reachable", Evidence: "ev-r1", Confidence: ConfConfirmed},
			{From: "srv1", To: "dc1", Kind: "admin-on", Evidence: "ev-r2", Confidence: ConfConfirmed},
			{From: "u1", To: "dc1", Kind: "delegates", Evidence: "ev-r3"},
			{From: "ws1", To: "ghost", Kind: "reachable", Evidence: "ev-r4"},
		},
		Exposures: []CredExposure{
			{ID: "c1", HostID: "srv1", Location: "srv1:/opt/app/config.yml", Kind: "config", AccountRef: "svc1", Severity: "high", Evidence: "ev-c1"},
		},
		EntryHostIDs: []string{"ws1"},
	}
}

type mockIntranetStore struct{ saved bool }

func (s *mockIntranetStore) SaveIntranet(ctx context.Context, taskID string, res *IntranetResult) error {
	s.saved = true
	return nil
}

func TestIntranetNormal(t *testing.T) {
	store := &mockIntranetStore{}
	in := &Intranet{Store: store, Quota: &mockQuota{}, QuotaLimit: 3}
	res, err := in.Assess(context.Background(), intranetTask(), intranetInput())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Domains) != 1 || len(res.Domains[0].Controllers) != 1 || res.Domains[0].IdentityCount != 2 {
		t.Fatalf("域识别失败: %+v", res.Domains)
	}
	if len(res.Paths) == 0 {
		t.Fatal("应有到关键资产的路径")
	}
	p := res.Paths[len(res.Paths)-1]
	for _, cand := range res.Paths {
		if cand.Target == "dc1" {
			p = cand
		}
	}
	if p.Target != "dc1" || p.Kind != PathConfirmedConfig || p.Status != "WAITING_APPROVAL" {
		t.Fatalf("路径层级/待审批错误: %+v", p)
	}
	if len(res.PrivRisks) < 3 || len(res.Cred) != 1 || res.Cred[0].Remediation == "" {
		t.Fatalf("权限/凭据风险缺失: %+v %+v", res.PrivRisks, res.Cred)
	}
	if len(res.Honeypots) != 1 || res.Honeypots[0].HostID != "hp1" {
		t.Fatalf("蜜罐识别失败: %+v", res.Honeypots)
	}
	if len(res.Rejected) == 0 || !store.saved {
		t.Fatalf("拒绝记录/落库失败: %+v saved=%v", res.Rejected, store.saved)
	}
}

func TestIntranetRejections(t *testing.T) {
	in := &Intranet{}
	// 空 Scope
	if _, err := in.Assess(context.Background(), &Task{ID: "t", State: TaskRunning}, intranetInput()); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("空Scope应拒: %v", err)
	}
	// 越界主机整轮拒
	bad := intranetInput()
	bad.Hosts[0].IP = "192.168.9.9"
	if _, err := in.Assess(context.Background(), intranetTask(), bad); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("越界应拒: %v", err)
	}
	// 缺证据
	bad2 := intranetInput()
	bad2.Hosts[0].Evidence = ""
	if _, err := in.Assess(context.Background(), intranetTask(), bad2); err == nil {
		t.Fatal("缺证据应拒")
	}
	// 凭据明文标记拒绝记录
	bad3 := intranetInput()
	bad3.Exposures[0].Location = "config password=hunter2"
	if _, err := in.Assess(context.Background(), intranetTask(), bad3); err == nil || !strings.Contains(err.Error(), "明文") {
		t.Fatalf("明文应拒: %v", err)
	}
	// 配额超限
	in2 := &Intranet{Quota: &mockQuota{used: 3, limit: 3}, QuotaLimit: 3}
	if _, err := in2.Assess(context.Background(), intranetTask(), intranetInput()); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("配额应拒: %v", err)
	}
}

func TestIntranetCoordinatorAndAPI(t *testing.T) {
	tm := NewTaskManager(nil)
	task, err := tm.Create("内网评估", Scope{CIDRs: []string{"10.0.0.0/24"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	_ = tm.Transition(task.ID, TaskRunning)
	in := &Intranet{}
	coord := NewCoordinator(tm)
	_ = coord.Register(AgentIntranet, in.Handler())
	events, err := coord.Dispatch(context.Background(), task.ID, AgentIntranet, map[string]any{"intranet": intranetInput()})
	if err != nil || len(events) < 2 {
		t.Fatalf("Coordinator 失败: %v %+v", err, events)
	}
	api := &IntranetAPI{Intranet: in, Tasks: tm}
	body := `{"task_id":"` + task.ID + `","input":{"hosts":[{"id":"h1","ip":"10.0.0.5","role":"workstation","evidence":"e1"}]}}`
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/intranet", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("API 失败: %d %s", rec.Code, rec.Body.String())
	}
	rec2 := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/next/intranet/health", nil))
	if rec2.Code != 200 {
		t.Fatalf("health 失败: %d", rec2.Code)
	}
	// 越界 API 403
	bad := `{"task_id":"` + task.ID + `","input":{"hosts":[{"id":"h1","ip":"8.8.8.8","evidence":"e1"}]}}`
	rec3 := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "/api/next/intranet", strings.NewReader(bad)))
	if rec3.Code != 403 {
		t.Fatalf("越界应403: %d", rec3.Code)
	}
}
