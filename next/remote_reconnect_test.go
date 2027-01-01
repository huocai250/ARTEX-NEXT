package next

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestReconnectOfflineSkipsOnlineSessions(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	mgr := NewRemoteManager()
	ctx := context.Background()
	first, err := mgr.Register(ctx, RemoteRegistration{Name: "first", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	second, err := mgr.Register(ctx, RemoteRegistration{Name: "second", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	online, err := mgr.Register(ctx, RemoteRegistration{Name: "online", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first.ID, second.ID} {
		if ok, err := mgr.DisconnectChecked(id); !ok || err != nil {
			t.Fatalf("disconnect %s: ok=%v err=%v", id, ok, err)
		}
	}
	before := fixture.requestCount()
	report := mgr.ReconnectOffline(ctx)
	if report.Attempted != 2 || report.Online != 2 || len(report.Results) != 2 {
		t.Fatalf("unexpected reconnect report: %#v", report)
	}
	for _, result := range report.Results {
		if !result.Online || result.Error != "" || result.ID == online.ID {
			t.Fatalf("unexpected per-session result: %#v", result)
		}
	}
	if got := fixture.requestCount() - before; got != 2 {
		t.Fatalf("remote ping requests=%d, want 2 (online session must be skipped)", got)
	}
	for _, id := range []string{first.ID, second.ID, online.ID} {
		view, ok := mgr.Get(id)
		if !ok || !view.Online {
			t.Fatalf("session %s not online after reconnect: %#v ok=%v", id, view, ok)
		}
	}
	if _, _, err := mgr.Run(ctx, first.ID, RemoteAction{Action: "exec", Command: "whoami"}); err != nil {
		t.Fatalf("run after reconnect: %v", err)
	}
}

func TestReconnectOfflineAfterPersistentRestart(t *testing.T) {
	_, srv := newRemoteFixture(t)
	path := filepath.Join(t.TempDir(), "remote-sessions.json")
	vault := newMemoryRemoteVault()
	ctx := context.Background()
	firstMgr, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	first, err := firstMgr.Register(ctx, RemoteRegistration{Name: "alpha", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	second, err := firstMgr.Register(ctx, RemoteRegistration{Name: "beta", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	heldOffline, err := firstMgr.Register(ctx, RemoteRegistration{Name: "held-offline", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := firstMgr.DisconnectChecked(heldOffline.ID); !ok || err != nil {
		t.Fatalf("operator disconnect: ok=%v err=%v", ok, err)
	}
	restarted, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range restarted.List() {
		if view.Online {
			t.Fatalf("restored session unexpectedly online: %#v", view)
		}
	}
	// 启动自动恢复只处理因重启而离线的会话，不覆盖操作员明确标记离线的意图。
	report := restarted.ReconnectRestored(ctx)
	if report.Attempted != 2 || report.Online != 2 {
		t.Fatalf("unexpected restart reconnect report: %#v", report)
	}
	if view, _ := restarted.Get(heldOffline.ID); view.Online || view.LastError != remoteOperatorOffline {
		t.Fatalf("operator-held session was reconnected by startup recovery: %#v", view)
	}
	for _, id := range []string{first.ID, second.ID} {
		view, ok := restarted.Get(id)
		if !ok || !view.Online || view.OS != "Linux-remote-fixture" {
			t.Fatalf("restored session did not recover over real transport: %#v ok=%v", view, ok)
		}
	}
	// 恢复后的会话已经通过真实 ping，后续控制动作应立即可用。
	if result, _, err := restarted.Run(ctx, second.ID, RemoteAction{Action: "exec", Command: "whoami"}); err != nil {
		t.Fatalf("run after restart reconnect: %v", err)
	} else if result["exit_code"] != int64(0) {
		t.Fatalf("unexpected exec result after reconnect: %#v", result)
	}
	// 手动批量重连允许操作员主动恢复之前标记离线的会话。
	manual := restarted.ReconnectOffline(ctx)
	if manual.Attempted != 1 || manual.Online != 1 || len(manual.Results) != 1 || manual.Results[0].ID != heldOffline.ID {
		t.Fatalf("unexpected manual reconnect report for operator-held session: %#v", manual)
	}
}

func TestReconnectRestoredForTaskIsScoped(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	path := filepath.Join(t.TempDir(), "remote-sessions.json")
	vault := newMemoryRemoteVault()
	ctx := context.Background()
	firstMgr, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	target := srv.URL + "/art_fixture.jsp"
	first, err := firstMgr.Register(ctx, RemoteRegistration{Name: "first-a", Target: target, Token: remoteTestToken, TaskID: "task-a"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := firstMgr.Register(ctx, RemoteRegistration{Name: "second-a", Target: target, Token: remoteTestToken, TaskID: "task-a"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := firstMgr.Register(ctx, RemoteRegistration{Name: "other-b", Target: target, Token: remoteTestToken, TaskID: "task-b"})
	if err != nil {
		t.Fatal(err)
	}
	held, err := firstMgr.Register(ctx, RemoteRegistration{Name: "held-a", Target: target, Token: remoteTestToken, TaskID: "task-a"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := firstMgr.DisconnectChecked(held.ID); !ok || err != nil {
		t.Fatalf("operator disconnect: ok=%v err=%v", ok, err)
	}
	restarted, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	before := fixture.requestCount()
	report := restarted.ReconnectRestoredForTask(ctx, "task-a")
	if report.Attempted != 2 || report.Online != 2 || len(report.Results) != 2 {
		t.Fatalf("unexpected task-scoped recovery report: %#v", report)
	}
	for _, result := range report.Results {
		if !result.Online || result.Error != "" || (result.ID != first.ID && result.ID != second.ID) {
			t.Fatalf("unexpected task-scoped result: %#v", result)
		}
	}
	if got := fixture.requestCount() - before; got != 2 {
		t.Fatalf("remote ping requests=%d, want 2 (other task and operator-held session must be skipped)", got)
	}
	for _, id := range []string{first.ID, second.ID} {
		if view, ok := restarted.Get(id); !ok || !view.Online {
			t.Fatalf("task-a session not restored: %#v ok=%v", view, ok)
		}
	}
	if view, _ := restarted.Get(other.ID); view.Online {
		t.Fatalf("task-b session was touched by task-a recovery: %#v", view)
	}
	if view, _ := restarted.Get(held.ID); view.Online || view.LastError != remoteOperatorOffline {
		t.Fatalf("operator-held session was reconnected: %#v", view)
	}
	if _, _, err := restarted.Run(ctx, second.ID, RemoteAction{Action: "exec", Command: "whoami"}); err != nil {
		t.Fatalf("restored task session cannot execute: %v", err)
	}
	// A global startup recovery may then recover the other task, but still
	// respects the operator's explicit disconnect.
	global := restarted.ReconnectRestored(ctx)
	if global.Attempted != 1 || global.Online != 1 || len(global.Results) != 1 || global.Results[0].ID != other.ID {
		t.Fatalf("unexpected remaining startup recovery: %#v", global)
	}
	empty := restarted.ReconnectRestoredForTask(ctx, "  ")
	if empty.Attempted != 0 || len(empty.Results) != 0 {
		t.Fatalf("empty task recovery should be a no-op: %#v", empty)
	}
}

func TestClosedLoopRecoversOwnedRemoteSessionBeforePlanning(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	ctx := context.Background()
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("resume remote session", Scope{CIDRs: []string{"127.0.0.0/8"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tasks.Transition(task.ID, TaskRunning); err != nil {
		t.Fatal(err)
	}
	remotes := NewRemoteManager()
	session, err := remotes.Register(ctx, RemoteRegistration{
		Name: "persisted", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken, TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a transport outage: a real failed probe marks the session
	// offline, but it is not an operator-requested disconnect.
	fixture.setDown(true)
	if _, err := remotes.Ping(ctx, session.ID); err == nil {
		t.Fatal("probe unexpectedly succeeded while fixture was down")
	}
	fixture.setDown(false)
	if view, _ := remotes.Get(session.ID); view.Online {
		t.Fatalf("failed probe did not mark session offline: %#v", view)
	}
	before := fixture.requestCount()

	mode := NewExecutionModeManager(ModeFast)
	budget := BudgetBalanced
	if _, _, err := mode.UpdatePolicy(ModeFast, &budget, "test"); err != nil {
		t.Fatal(err)
	}
	c := NewCoordinator(tasks)
	c.Hub = NewContextHub(nil)
	c.Tools = NewToolSystem(nil)
	c.Tools.Remotes = remotes
	c.Approvals = NewApprovalManager(nil)
	c.Mode = mode
	noop := func(context.Context, *Task, map[string]any) ([]AgentEvent, error) { return nil, nil }
	if err := c.Register(AgentAttackSurface, noop); err != nil {
		t.Fatal(err)
	}
	if err := c.Register(AgentAdvisor, noop); err != nil {
		t.Fatal(err)
	}
	res, err := c.RunClosedLoop(ctx, task.ID, "resume after restart", nil)
	if err != nil {
		t.Fatalf("closed loop: %v", err)
	}
	if res.RemoteRecovery == nil || res.RemoteRecovery.Attempted != 1 || res.RemoteRecovery.Online != 1 ||
		len(res.RemoteRecovery.Results) != 1 || res.RemoteRecovery.Results[0].ID != session.ID {
		t.Fatalf("closed loop did not report task-scoped recovery: %#v", res.RemoteRecovery)
	}
	if got := fixture.requestCount() - before; got != 1 {
		t.Fatalf("closed loop sent %d recovery requests, want 1", got)
	}
	if view, _ := remotes.Get(session.ID); !view.Online {
		t.Fatalf("closed loop did not restore persisted session: %#v", view)
	}
	if _, _, err := remotes.Run(ctx, session.ID, RemoteAction{Action: "exec", Command: "whoami"}); err != nil {
		t.Fatalf("recovered session cannot execute after planning: %v", err)
	}
}

func TestReconnectOfflineReportsPartialFailureWithoutToken(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	mgr := NewRemoteManager()
	ctx := context.Background()
	first, err := mgr.Register(ctx, RemoteRegistration{Name: "first", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	second, err := mgr.Register(ctx, RemoteRegistration{Name: "second", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first.ID, second.ID} {
		if ok, err := mgr.DisconnectChecked(id); !ok || err != nil {
			t.Fatalf("disconnect %s: ok=%v err=%v", id, ok, err)
		}
	}
	fixture.setDown(true)
	report := mgr.ReconnectOffline(ctx)
	if report.Attempted != 2 || report.Online != 0 || len(report.Results) != 2 {
		t.Fatalf("unexpected failed reconnect report: %#v", report)
	}
	for _, result := range report.Results {
		if result.Online || result.Error == "" || strings.Contains(result.Error, remoteTestToken) {
			t.Fatalf("unsafe or incorrect failure result: %#v", result)
		}
	}
	for _, id := range []string{first.ID, second.ID} {
		if view, _ := mgr.Get(id); view.Online {
			t.Fatalf("failed reconnect marked session online: %#v", view)
		}
	}
	fixture.setDown(false)
	recovered := mgr.ReconnectOffline(ctx)
	if recovered.Attempted != 2 || recovered.Online != 2 {
		t.Fatalf("unexpected recovered report: %#v", recovered)
	}
}

func TestRemoteReconnectAPI(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	mgr := NewRemoteManager()
	ctx := context.Background()
	session, err := mgr.Register(ctx, RemoteRegistration{Name: "api", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := mgr.DisconnectChecked(session.ID); !ok || err != nil {
		t.Fatalf("disconnect: ok=%v err=%v", ok, err)
	}
	api := httptest.NewServer((&RemoteAPI{Manager: mgr}).Handler())
	t.Cleanup(api.Close)
	reconnect := func() RemoteReconnectReport {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, api.URL+"/api/next/remote/reconnect", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("reconnect status=%d", resp.StatusCode)
		}
		var report RemoteReconnectReport
		if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
			t.Fatal(err)
		}
		return report
	}
	report := reconnect()
	if report.Attempted != 1 || report.Online != 1 || len(report.Results) != 1 || report.Results[0].ID != session.ID {
		t.Fatalf("unexpected API reconnect report: %#v", report)
	}
	if ok, err := mgr.DisconnectChecked(session.ID); !ok || err != nil {
		t.Fatalf("second disconnect: ok=%v err=%v", ok, err)
	}
	fixture.setDown(true)
	failed := reconnect()
	if failed.Attempted != 1 || failed.Online != 0 || len(failed.Results) != 1 || failed.Results[0].Error == "" {
		t.Fatalf("unexpected API failure report: %#v", failed)
	}
}
