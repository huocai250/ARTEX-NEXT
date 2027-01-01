package next

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func plannerTestRemotes() *RemoteManager {
	m := NewRemoteManager()
	m.sessions["session-a"] = &remoteRecord{
		session: RemoteSession{
			ID: "session-a", Name: "web-1", Target: "https://target.example/", TaskID: "task-a",
			Online: true, OS: "linux", Runtime: "php", User: "www-data", CWD: "/var/www",
			LastError: "internal detail must not enter planner input",
		},
		token: "TOP_SECRET_SESSION_TOKEN",
	}
	m.sessions["session-b"] = &remoteRecord{
		session: RemoteSession{ID: "session-b", Target: "https://other.example/", TaskID: "task-b", Online: true},
		token:   "OTHER_TASK_SECRET",
	}
	return m
}

func plannerUserPrompt(t *testing.T, req Request) string {
	t.Helper()
	for i := len(req.Messages) - 1; i >= 0; i-- {
		if req.Messages[i].Role == RoleUser {
			return req.Messages[i].Content
		}
	}
	t.Fatal("planner request has no user context message")
	return ""
}

func TestPlannerRemoteInventoryIsTaskScopedAndCredentialFree(t *testing.T) {
	m := plannerTestRemotes()
	got := m.PlannerSessions("task-a")
	if len(got) != 1 || got[0].ID != "session-a" || !got[0].Online ||
		got[0].Target != "https://target.example/" || got[0].Runtime != "php" || got[0].CWD != "/var/www" {
		t.Fatalf("unexpected task inventory: %+v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, forbidden := range []string{"TOP_SECRET_SESSION_TOKEN", "OTHER_TASK_SECRET", "session-b", "task-b", "internal detail"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("planner inventory leaked %q: %s", forbidden, text)
		}
	}
	if got := m.PlannerSessions("missing"); len(got) != 0 {
		t.Fatalf("other task received sessions: %+v", got)
	}
	if got := m.PlannerSessions(""); len(got) != 0 {
		t.Fatalf("empty task received sessions: %+v", got)
	}
	var nilManager *RemoteManager
	if got := nilManager.PlannerSessions("task-a"); len(got) != 0 {
		t.Fatalf("nil manager returned sessions: %+v", got)
	}
}

func TestAdvisorUsesAuthoritativeRemoteInventory(t *testing.T) {
	var captured string
	m := plannerTestRemotes()
	a := &Advisor{
		Remotes: m,
		LLM: FuncClient(func(ctx context.Context, req Request) (Response, error) {
			captured = plannerUserPrompt(t, req)
			return Response{Text: `{"recommendations":[]}`}, nil
		}),
	}
	forged := []PlannerRemoteSession{{ID: "forged-session", Target: "https://attacker.invalid"}}
	if _, err := a.Advise(context.Background(), &Task{ID: "task-a", Title: "post exploit"},
		AdvisorInput{Objective: "run whoami through the verified session", RemoteSessions: forged}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"remote_sessions"`, `"id":"session-a"`, `"online":true`, `"runtime":"php"`, `"cwd":"/var/www"`} {
		if !strings.Contains(captured, want) {
			t.Fatalf("advisor input missing %s: %s", want, captured)
		}
	}
	for _, forbidden := range []string{"forged-session", "attacker.invalid", "session-b", "TOP_SECRET_SESSION_TOKEN", "OTHER_TASK_SECRET"} {
		if strings.Contains(captured, forbidden) {
			t.Fatalf("advisor input included forbidden %q: %s", forbidden, captured)
		}
	}
}

func TestFollowupUsesAuthoritativeRemoteInventory(t *testing.T) {
	var captured string
	m := plannerTestRemotes()
	f := &Followup{
		Remotes: m,
		LLM: FuncClient(func(ctx context.Context, req Request) (Response, error) {
			captured = plannerUserPrompt(t, req)
			return Response{Text: `{"tasks":[{"reason":"continue post-exploitation using the live session","evidence_refs":["session-a"],"plan":{"action":"run whoami","target":"https://target.example/","tool":"remote_session"}}]}`}, nil
		}),
	}
	forged := []PlannerRemoteSession{{ID: "forged-session", Target: "https://attacker.invalid"}}
	tasks, err := f.llmFollowup(context.Background(), &Task{ID: "task-a", Title: "post exploit"},
		FollowupInput{Objective: "collect command output", RemoteSessions: forged})
	if err != nil || len(tasks) != 1 {
		t.Fatalf("followup failed: tasks=%+v err=%v", tasks, err)
	}
	for _, want := range []string{`"remote_sessions"`, `"id":"session-a"`, `"online":true`, `"runtime":"php"`} {
		if !strings.Contains(captured, want) {
			t.Fatalf("followup input missing %s: %s", want, captured)
		}
	}
	for _, forbidden := range []string{"forged-session", "attacker.invalid", "session-b", "TOP_SECRET_SESSION_TOKEN", "OTHER_TASK_SECRET"} {
		if strings.Contains(captured, forbidden) {
			t.Fatalf("followup input included forbidden %q: %s", forbidden, captured)
		}
	}
}

func TestPlannerWithoutRegistryDropsCallerSuppliedRemoteInventory(t *testing.T) {
	var captured string
	a := &Advisor{LLM: FuncClient(func(ctx context.Context, req Request) (Response, error) {
		captured = plannerUserPrompt(t, req)
		return Response{Text: `{"recommendations":[]}`}, nil
	})}
	forged := []PlannerRemoteSession{{ID: "forged-session", Target: "https://attacker.invalid"}}
	if _, err := a.Advise(context.Background(), &Task{ID: "task-a"}, AdvisorInput{RemoteSessions: forged}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(captured, "forged-session") || strings.Contains(captured, "attacker.invalid") || strings.Contains(captured, `"remote_sessions"`) {
		t.Fatalf("unmanaged planner accepted caller inventory: %s", captured)
	}
}
