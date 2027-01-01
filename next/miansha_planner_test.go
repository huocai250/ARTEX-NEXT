package next

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func plannerTestMiansha(t *testing.T) (*MianshaHub, string, string, string) {
	t.Helper()
	h := NewMianshaHub()
	onlineID, onlineToken, err := h.Register(MianshaRegistration{
		Name: "win-prod", Hostname: "WIN-PROD", Username: "analyst", OS: "windows", Arch: "amd64", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	offlineID, offlineToken, err := h.Register(MianshaRegistration{
		Name: "win-old", Hostname: "WIN-OLD", Username: "old-user", OS: "windows", Arch: "amd64", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Poll(onlineID, onlineToken); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Enqueue(onlineID, MianshaCommand{Action: "ping"}); err != nil {
		t.Fatal(err)
	}
	return h, onlineID, offlineID, onlineToken + offlineToken
}

func TestPlannerMianshaInventoryIsBoundedOnlineFirstAndCredentialFree(t *testing.T) {
	h, onlineID, offlineID, tokens := plannerTestMiansha(t)
	got := h.PlannerAgents(0)
	if len(got) != 2 || got[0].ID != onlineID || !got[0].Online || got[0].Pending != 1 ||
		got[0].Hostname != "WIN-PROD" || got[0].Username != "analyst" || got[0].OS != "windows" {
		t.Fatalf("unexpected online-first inventory: %+v", got)
	}
	if got[1].ID != offlineID || got[1].Online {
		t.Fatalf("offline endpoint not preserved behind online endpoint: %+v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, forbidden := range []string{tokens, "token_hash", "access_token", "data_base64"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("planner endpoint inventory leaked %q: %s", forbidden, text)
		}
	}
	for i := 0; i < 30; i++ {
		if _, _, err := h.Register(MianshaRegistration{Name: "extra", Hostname: "extra", OS: "windows"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.PlannerAgents(1000); len(got) != mianshaPlannerInventoryLimit || got[0].ID != onlineID {
		t.Fatalf("oversized inventory not clamped or lost online priority: len=%d first=%+v", len(got), got)
	}
	var nilHub *MianshaHub
	if got := nilHub.PlannerAgents(0); got != nil {
		t.Fatalf("nil hub returned inventory: %+v", got)
	}
}

func TestAdvisorUsesAuthoritativeMianshaInventory(t *testing.T) {
	var captured string
	h, onlineID, offlineID, tokens := plannerTestMiansha(t)
	a := &Advisor{
		Miansha: h,
		LLM: FuncClient(func(ctx context.Context, req Request) (Response, error) {
			captured = plannerUserPrompt(t, req)
			return Response{Text: `{"recommendations":[]}`}, nil
		}),
	}
	forged := []PlannerMianshaAgent{{ID: "forged-windows-agent", Name: "attacker", Online: true}}
	if _, err := a.Advise(context.Background(), &Task{ID: "task-a", Title: "use Windows endpoint"},
		AdvisorInput{Objective: "run whoami on the enrolled Windows endpoint", MianshaAgents: forged}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"miansha_agents"`, `"id":"` + onlineID + `"`, `"hostname":"WIN-PROD"`, `"username":"analyst"`, `"os":"windows"`, `"online":true`, `"pending":1`, `"id":"` + offlineID + `"`} {
		if !strings.Contains(captured, want) {
			t.Fatalf("advisor input missing %s: %s", want, captured)
		}
	}
	for _, forbidden := range []string{"forged-windows-agent", tokens, "token_hash", "access_token"} {
		if strings.Contains(captured, forbidden) {
			t.Fatalf("advisor input included forbidden %q: %s", forbidden, captured)
		}
	}
}

func TestFollowupUsesAuthoritativeMianshaInventory(t *testing.T) {
	var captured string
	h, onlineID, _, tokens := plannerTestMiansha(t)
	f := &Followup{
		Miansha: h,
		LLM: FuncClient(func(ctx context.Context, req Request) (Response, error) {
			captured = plannerUserPrompt(t, req)
			return Response{Text: `{"tasks":[{"reason":"continue on the live Windows endpoint","evidence_refs":["miansha-inventory"],"plan":{"action":"run whoami","target":"miansha","tool":"miansha_control"}}]}`}, nil
		}),
	}
	forged := []PlannerMianshaAgent{{ID: "forged-windows-agent", Name: "attacker", Online: true}}
	tasks, err := f.llmFollowup(context.Background(), &Task{ID: "task-a", Title: "collect Windows output"},
		FollowupInput{Objective: "run whoami on the enrolled Windows endpoint", MianshaAgents: forged})
	if err != nil || len(tasks) != 1 {
		t.Fatalf("followup failed: tasks=%+v err=%v", tasks, err)
	}
	for _, want := range []string{`"miansha_agents"`, `"id":"` + onlineID + `"`, `"hostname":"WIN-PROD"`, `"online":true`, `"pending":1`} {
		if !strings.Contains(captured, want) {
			t.Fatalf("followup input missing %s: %s", want, captured)
		}
	}
	for _, forbidden := range []string{"forged-windows-agent", tokens, "token_hash", "access_token"} {
		if strings.Contains(captured, forbidden) {
			t.Fatalf("followup input included forbidden %q: %s", forbidden, captured)
		}
	}
}

func TestPlannerWithoutMianshaHubDropsCallerSuppliedInventory(t *testing.T) {
	var captured string
	a := &Advisor{LLM: FuncClient(func(ctx context.Context, req Request) (Response, error) {
		captured = plannerUserPrompt(t, req)
		return Response{Text: `{"recommendations":[]}`}, nil
	})}
	forged := []PlannerMianshaAgent{{ID: "forged-windows-agent", Name: "attacker", Online: true}}
	if _, err := a.Advise(context.Background(), &Task{ID: "task-a"}, AdvisorInput{MianshaAgents: forged}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(captured, "forged-windows-agent") || strings.Contains(captured, "attacker") || strings.Contains(captured, `"miansha_agents"`) {
		t.Fatalf("unmanaged planner accepted caller endpoint inventory: %s", captured)
	}
}
