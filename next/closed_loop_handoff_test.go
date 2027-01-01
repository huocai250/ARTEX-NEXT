package next

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunClosedLoopDeployAutoRegistersRemoteSession(t *testing.T) {
	const token = "art_Handoff-Key_0123456789abcdef"
	generated, _, err := webshellGenerateReal(context.Background(), map[string]any{
		"language": "php", "access_token": token,
	})
	if err != nil {
		t.Fatal(err)
	}
	artifact, ok := generated.(map[string]any)
	if !ok {
		t.Fatalf("generated artifact type: %T", generated)
	}
	artifactID, _ := artifact["artifact_id"].(string)
	filename, _ := artifact["filename"].(string)
	if artifactID == "" || filename == "" {
		t.Fatalf("generated artifact missing deployment fields: %#v", artifact)
	}
	t.Cleanup(func() { webShellArtifactVault.remove(artifactID) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/drop/" + filename:
			if r.Method != http.MethodPut {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "stored")
		case "/verify/" + filename:
			if r.Method != http.MethodPost || r.Header.Get("X-Artex-Key") != token {
				http.Error(w, "denied", http.StatusUnauthorized)
				return
			}
			_ = r.ParseForm()
			challenge := r.PostForm.Get("challenge")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "os": "fixture-os", "runtime": "fixture-runtime",
				"user": "fixture-user", "cwd": "/fixture", "proof_algorithm": "HMAC-SHA256",
				"proof": webShellFixtureProof(token, challenge),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	target := srv.URL + "/drop/" + filename
	verifyURL := srv.URL + "/verify/" + filename

	tasks := NewTaskManager(nil)
	task, err := tasks.Create("deploy handoff", Scope{CIDRs: []string{"127.0.0.0/8"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tasks.Transition(task.ID, TaskRunning); err != nil {
		t.Fatal(err)
	}
	mgr := NewExecutionModeManager(ModeFast)
	budget := BudgetBalanced
	if _, _, err := mgr.UpdatePolicy(ModeFast, &budget, "test"); err != nil {
		t.Fatal(err)
	}
	c := NewCoordinator(tasks)
	c.Hub = NewContextHub(nil)
	c.Tools = NewToolSystem(nil)
	if err := c.Tools.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	c.Approvals = NewApprovalManager(nil)
	c.Mode = mgr
	if err := c.Register(AgentAttackSurface, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{{
			Type: "recommendation",
			Payload: map[string]any{"recommendation": Recommendation{
				ID: "deploy-verified-shell", Kind: AdviceTool, Title: "deploy and verify",
				RiskLevel: "HIGH", EvidenceRefs: []string{"evidence:deploy"}, Confidence: ConfConfirmed,
				Plan: &PlanTask{
					TaskID: "deploy-verified-shell", Target: target, Action: "deploy verified management script",
					Tool: "webshell_deploy", RiskLevel: "HIGH", Priority: 1,
					Evidence: []string{"evidence:deploy"}, Status: PlanPending,
					Parameters: map[string]any{
						"artifact_id": artifactID, "target": target, "verify_url": verifyURL,
						"upload_method": "put", "timeout_sec": 5,
					},
				},
			}},
		}}, nil
	}); err != nil {
		t.Fatal(err)
	}

	res, err := c.RunClosedLoop(context.Background(), task.ID, "deploy and obtain verified control", nil)
	if err != nil {
		t.Fatalf("closed loop: %v", err)
	}
	if !res.Achieved || res.StopReason != AutomationObjectiveVerified || len(res.Executions) != 1 {
		t.Fatalf("verified deployment did not finish correctly: achieved=%v reason=%s executions=%d", res.Achieved, res.StopReason, len(res.Executions))
	}
	parsed, ok := res.Executions[0].ParsedOutput.(map[string]any)
	if !ok || parsed["remote_session_registered"] != true {
		t.Fatalf("deployment output missing automatic registration: %#v", res.Executions[0].ParsedOutput)
	}
	encoded, _ := json.Marshal(res.Executions[0])
	if strings.Contains(string(encoded), token) {
		t.Fatal("automatic handoff leaked the deployment token")
	}
	sessions := c.Tools.Remotes.List()
	if len(sessions) != 1 || !sessions[0].Online || sessions[0].TaskID != task.ID || sessions[0].Target != verifyURL {
		t.Fatalf("automatic handoff did not create one online shared session: %#v", sessions)
	}

	// Repeating the same verified deployment reuses the live session instead of
	// filling the registry with duplicate connections to the same task endpoint.
	retry := res.Executions[0]
	retry.Findings = nil
	c.Tools.autoRegisterDeployedSession(context.Background(), task, &retry)
	parsed, _ = retry.ParsedOutput.(map[string]any)
	if parsed["remote_session_reused"] != true {
		t.Fatalf("retry did not reuse the live remote session: %#v", retry.ParsedOutput)
	}
	if sessions = c.Tools.Remotes.List(); len(sessions) != 1 {
		t.Fatalf("retry duplicated remote sessions: %d", len(sessions))
	}
}
