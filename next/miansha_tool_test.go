package next

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func mianshaToolHarness(t *testing.T) (*ToolSystem, *MianshaHub, string, string) {
	t.Helper()
	hub := NewMianshaHub()
	agentID, token, err := hub.Register(MianshaRegistration{Name: "win-tool", Hostname: "win-tool", OS: "windows", Arch: "amd64", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	sys := NewToolSystem(nil)
	sys.Miansha = hub
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	return sys, hub, agentID, token
}

func mianshaToolDecode(t *testing.T, res ToolResult) (map[string]any, string) {
	t.Helper()
	payload := map[string]any{}
	if err := json.Unmarshal([]byte(res.RawOutput), &payload); err != nil {
		t.Fatalf("decode miansha_control output: %v raw=%s", err, res.RawOutput)
	}
	return payload, res.RawOutput
}

func mianshaToolRun(t *testing.T, sys *ToolSystem, args map[string]any) (map[string]any, string, error) {
	t.Helper()
	def, ok := sys.def("miansha_control")
	if !ok {
		t.Fatal("miansha_control not registered")
	}
	res, err := sys.execute(context.Background(), nil, "test", def, args, nil)
	if err != nil {
		return nil, res.RawOutput, err
	}
	payload, raw := mianshaToolDecode(t, res)
	return payload, raw, nil
}

func mianshaToolLease(t *testing.T, hub *MianshaHub, agentID, token string) MianshaCommand {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		commands, err := hub.Poll(agentID, token)
		if err != nil {
			t.Fatal(err)
		}
		if len(commands) > 0 {
			return commands[0]
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("agent did not lease the enqueued command")
	return MianshaCommand{}
}

func mianshaToolSubmittedResult(t *testing.T, sys *ToolSystem, hub *MianshaHub, agentID, token string, args map[string]any, result MianshaResult) ToolResult {
	t.Helper()
	def, _ := sys.def("miansha_control")
	type execution struct {
		res ToolResult
		err error
	}
	done := make(chan execution, 1)
	go func() {
		res, err := sys.execute(context.Background(), nil, "test", def, args, nil)
		done <- execution{res: res, err: err}
	}()
	cmd := mianshaToolLease(t, hub, agentID, token)
	result.CommandID = cmd.ID
	if err := hub.SubmitResult(agentID, token, result); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("run failed: %v", got.err)
		}
		return got.res
	case <-time.After(2 * time.Second):
		t.Fatal("run did not finish after authenticated receipt")
		return ToolResult{}
	}
}

func mianshaToolSubmittedRun(t *testing.T, sys *ToolSystem, hub *MianshaHub, agentID, token string, args map[string]any, result MianshaResult) (map[string]any, string) {
	t.Helper()
	return mianshaToolDecode(t, mianshaToolSubmittedResult(t, sys, hub, agentID, token, args, result))
}

func mianshaToolMap(t *testing.T, value any) map[string]any {
	t.Helper()
	out, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected JSON object, got %#v", value)
	}
	return out
}

func TestMianshaControlToolSharesQueueAndReturnsAuthenticatedReceipt(t *testing.T) {
	sys, hub, agentID, token := mianshaToolHarness(t)

	inventory, raw, err := mianshaToolRun(t, sys, map[string]any{"action": "list_agents"})
	if err != nil || inventory["ok"] != true || !strings.Contains(raw, "win-tool") {
		t.Fatalf("safe agent inventory missing: %v raw=%s", err, raw)
	}
	if strings.Contains(raw, token) {
		t.Fatal("miansha_control leaked the agent bearer token")
	}

	if _, _, err := mianshaToolRun(t, sys, map[string]any{"action": "enqueue", "agent_id": agentID}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("missing operation should be rejected locally, got %v", err)
	}
	enqueued, raw, err := mianshaToolRun(t, sys, map[string]any{"action": "enqueue", "agent_id": agentID, "operation": "exec", "command": "whoami"})
	if err != nil || enqueued["accepted"] != true || enqueued["command_status"] != "pending" {
		t.Fatalf("enqueue was not accepted: %v raw=%s", err, raw)
	}
	commandID, _ := mianshaToolMap(t, enqueued["command"])["id"].(string)
	if commandID == "" {
		t.Fatalf("enqueue omitted command id: %s", raw)
	}
	leased := mianshaToolLease(t, hub, agentID, token)
	if leased.ID != commandID || leased.Action != "exec" || leased.Command != "whoami" {
		t.Fatalf("hub leased a different command: %+v", leased)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: commandID, OK: true, Output: "win-tool\\alice\r\n"}); err != nil {
		t.Fatal(err)
	}
	waited, raw, err := mianshaToolRun(t, sys, map[string]any{"action": "wait_command", "agent_id": agentID, "command_id": commandID, "wait_sec": 2})
	if err != nil || waited["ok"] != true || waited["command_status"] != "succeeded" || waited["command_action"] != "exec" {
		t.Fatalf("terminal wait mismatch: %v raw=%s", err, raw)
	}
	receipt := mianshaToolMap(t, waited["receipt"])
	if receipt["ok"] != true || receipt["output"] != "win-tool\\alice\r\n" || receipt["exit_code"] != float64(0) {
		t.Fatalf("receipt mismatch: %#v", receipt)
	}
	if strings.Contains(raw, token) {
		t.Fatal("wait_command leaked the agent bearer token")
	}
}

func TestMianshaControlRunTimeoutKeepsSingleCommandAndRetryCancel(t *testing.T) {
	sys, hub, agentID, token := mianshaToolHarness(t)
	def, _ := sys.def("miansha_control")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	res, err := sys.execute(ctx, nil, "test", def, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "exec", "command": "whoami", "wait_sec": 30,
	}, nil)
	if err != nil {
		t.Fatalf("accepted run should return its command id on timeout: %v", err)
	}
	timedOut, raw := mianshaToolDecode(t, res)
	if timedOut["timed_out"] != true || timedOut["command_status"] != "pending" || timedOut["ok"] != false || !strings.Contains(raw, "wait_command") {
		t.Fatalf("timeout response lost queue state: %s", raw)
	}
	commandID, _ := timedOut["command_id"].(string)
	if commandID == "" {
		t.Fatalf("timeout lost command id: %s", raw)
	}
	views, err := hub.ListCommands(agentID)
	if err != nil || len(views) != 1 || views[0].ID != commandID {
		t.Fatalf("timeout enqueued duplicate or dropped work: %+v err=%v", views, err)
	}

	leased := mianshaToolLease(t, hub, agentID, token)
	if leased.ID != commandID {
		t.Fatalf("leased %s, want original %s", leased.ID, commandID)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: commandID, OK: false, ExitCode: 1, Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	finished, raw, err := mianshaToolRun(t, sys, map[string]any{"action": "wait_command", "agent_id": agentID, "command_id": commandID, "wait_sec": 2})
	if err != nil || finished["ok"] != false || finished["command_status"] != "failed" {
		t.Fatalf("failed command reported success: %v raw=%s", err, raw)
	}
	receipt := mianshaToolMap(t, finished["receipt"])
	if receipt["ok"] != false || receipt["exit_code"] != float64(1) || receipt["error"] != "boom" {
		t.Fatalf("failed receipt mismatch: %#v", receipt)
	}

	retried, raw, err := mianshaToolRun(t, sys, map[string]any{"action": "retry", "agent_id": agentID, "command_id": commandID})
	if err != nil || retried["accepted"] != true || retried["retried_from"] != commandID {
		t.Fatalf("retry not accepted: %v raw=%s", err, raw)
	}
	newID, _ := mianshaToolMap(t, retried["command"])["id"].(string)
	if newID == "" || newID == commandID {
		t.Fatalf("retry did not create a fresh id: %s", raw)
	}
	cancelled, raw, err := mianshaToolRun(t, sys, map[string]any{"action": "cancel", "agent_id": agentID, "command_id": newID})
	if err != nil || cancelled["cancelled"] != true || cancelled["command_status"] != "cancelled" {
		t.Fatalf("cancel not reflected: %v raw=%s", err, raw)
	}
	listed, raw, err := mianshaToolRun(t, sys, map[string]any{"action": "list_commands", "agent_id": agentID})
	if err != nil || !strings.Contains(raw, commandID) || !strings.Contains(raw, newID) || !strings.Contains(raw, `"status":"cancelled"`) {
		t.Fatalf("command ledger mismatch: %v raw=%s", err, raw)
	}
	_ = listed
}

func TestMianshaControlReceiptBoundsAndEvidenceFields(t *testing.T) {
	sys, hub, agentID, token := mianshaToolHarness(t)

	largeText := strings.Repeat("A", 100_000)
	truncated, raw := mianshaToolSubmittedRun(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "exec", "command": "big-output", "wait_sec": 2,
	}, MianshaResult{OK: true, Output: largeText})
	if truncated["ok"] != true || len(raw) > 40_000 {
		t.Fatalf("large output was not bounded: len=%d status=%v", len(raw), truncated["ok"])
	}
	receipt := mianshaToolMap(t, truncated["receipt"])
	if receipt["output_truncated"] != true || receipt["output_bytes"] != float64(len(largeText)) || len(receipt["output"].(string)) > mianshaToolOutputLimit+32 {
		t.Fatalf("output truncation metadata mismatch: %#v", receipt)
	}

	binary := []byte{0xff, 0xfe, 0x00, 0x41, 0x42}
	binaryResult, raw := mianshaToolSubmittedRun(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "read_file", "path": `C:\secret\sample.bin`, "wait_sec": 2,
	}, MianshaResult{OK: true, Output: "read ok", DataBase64: base64.StdEncoding.EncodeToString(binary)})
	binaryReceipt := mianshaToolMap(t, binaryResult["receipt"])
	sum := sha256.Sum256(binary)
	if binaryReceipt["data_base64_omitted"] != true || binaryReceipt["bytes"] != float64(len(binary)) || binaryReceipt["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("binary digest metadata mismatch: %#v", binaryReceipt)
	}
	if _, hasContent := binaryReceipt["content"]; hasContent || strings.Contains(raw, base64.StdEncoding.EncodeToString(binary)) {
		t.Fatalf("binary base64 leaked to model output: %s", raw)
	}

	textResult, _ := mianshaToolSubmittedRun(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "read_file", "path": "note.txt", "wait_sec": 2,
	}, MianshaResult{OK: true, Output: "read ok", DataBase64: base64.StdEncoding.EncodeToString([]byte("hello world"))})
	textReceipt := mianshaToolMap(t, textResult["receipt"])
	if textReceipt["content"] != "hello world" || textReceipt["bytes"] != float64(11) || textReceipt["content_truncated"] != false {
		t.Fatalf("text file content mismatch: %#v", textReceipt)
	}

	for _, tc := range []struct {
		name   string
		action string
		output string
		field  string
		want   float64
	}{
		{"list entries", "list_files", `[{"name":"a.txt"},{"name":"b.txt"}]`, "entry_count", 2},
		{"write bytes", "write_file", "wrote 123 bytes", "bytes_written", 123},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"action": "run", "agent_id": agentID, "operation": tc.action, "wait_sec": 2}
			if tc.action == "write_file" {
				args["path"] = "a.bin"
				args["data_base64"] = base64.StdEncoding.EncodeToString([]byte("payload"))
			}
			if tc.action == "list_files" {
				args["path"] = `C:\`
			}
			payload, _ := mianshaToolSubmittedRun(t, sys, hub, agentID, token, args, MianshaResult{OK: true, Output: tc.output})
			receipt := mianshaToolMap(t, payload["receipt"])
			if receipt[tc.field] != tc.want {
				t.Fatalf("%s=%v, want %v receipt=%#v", tc.field, receipt[tc.field], tc.want, receipt)
			}
			if tc.action == "write_file" {
				if strings.Contains(fmt.Sprint(payload), base64.StdEncoding.EncodeToString([]byte("payload"))) {
					t.Fatal("write_file base64 argument leaked into result")
				}
			}
		})
	}
}

func TestMianshaControlReceiptsDriveAutomationGoalEvidence(t *testing.T) {
	sys, hub, agentID, token := mianshaToolHarness(t)

	pingResult := mianshaToolSubmittedResult(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "ping", "wait_sec": 2,
	}, MianshaResult{OK: true, Output: "pong"})
	control := verifiedControlEvidence(&PipelineResult{Executions: []ToolResult{pingResult}})
	controlPrefix := "tool:miansha_control@miansha:" + agentID + "#miansha-ping:"
	if len(control) != 1 || !strings.HasPrefix(control[0], controlPrefix) {
		t.Fatalf("authenticated ping did not produce agent-bound control proof: %v", control)
	}

	execResult := mianshaToolSubmittedResult(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "exec", "command": "whoami", "wait_sec": 2,
	}, MianshaResult{OK: true, Output: "win-tool\\alice\r\n"})
	execEnvelope := &PipelineResult{Executions: []ToolResult{execResult}}
	if !automationGoalVerified(execEnvelope, classifyAutomationGoal("接管后执行 whoami 并返回命令回显")) || !execEnvelope.Achieved {
		t.Fatalf("authenticated exec receipt did not satisfy explicit command objective: %+v", execEnvelope.VerifiedEvidence)
	}
	if len(execEnvelope.VerifiedEvidence) != 1 ||
		!strings.HasPrefix(execEnvelope.VerifiedEvidence[0], "followup:miansha_control@miansha:"+agentID+"#action=exec;sha256=") {
		t.Fatalf("exec evidence was not bound to hub-owned agent identity: %v", execEnvelope.VerifiedEvidence)
	}

	readResult := mianshaToolSubmittedResult(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "read_file", "path": "flag.txt", "wait_sec": 2,
	}, MianshaResult{OK: true, Output: "read ok", DataBase64: base64.StdEncoding.EncodeToString([]byte("receipt-body"))})
	listResult := mianshaToolSubmittedResult(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "list_files", "path": `C:\`, "wait_sec": 2,
	}, MianshaResult{OK: true, Output: `[{"name":"a.txt"}]`})
	writeResult := mianshaToolSubmittedResult(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "write_file", "path": "a.txt", "data_base64": base64.StdEncoding.EncodeToString([]byte("payload")), "wait_sec": 2,
	}, MianshaResult{OK: true, Output: "wrote 7 bytes"})
	all := &PipelineResult{Executions: []ToolResult{execResult, readResult, listResult, writeResult}}
	byKind := verifiedFollowupEvidence(all)
	for _, kind := range automationGoalKindOrder {
		if len(byKind[kind]) != 1 || !strings.Contains(byKind[kind][0], "followup:miansha_control@miansha:"+agentID+"#action="+string(kind)) {
			t.Fatalf("missing MianSha evidence for %s: %#v", kind, byKind)
		}
	}
	if !automationGoalVerified(all, classifyAutomationGoal("执行命令 whoami、读取文件、列出目录并上传文件")) || !all.Achieved {
		t.Fatalf("complete MianSha receipts did not satisfy multi-outcome objective: %v", all.VerifiedEvidence)
	}

	failedResult := mianshaToolSubmittedResult(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "exec", "command": "exit 7", "wait_sec": 2,
	}, MianshaResult{OK: false, ExitCode: 7, Output: "failed"})
	failed := &PipelineResult{Executions: []ToolResult{failedResult}}
	if automationGoalVerified(failed, classifyAutomationGoal("接管后执行命令并返回命令回显")) || failed.Achieved {
		t.Fatalf("failed MianSha command was promoted to proof: %v", failed.VerifiedEvidence)
	}

	// A receipt whose id differs from the enclosing command cannot be spliced
	// onto another successful envelope to manufacture evidence.
	payload := mianshaToolMap(t, execResult.ParsedOutput)
	receiptCopy := map[string]any{}
	for key, value := range mianshaToolMap(t, payload["receipt"]) {
		receiptCopy[key] = value
	}
	receiptCopy["command_id"] = "different-command"
	payloadCopy := map[string]any{}
	for key, value := range payload {
		payloadCopy[key] = value
	}
	payloadCopy["receipt"] = receiptCopy
	mismatched := ToolResult{ToolName: "miansha_control", ExecutionStatus: "ok", ExitCode: 0, ParsedOutput: payloadCopy}
	if got := verifiedFollowupEvidence(&PipelineResult{Executions: []ToolResult{mismatched}}); len(got) != 0 {
		t.Fatalf("mismatched receipt id became evidence: %#v", got)
	}
}
