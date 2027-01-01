package next

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestMianshaTCPExchangeValidationAndRetry(t *testing.T) {
	hub := NewMianshaHub()
	agentID, token, err := hub.Register(MianshaRegistration{Name: "win-pivot", OS: "windows", Arch: "amd64", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	request := []byte("GET / HTTP/1.0\r\nHost: internal\r\n\r\n")
	valid, err := hub.Enqueue(agentID, MianshaCommand{
		Action: "tcp_exchange", Target: " 127.0.0.1:0080 ",
		DataBase64: base64.StdEncoding.EncodeToString(request),
	})
	if err != nil {
		t.Fatalf("valid tcp exchange rejected: %v", err)
	}
	if valid.Target != "127.0.0.1:80" || valid.MaxBytes != mianshaDefaultTCPBytes || valid.TimeoutSec != 60 {
		t.Fatalf("tcp exchange was not normalized: %+v", valid)
	}
	decoded, err := base64.StdEncoding.DecodeString(valid.DataBase64)
	if err != nil || string(decoded) != string(request) {
		t.Fatalf("request bytes changed during normalization: %q err=%v", decoded, err)
	}
	ipv6, err := hub.Enqueue(agentID, MianshaCommand{Action: "tcp_exchange", Target: "[0:0::1]:443", MaxBytes: 1})
	if err != nil || ipv6.Target != "[::1]:443" {
		t.Fatalf("IPv6 target was not canonicalized: %+v err=%v", ipv6, err)
	}
	oversized := make([]byte, mianshaMaxTCPRequest+1)
	bad := []MianshaCommand{
		{Action: "tcp_exchange"},
		{Action: "tcp_exchange", Target: "internal"},
		{Action: "tcp_exchange", Target: "internal:0"},
		{Action: "tcp_exchange", Target: "internal:65536"},
		{Action: "tcp_exchange", Target: "http://internal:80"},
		{Action: "tcp_exchange", Target: "internal:80", DataBase64: "%%%not-base64%%%"},
		{Action: "tcp_exchange", Target: "internal:80", DataBase64: base64.StdEncoding.EncodeToString(oversized)},
		{Action: "tcp_exchange", Target: "internal:80", MaxBytes: -1},
		{Action: "tcp_exchange", Target: "internal:80", MaxBytes: mianshaMaxTCPResponse + 1},
	}
	for i, cmd := range bad {
		if _, err := hub.Enqueue(agentID, cmd); !errors.Is(err, ErrMianshaInvalid) {
			t.Fatalf("invalid tcp exchange %d was accepted: %+v err=%v", i, cmd, err)
		}
	}
	leased, err := hub.Poll(agentID, token)
	if err != nil || len(leased) != 2 {
		t.Fatalf("poll wanted two valid tcp commands: %+v err=%v", leased, err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: valid.ID, OK: true, Output: "sent=38 received=0 end=eof"}); err != nil {
		t.Fatal(err)
	}
	rerun, err := hub.RetryCommand(agentID, valid.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rerun.ID == valid.ID || rerun.Target != valid.Target || rerun.MaxBytes != valid.MaxBytes || rerun.DataBase64 != valid.DataBase64 {
		t.Fatalf("retry did not preserve endpoint request parameters: original=%+v retry=%+v", valid, rerun)
	}
}

func TestMianshaControlRunsTCPExchangeAndReturnsReceiptBytes(t *testing.T) {
	sys, hub, agentID, token := mianshaToolHarness(t)
	request := []byte("*1\r\n$4\r\nPING\r\n")
	response := []byte("+PONG\r\n")
	payload, raw := mianshaToolSubmittedRun(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "tcp_exchange",
		"target": "10.20.30.40:6379", "data_base64": base64.StdEncoding.EncodeToString(request),
		"max_bytes": 256, "timeout_sec": 5, "wait_sec": 2,
	}, MianshaResult{OK: true, Output: "target=10.20.30.40:6379 sent=14 received=7 end=eof", DataBase64: base64.StdEncoding.EncodeToString(response)})
	if payload["command_status"] != "succeeded" || payload["command_action"] != "tcp_exchange" || payload["ok"] != true {
		t.Fatalf("tcp exchange did not return an authenticated success receipt: %s", raw)
	}
	receipt := mianshaToolMap(t, payload["receipt"])
	if receipt["content"] != "+PONG\r\n" || receipt["bytes"] != float64(len(response)) {
		t.Fatalf("receipt did not expose the bounded text response: %#v", receipt)
	}
	sum := sha256.Sum256(response)
	if receipt["sha256"] != hex.EncodeToString(sum[:]) || receipt["data_base64_omitted"] != true {
		t.Fatalf("receipt did not retain binary integrity summary: %#v", receipt)
	}
	commands, err := hub.ListCommands(agentID)
	if err != nil || len(commands) != 1 {
		t.Fatalf("cannot inspect retained tcp command: %+v err=%v", commands, err)
	}
	if commands[0].Action != "tcp_exchange" || commands[0].Target != "10.20.30.40:6379" || commands[0].MaxBytes != 256 {
		t.Fatalf("tcp command metadata was not retained: %+v", commands[0])
	}
	if strings.Contains(raw, base64.StdEncoding.EncodeToString(request)) || strings.Contains(raw, base64.StdEncoding.EncodeToString(response)) {
		t.Fatalf("receipt leaked raw base64 payloads: %s", raw)
	}
}

func TestMianshaControlRejectsInvalidTCPArgumentsBeforeLeasing(t *testing.T) {
	sys, hub, agentID, _ := mianshaToolHarness(t)
	_, _, err := mianshaToolRun(t, sys, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "tcp_exchange",
		"target": "not-a-host-port", "timeout_sec": 1, "wait_sec": 1,
	})
	if !errors.Is(err, ErrMianshaInvalid) {
		t.Fatalf("invalid tcp target was not rejected by the hub: %v", err)
	}
	commands, err := hub.ListCommands(agentID)
	if err != nil || len(commands) != 0 {
		t.Fatalf("invalid tcp request was queued: %+v err=%v", commands, err)
	}
}
