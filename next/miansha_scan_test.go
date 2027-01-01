package next

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestMianshaScanPortSpecIsNormalizedAndBounded(t *testing.T) {
	ports, err := ParseMianshaPortSpec(" 080, 22,8000-8002,80,22 ")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{22, 80, 8000, 8001, 8002}
	if !reflect.DeepEqual(ports, want) {
		t.Fatalf("unexpected normalized ports: got %v want %v", ports, want)
	}
	if got := FormatMianshaPortSpec(ports); got != "22,80,8000,8001,8002" {
		t.Fatalf("unexpected canonical port spec: %q", got)
	}
	full, err := ParseMianshaPortSpec("1-256")
	if err != nil || len(full) != MianshaMaxScanPorts || full[0] != 1 || full[len(full)-1] != 256 {
		t.Fatalf("maximum supported range is wrong: n=%d err=%v", len(full), err)
	}
	dedup, err := ParseMianshaPortSpec("81-84,82-86,80")
	if err != nil || FormatMianshaPortSpec(dedup) != "80,81,82,83,84,85,86" {
		t.Fatalf("overlapping ranges were not merged correctly: %v err=%v", dedup, err)
	}
	bad := []string{
		"", " ", ",", "0", "65536", "80-79", "80-81-82", "80,", ",80", "http", "-1", "80--90",
		"080000", "1-65537", "1-257", "1-256,257", strings.Repeat("80,", 1200),
	}
	for _, spec := range bad {
		if got, err := ParseMianshaPortSpec(spec); err == nil {
			t.Fatalf("invalid port spec was accepted: %q -> %v", spec, got)
		}
	}
}

func TestMianshaScanHostIsLiteralOrHostnameOnly(t *testing.T) {
	valid := map[string]string{
		" 10.20.30.40 ":           "10.20.30.40",
		"[2001:db8::1]":           "2001:db8::1",
		" fileserver.corp.local ": "fileserver.corp.local",
		"web-01":                  "web-01",
	}
	for raw, want := range valid {
		if got, err := NormalizeMianshaScanHost(raw); err != nil || got != want {
			t.Fatalf("valid target %q normalized to %q, %v; want %q", raw, got, err, want)
		}
	}
	bad := []string{
		"", " ", "10.0.0.1:80", "10.0.0.0/24", "a.example,b.example", "http://10.0.0.1", "[not-an-ip]",
		".example", "example.", "a..example", "bad host", "*.example", "a/b", "[10.0.0.1]:80", strings.Repeat("a", 254),
	}
	for _, raw := range bad {
		if got, err := NormalizeMianshaScanHost(raw); err == nil {
			t.Fatalf("invalid scan target was accepted: %q -> %q", raw, got)
		}
	}
}

func TestMianshaScanCommandValidationRetainsPortsOnRetry(t *testing.T) {
	hub := NewMianshaHub()
	agentID, token, err := hub.Register(MianshaRegistration{Name: "win-intranet-scan", OS: "windows", Arch: "amd64", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	valid, err := hub.Enqueue(agentID, MianshaCommand{Action: "tcp_scan", Target: " fileserver.corp.local ", Ports: " 443,22,80-81,22 ", TimeoutSec: 12})
	if err != nil {
		t.Fatalf("valid scan command rejected: %v", err)
	}
	if valid.Target != "fileserver.corp.local" || valid.Ports != "22,80,81,443" || valid.TimeoutSec != 12 {
		t.Fatalf("scan command was not normalized: %+v", valid)
	}
	defaults, err := hub.Enqueue(agentID, MianshaCommand{Action: "tcp_scan", Target: "10.20.30.40", Ports: "3389"})
	if err != nil || defaults.TimeoutSec != 60 || defaults.Ports != "3389" {
		t.Fatalf("scan defaults are wrong: %+v err=%v", defaults, err)
	}
	bad := []MianshaCommand{
		{Action: "tcp_scan", Ports: "80"},
		{Action: "tcp_scan", Target: "fileserver.corp.local"},
		{Action: "tcp_scan", Target: "10.0.0.1:80", Ports: "80"},
		{Action: "tcp_scan", Target: "10.0.0.0/24", Ports: "80"},
		{Action: "tcp_scan", Target: "fileserver.corp.local", Ports: "0-80"},
		{Action: "tcp_scan", Target: "fileserver.corp.local", Ports: "82-80"},
		{Action: "tcp_scan", Target: "fileserver.corp.local", Ports: "1-257"},
		{Action: "tcp_scan", Target: "fileserver.corp.local", Ports: "80", TimeoutSec: 301},
		{Action: "tcp_scan", Target: "fileserver.corp.local", Ports: "80", TimeoutSec: -1},
	}
	for i, cmd := range bad {
		if _, err := hub.Enqueue(agentID, cmd); !errors.Is(err, ErrMianshaInvalid) {
			t.Fatalf("invalid scan command %d was accepted: %+v err=%v", i, cmd, err)
		}
	}
	leased, err := hub.Poll(agentID, token)
	if err != nil || len(leased) != 2 {
		t.Fatalf("poll wanted two valid scan commands: %+v err=%v", leased, err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: valid.ID, OK: true, Output: `{"complete":true,"open":[22],"closed":[80,81,443]}`}); err != nil {
		t.Fatalf("submit scan result: %v", err)
	}
	rerun, err := hub.RetryCommand(agentID, valid.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rerun.ID == valid.ID || rerun.Action != "tcp_scan" || rerun.Target != valid.Target || rerun.Ports != valid.Ports || rerun.TimeoutSec != valid.TimeoutSec {
		t.Fatalf("retry did not preserve scan parameters: original=%+v retry=%+v", valid, rerun)
	}
	views, err := hub.ListCommands(agentID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, view := range views {
		if view.ID == valid.ID || view.ID == rerun.ID {
			if view.Ports != "22,80,81,443" || view.Target != "fileserver.corp.local" {
				t.Fatalf("stored scan command lost normalized ports or target: %+v", view)
			}
			seen[view.ID] = true
		}
	}
	if len(seen) != 2 {
		t.Fatalf("historical and retried scan commands were not both listed: %+v", views)
	}
}

func TestMianshaControlToolRunsPortScanAndReturnsDataOnlyReceipt(t *testing.T) {
	sys, hub, agentID, token := mianshaToolHarness(t)
	output := `{"target":"10.20.30.40","requested":3,"probed":3,"complete":true,"dial_timeout_ms":2000,"open":[443],"closed":[22,445],"filtered":[],"errors":[]}`
	payload, raw := mianshaToolSubmittedRun(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "tcp_scan",
		"target": " 10.20.30.40 ", "ports": " 443,22,445,22 ", "timeout_sec": 12, "wait_sec": 2,
	}, MianshaResult{OK: true, Output: output})
	if payload["command_status"] != "succeeded" || payload["command_action"] != "tcp_scan" || payload["ok"] != true {
		t.Fatalf("tcp scan did not return an authenticated success receipt: %s", raw)
	}
	receipt := mianshaToolMap(t, payload["receipt"])
	if receipt["ok"] != true || receipt["output"] != output || receipt["data_base64"] != nil {
		t.Fatalf("tcp scan receipt did not retain bounded report text only: %#v", receipt)
	}
	commands, err := hub.ListCommands(agentID)
	if err != nil || len(commands) != 1 {
		t.Fatalf("cannot inspect retained scan command: %+v err=%v", commands, err)
	}
	if commands[0].Action != "tcp_scan" || commands[0].Target != "10.20.30.40" || commands[0].Ports != "22,443,445" || commands[0].TimeoutSec != 12 {
		t.Fatalf("scan command metadata was not retained: %+v", commands[0])
	}
	if strings.Contains(raw, token) {
		t.Fatal("miansha_control leaked the agent bearer token")
	}
}
