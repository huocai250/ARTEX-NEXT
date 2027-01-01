package next

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestMianshaHTTPRequestValidationAndRetry(t *testing.T) {
	hub := NewMianshaHub()
	agentID, token, err := hub.Register(MianshaRegistration{Name: "win-intranet-web", OS: "windows", Arch: "amd64", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	valid, err := hub.Enqueue(agentID, MianshaCommand{
		Action: "http_request", URL: " http://10.20.30.40:8080/admin?tab=users ", Method: "post",
		Headers: map[string]string{"x-internal-token": "fixture", "Cookie": "sid=abc"}, InsecureTLS: true,
		DataBase64: base64.StdEncoding.EncodeToString([]byte(`{"enabled":true}`)), MaxBytes: 2048, TimeoutSec: 15,
	})
	if err != nil {
		t.Fatalf("valid http request rejected: %v", err)
	}
	if valid.URL != "http://10.20.30.40:8080/admin?tab=users" || valid.Method != "POST" || !valid.InsecureTLS || valid.MaxBytes != 2048 || valid.TimeoutSec != 15 {
		t.Fatalf("http request was not normalized: %+v", valid)
	}
	if valid.Headers["X-Internal-Token"] != "fixture" || valid.Headers["Cookie"] != "sid=abc" {
		t.Fatalf("headers were not canonicalized and retained: %#v", valid.Headers)
	}
	defaults, err := hub.Enqueue(agentID, MianshaCommand{Action: "http_request", URL: "https://internal.example"})
	if err != nil || defaults.Method != "GET" || defaults.MaxBytes != mianshaDefaultTCPBytes || defaults.TimeoutSec != 60 || defaults.InsecureTLS {
		t.Fatalf("http request defaults are wrong: %+v err=%v", defaults, err)
	}
	tooManyHeaders := map[string]string{}
	for i := 0; i < 33; i++ {
		tooManyHeaders["X-H-"+strings.Repeat("a", i+1)] = "v"
	}
	oversized := make([]byte, mianshaMaxTCPRequest+1)
	bad := []MianshaCommand{
		{Action: "http_request"},
		{Action: "http_request", URL: "ftp://internal.example/file"},
		{Action: "http_request", URL: "gopher://internal.example:70/_x"},
		{Action: "http_request", URL: "http:///missing-host"},
		{Action: "http_request", URL: "http://internal.example/" + strings.Repeat("a", 8192)},
		{Action: "http_request", URL: "http://internal.example", Method: "TRACE"},
		{Action: "http_request", URL: "http://internal.example", DataBase64: "%%%not-base64%%%"},
		{Action: "http_request", URL: "http://internal.example", DataBase64: base64.StdEncoding.EncodeToString(oversized)},
		{Action: "http_request", URL: "http://internal.example", MaxBytes: -1},
		{Action: "http_request", URL: "http://internal.example", MaxBytes: mianshaMaxTCPResponse + 1},
		{Action: "http_request", URL: "http://internal.example", Headers: tooManyHeaders},
		{Action: "http_request", URL: "http://internal.example", Headers: map[string]string{"Bad Header": "x"}},
		{Action: "http_request", URL: "http://internal.example", Headers: map[string]string{"X-Test": "ok\r\nInjected: yes"}},
		{Action: "http_request", URL: "http://internal.example", Headers: map[string]string{"Content-Length": "999"}},
		{Action: "http_request", URL: "http://internal.example", Headers: map[string]string{"X-Test": "1", "x-test": "2"}},
		{Action: "http_request", URL: "http://internal.example", Headers: map[string]string{"X-Large": strings.Repeat("a", mianshaMaxTCPRequest+1)}},
	}
	for i, cmd := range bad {
		if _, err := hub.Enqueue(agentID, cmd); !errors.Is(err, ErrMianshaInvalid) {
			t.Fatalf("invalid http request %d was accepted: %+v err=%v", i, cmd, err)
		}
	}
	leased, err := hub.Poll(agentID, token)
	if err != nil || len(leased) != 2 {
		t.Fatalf("poll wanted two valid http commands: %+v err=%v", leased, err)
	}
	if err := hub.SubmitResult(agentID, token, MianshaResult{CommandID: valid.ID, OK: true, Output: "status=200 OK"}); err != nil {
		t.Fatalf("submit http response: %v", err)
	}
	rerun, err := hub.RetryCommand(agentID, valid.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rerun.ID == valid.ID || rerun.URL != valid.URL || rerun.Method != valid.Method || rerun.MaxBytes != valid.MaxBytes || rerun.InsecureTLS != valid.InsecureTLS || rerun.Headers["X-Internal-Token"] != "fixture" || rerun.DataBase64 != valid.DataBase64 {
		t.Fatalf("retry did not preserve endpoint request parameters: original=%+v retry=%+v", valid, rerun)
	}
}

func TestMianshaControlRunsHTTPRequestAndRedactsCommandSecrets(t *testing.T) {
	sys, hub, agentID, token := mianshaToolHarness(t)
	response := []byte{0xff, 0x00, 0x41}
	headersJSON := `{"X-Internal-Token":"do-not-show-in-brief","Content-Type":"application/json"}`
	payload, raw := mianshaToolSubmittedRun(t, sys, hub, agentID, token, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "http_request",
		"url": "https://auditor:url-secret@10.20.30.40/admin?tab=users", "method": "POST",
		"headers_json": headersJSON, "data_base64": base64.StdEncoding.EncodeToString([]byte(`{"enabled":true}`)),
		"insecure_tls": true, "max_bytes": 256, "timeout_sec": 5, "wait_sec": 2,
	}, MianshaResult{OK: true, Output: "status=200 OK method=POST url=https://auditor:xxxxx@10.20.30.40/admin?tab=users\nContent-Type: application/json\n", DataBase64: base64.StdEncoding.EncodeToString(response)})
	if payload["command_status"] != "succeeded" || payload["command_action"] != "http_request" || payload["ok"] != true {
		t.Fatalf("http request did not return an authenticated success receipt: %s", raw)
	}
	receipt := mianshaToolMap(t, payload["receipt"])
	sum := sha256.Sum256(response)
	if receipt["sha256"] != hex.EncodeToString(sum[:]) || receipt["bytes"] != float64(len(response)) || receipt["data_base64_omitted"] != true || receipt["content"] != nil {
		t.Fatalf("binary HTTP receipt did not retain integrity summary without embedding bytes: %#v", receipt)
	}
	commands, err := hub.ListCommands(agentID)
	if err != nil || len(commands) != 1 {
		t.Fatalf("cannot inspect retained http command: %+v err=%v", commands, err)
	}
	if commands[0].Action != "http_request" || commands[0].Method != "POST" || !commands[0].InsecureTLS || commands[0].MaxBytes != 256 || commands[0].URL == "" {
		t.Fatalf("http command metadata was not retained: %+v", commands[0])
	}
	if strings.Contains(commands[0].URL, "url-secret") || !strings.Contains(commands[0].URL, "auditor:xxxxx@10.20.30.40") {
		t.Fatalf("operator command view did not redact the embedded password: %q", commands[0].URL)
	}
	for _, secret := range []string{"url-secret", "do-not-show-in-brief"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("tool result leaked command credential %q: %s", secret, raw)
		}
	}
	if !strings.Contains(raw, "auditor:xxxxx@10.20.30.40") {
		t.Fatalf("tool result did not retain a redacted target URL: %s", raw)
	}
}

func TestMianshaControlRejectsInvalidHTTPArgumentsBeforeLeasing(t *testing.T) {
	sys, hub, agentID, _ := mianshaToolHarness(t)
	for _, headers := range []string{`{"X-Test":1}`, `["not","an","object"]`, `{bad json}`} {
		_, _, err := mianshaToolRun(t, sys, map[string]any{
			"action": "run", "agent_id": agentID, "operation": "http_request",
			"url": "http://10.20.30.40/", "headers_json": headers, "timeout_sec": 1, "wait_sec": 1,
		})
		if !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("invalid headers_json %q was accepted: %v", headers, err)
		}
	}
	_, _, err := mianshaToolRun(t, sys, map[string]any{
		"action": "run", "agent_id": agentID, "operation": "http_request",
		"url": "file:///windows/win.ini", "timeout_sec": 1, "wait_sec": 1,
	})
	if !errors.Is(err, ErrMianshaInvalid) {
		t.Fatalf("invalid http URL was not rejected by the hub: %v", err)
	}
	commands, err := hub.ListCommands(agentID)
	if err != nil || len(commands) != 0 {
		t.Fatalf("invalid http request was queued: %+v err=%v", commands, err)
	}
}

func TestMianshaURLRedactionFailsClosedOnMalformedCredentials(t *testing.T) {
	for _, raw := range []string{
		"http://auditor:malformed-secret@[::1/",
		"http://auditor:malformed-secret@host/%zz",
	} {
		view := redactMianshaURL(raw)
		toolView := mianshaToolRedactedURL(raw)
		for _, visible := range []string{view, toolView} {
			if visible != "<invalid-url>" || strings.Contains(visible, "malformed-secret") {
				t.Fatalf("malformed credentialed URL was not fail-closed: raw=%q visible=%q", raw, visible)
			}
		}
	}
}
