package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/next"
)

func TestMianshaHTTPRequestPreservesMethodHeadersAndBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/submit" {
			t.Errorf("unexpected request line %s %s", r.Method, r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != "probe=1&next=2" {
			t.Errorf("unexpected request body %q", body)
		}
		if r.Header.Get("X-Probe") != "yes" || r.Header.Get("Authorization") != "Basic dGVzdDp0ZXN0" {
			t.Errorf("custom headers were not forwarded: %v", r.Header)
		}
		if r.Host != "internal.artex.test" {
			t.Errorf("Host override was not used: %q", r.Host)
		}
		w.Header().Set("X-Reply", "one")
		w.Header().Add("Set-Cookie", "sid=abc")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("accepted-body"))
	}))
	defer srv.Close()
	res := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "http-post", Action: "http_request", URL: srv.URL + "/submit", Method: "POST",
		Headers: map[string]string{
			"X-Probe": "yes", "Authorization": "Basic dGVzdDp0ZXN0", "Host": "internal.artex.test",
			"Cookie": "session=operator",
		},
		DataBase64: base64.StdEncoding.EncodeToString([]byte("probe=1&next=2")), MaxBytes: 1024, TimeoutSec: 3,
	})
	if !res.OK || res.Error != "" {
		t.Fatalf("http request failed: %+v", res)
	}
	response, err := base64.StdEncoding.DecodeString(res.DataBase64)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "accepted-body" {
		t.Fatalf("unexpected response body %q", response)
	}
	for _, want := range []string{"status=201 Created", "method=POST", "body_bytes=13 truncated=false", "Set-Cookie: sid=abc", "X-Reply: one"} {
		if !strings.Contains(res.Output, want) {
			t.Fatalf("response summary is missing %q: %q", want, res.Output)
		}
	}
	if strings.Index(res.Output, "Set-Cookie") > strings.Index(res.Output, "X-Reply") {
		t.Fatalf("response headers should be sorted for reproducible transcripts: %q", res.Output)
	}
}

func TestMianshaHTTPRequestDoesNotFollowRedirect(t *testing.T) {
	var reachedRedirectTarget bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			reachedRedirectTarget = true
			_, _ = w.Write([]byte("must not be followed"))
			return
		}
		// Write the Location header directly so net/http does not add a
		// generated HTML link to the first-hop body.
		w.Header().Set("Location", "/target")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("redirect-body"))
	}))
	defer srv.Close()
	res := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "http-redirect", Action: "http_request", URL: srv.URL + "/start", Method: "GET", MaxBytes: 1024, TimeoutSec: 3,
	})
	if reachedRedirectTarget {
		t.Fatal("endpoint followed an automatic redirect")
	}
	if !res.OK || res.Error != "" || !strings.Contains(res.Output, "status=302 Found") || !strings.Contains(res.Output, "Location: /target") {
		t.Fatalf("redirect response was not reported directly: %+v", res)
	}
	body, _ := base64.StdEncoding.DecodeString(res.DataBase64)
	if string(body) != "redirect-body" {
		t.Fatalf("unexpected first-hop body %q", body)
	}
}

func TestMianshaHTTPRequestInsecureTLSIsExplicit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secure-ok"))
	}))
	defer srv.Close()
	verified := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "https-verified", Action: "http_request", URL: srv.URL, Method: "GET", MaxBytes: 1024, TimeoutSec: 3,
	})
	if verified.OK || verified.Error == "" || verified.DataBase64 != "" {
		t.Fatalf("self-signed certificate should fail by default: %+v", verified)
	}
	optIn := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "https-lab", Action: "http_request", URL: srv.URL, Method: "GET", MaxBytes: 1024, TimeoutSec: 3, InsecureTLS: true,
	})
	if !optIn.OK || optIn.Error != "" {
		t.Fatalf("explicit lab TLS opt-in failed: %+v", optIn)
	}
	body, _ := base64.StdEncoding.DecodeString(optIn.DataBase64)
	if string(body) != "secure-ok" || !strings.Contains(optIn.Output, "status=200 OK") {
		t.Fatalf("unexpected TLS lab response: %q %q", body, optIn.Output)
	}
}

func TestMianshaHTTPRequestCapsBinaryResponse(t *testing.T) {
	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = byte(i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	res := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "http-binary-cap", Action: "http_request", URL: srv.URL, Method: "GET", MaxBytes: 16, TimeoutSec: 3,
	})
	if !res.OK || res.Error != "" {
		t.Fatalf("binary exchange failed: %+v", res)
	}
	body, err := base64.StdEncoding.DecodeString(res.DataBase64)
	if err != nil || !bytes.Equal(body, payload[:16]) {
		t.Fatalf("binary response was not capped exactly: len=%d err=%v", len(body), err)
	}
	if !strings.Contains(res.Output, "body_bytes=16 truncated=true") {
		t.Fatalf("truncation was not reported: %q", res.Output)
	}
}

func TestMianshaAgentPollsExecutesAndReportsHTTPRequest(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/admin/status" || r.URL.Query().Get("view") != "full" {
			t.Errorf("unexpected internal request %s %s", r.Method, r.URL)
		}
		if r.Header.Get("X-Internal-Token") != "fixture-only" {
			t.Errorf("missing internal request header")
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"check":true}` {
			t.Errorf("unexpected internal request body %q", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"queued":true}`))
	}))
	defer internal.Close()
	hub := next.NewMianshaHub()
	api := &next.MianshaAPI{Hub: hub, EnrollToken: "http-enroll-token"}
	srv := httptest.NewServer(api.AgentHandler())
	defer srv.Close()
	cfg := agentConfig{
		Server: srv.URL, EnrollToken: "http-enroll-token", Name: "http-agent",
		StatePath: filepath.Join(t.TempDir(), "agent.json"), Once: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := runMianshaAgent(ctx, cfg, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("enroll agent: %v", err)
	}
	agents := hub.ListAgents()
	if len(agents) != 1 {
		t.Fatalf("agent did not enroll: %+v", agents)
	}
	enqueued, err := hub.Enqueue(agents[0].ID, next.MianshaCommand{
		Action: "http_request", TaskID: "internal-web-task", URL: internal.URL + "/admin/status?view=full", Method: "PUT",
		Headers: map[string]string{"X-Internal-Token": "fixture-only"}, DataBase64: base64.StdEncoding.EncodeToString([]byte(`{"check":true}`)),
		MaxBytes: 1024, TimeoutSec: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runMianshaAgent(ctx, cfg, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("agent poll failed: %v", err)
	}
	results, err := hub.Results(agents[0].ID)
	if err != nil || len(results) != 1 {
		t.Fatalf("results=%+v err=%v", results, err)
	}
	result := results[0]
	if result.CommandID != enqueued.ID || !result.OK || result.Error != "" {
		t.Fatalf("unexpected endpoint receipt: %+v", result)
	}
	response, err := base64.StdEncoding.DecodeString(result.DataBase64)
	if err != nil || string(response) != `{"queued":true}` {
		t.Fatalf("unexpected endpoint response %q err=%v", response, err)
	}
	if !strings.Contains(result.Output, "status=202 Accepted") || !strings.Contains(result.Output, "method=PUT") {
		t.Fatalf("unexpected endpoint summary %q", result.Output)
	}
}

func TestMianshaHTTPTransportIsDirectPerCommand(t *testing.T) {
	strict := newMianshaHTTPTransport(false)
	defer strict.CloseIdleConnections()
	if strict.Proxy != nil {
		t.Fatal("endpoint HTTP transport must not consult environment proxies")
	}
	if !strict.DisableCompression || strict.MaxResponseHeaderBytes != 64<<10 {
		t.Fatalf("endpoint HTTP bounds not retained: %+v", strict)
	}
	if strict.TLSClientConfig == nil || strict.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("HTTP transport did not keep certificate verification enabled by default")
	}
	optIn := newMianshaHTTPTransport(true)
	defer optIn.CloseIdleConnections()
	if optIn == strict || optIn.Proxy != nil || optIn.TLSClientConfig == nil || !optIn.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("explicit insecure TLS must apply only to its own command transport")
	}
	if defaultTransport := http.DefaultTransport.(*http.Transport); defaultTransport.Proxy == nil {
		t.Fatal("per-command transport isolation mutated the process default proxy configuration")
	}
}

func TestMianshaHTTPExchangeErrorsDoNotExposeURLCredentials(t *testing.T) {
	const password = "endpoint-error-secret-fixture"
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	for _, rawURL := range []string{
		"http://auditor:" + password + "@bad host/",                              // rejected while building the request
		strings.Replace(closedURL, "http://", "http://auditor:"+password+"@", 1), // dial fails
	} {
		_, summary, err := exchangeMianshaHTTP(context.Background(), next.MianshaCommand{
			Action: "http_request", URL: rawURL, Method: http.MethodGet, TimeoutSec: 2,
		})
		if err == nil {
			t.Fatalf("invalid or unreachable request unexpectedly succeeded: %s", rawURL)
		}
		for _, visible := range []string{err.Error(), summary} {
			if strings.Contains(visible, password) || strings.Contains(visible, "auditor") {
				t.Fatalf("HTTP failure leaked URL credentials: %q", visible)
			}
		}
	}
}
