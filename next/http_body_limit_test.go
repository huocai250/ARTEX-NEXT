package next

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadHTTPBodyLimitedBoundary(t *testing.T) {
	exact, truncated, err := readHTTPBodyLimited(strings.NewReader("12345"), 5)
	if err != nil || truncated || string(exact) != "12345" {
		t.Fatalf("exact-limit payload must not be marked truncated: %q %v %v", exact, truncated, err)
	}
	data, truncated, err := readHTTPBodyLimited(strings.NewReader("123456789"), 5)
	if err != nil || !truncated || string(data) != "12345" {
		t.Fatalf("oversize payload must retain only bounded prefix: %q %v %v", data, truncated, err)
	}
	if _, _, err := readHTTPBodyLimited(strings.NewReader("x"), 0); err == nil {
		t.Fatal("non-positive limit must be rejected")
	}
}

func TestHTTPProbeReportsTruncatedResponseBody(t *testing.T) {
	total := int(maxHTTPProbeBodyBytes) + 4096
	payload := append([]byte("<html><head><title>Large fixture</title></head><body>"), bytes.Repeat([]byte("a"), total)...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	got, _, err := httpProbeAdapter(
		WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}}),
		map[string]any{"target": srv.URL},
	)
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	if out["body_truncated"] != true || out["body_bytes_read"] != int(maxHTTPProbeBodyBytes) || out["body_limit_bytes"] != maxHTTPProbeBodyBytes {
		t.Fatalf("probe must disclose bounded body accounting: %#v", out)
	}
	if out["title"] != "Large fixture" || out["status"] != 200 {
		t.Fatalf("small prefix metadata must still be extracted: %#v", out)
	}
}

func TestVulnScanReportsTruncatedResponseBody(t *testing.T) {
	total := int(maxVulnScanBodyBytes) + 4096
	payload := bytes.Repeat([]byte("a"), total)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	got, _, err := vulnScanReal(
		WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}}),
		map[string]any{"target": srv.URL, "profile": "safe"},
	)
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	if out["body_truncated"] != true || out["body_bytes_read"] != int(maxVulnScanBodyBytes) || out["body_limit_bytes"] != maxVulnScanBodyBytes {
		t.Fatalf("scanner must disclose bounded body accounting: %#v", out)
	}
}

func TestSmallHTTPBodyIsNotMarkedTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("small response"))
	}))
	defer srv.Close()
	got, _, err := vulnScanReal(
		WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}}),
		map[string]any{"target": srv.URL, "profile": "safe"},
	)
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	if out["body_truncated"] != false || out["body_bytes_read"] != len("small response") {
		t.Fatalf("complete small body was misreported: %#v", out)
	}
}
