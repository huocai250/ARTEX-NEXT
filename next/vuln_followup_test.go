package next

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestVulnFollowUpsRequireObservedEvidence(t *testing.T) {
	findings := []any{
		map[string]any{"id": "missing-header-x-frame-options"},
		map[string]any{"id": "unrelated-low-level-note"},
	}
	if got := buildVulnFollowUps(findings, nil); len(got) != 0 {
		t.Fatalf("unsupported observations must not produce a skill route: %+v", got)
	}

	// A Server header alone establishes neither a precise version nor a CVE match.
	if got := buildVulnFollowUps([]any{map[string]any{"id": "server-banner"}}, nil); len(got) != 1 || got[0].SkillID != "web_fingerprint" {
		t.Fatalf("server banner should route to fingerprint confirmation, not version matching: %+v", got)
	}
}

func TestVulnFollowUpsDedupeAndPriority(t *testing.T) {
	findings := []any{
		map[string]any{"id": "exposed-env"},
		map[string]any{"id": "exposed-git/HEAD"},
		map[string]any{"id": "cookie-flags-session"},
		map[string]any{"id": "missing-header-content-security-policy"},
		map[string]any{"id": "server-banner"},
	}
	got := buildVulnFollowUps(findings, []map[string]any{{"component": "nginx", "version": "1.24.0"}})
	if len(got) != 4 {
		t.Fatalf("want 4 deduplicated routes, got %+v", got)
	}
	want := []string{"secret_leak", "xss", "web_fingerprint", "tech_cve_matching"}
	for i, id := range want {
		if got[i].SkillID != id || len(got[i].SuggestedTools) == 0 || got[i].Boundary == "" || got[i].Reason == "" {
			t.Fatalf("invalid route %d: %+v", i, got[i])
		}
	}
	if got[0].Priority != "high" {
		t.Fatalf("exposure should retain high priority: %+v", got[0])
	}
	if !reflect.DeepEqual(got[1].SuggestedTools, []string{"xss_probe", "param_probe", "http_replay", "manual_only"}) || !strings.Contains(got[1].Boundary, "不代替浏览器执行确认") {
		t.Fatalf("XSS advice must stay transparent about missing built-in browser execution: %+v", got[1])
	}
}

func TestVulnFollowUpDoesNotInferExploitability(t *testing.T) {
	cases := []struct {
		id, priority, boundaryContains string
	}{
		{"exposed-env", "high", "不等于"},
		{"server-banner", "medium", "不是漏洞命中"},
		{"cookie-flags-session", "medium", "不是 XSS 的证据"},
		{"plain-http", "medium", "不自动证明"},
	}
	for _, tc := range cases {
		got := buildVulnFollowUps([]any{map[string]any{"id": tc.id}}, nil)
		if len(got) != 1 || got[0].Priority != tc.priority || !strings.Contains(got[0].Boundary, tc.boundaryContains) {
			t.Fatalf("route %s overstated evidence: %+v", tc.id, got)
		}
	}
	got := buildVulnFollowUps(nil, []map[string]any{{"component": "apache", "version": "2.4"}})
	if len(got) != 1 || got[0].SkillID != "tech_cve_matching" || !strings.Contains(got[0].Boundary, "不能确认漏洞存在") {
		t.Fatalf("version hint was overstated: %+v", got)
	}
	// meta[name=generator] can report a framework name without a version. A
	// present product hint must not be mistaken for version-match evidence.
	got = buildVulnFollowUps(nil, []map[string]any{{"product": "Next.js", "version": "", "source": "meta[name=generator]"}})
	if len(got) != 1 || got[0].SkillID != "web_fingerprint" || got[0].Priority != "medium" {
		t.Fatalf("versionless product evidence must remain at fingerprint stage: %+v", got)
	}
	got = buildVulnFollowUps(nil, []map[string]any{{"product": "Next.js", "version": "  "}})
	if len(got) != 1 || got[0].SkillID != "web_fingerprint" {
		t.Fatalf("whitespace version must not enable CVE matching: %+v", got)
	}
}

func TestVulnScanReturnsEvidenceDrivenFollowUps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("Set-Cookie", "sid=test-only; Path=/")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	got, findings, err := vulnScanReal(
		WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}}),
		map[string]any{"target": srv.URL, "profile": "standard"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("fixture must produce observations")
	}
	out := got.(map[string]any)
	actions, ok := out["next_actions"].([]vulnFollowUp)
	if !ok {
		t.Fatalf("scanner result lacks typed next_actions: %T", out["next_actions"])
	}
	ids := make([]string, 0, len(actions))
	for _, action := range actions {
		ids = append(ids, action.SkillID)
		if len(action.SuggestedTools) == 0 || action.Reason == "" || action.Boundary == "" {
			t.Fatalf("incomplete follow-up: %+v", action)
		}
	}
	want := []string{"xss", "auth_surface_mapping", "web_fingerprint"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("unexpected integration route order: got %v want %v", ids, want)
	}
	wire, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wire), `"next_actions":[`) || strings.Contains(string(wire), `"skill_id":"tech_cve_matching"`) {
		t.Fatalf("serialized evidence must keep the version gate: %s", wire)
	}
}
