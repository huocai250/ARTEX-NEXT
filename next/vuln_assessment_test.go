package next

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func findingByID(t *testing.T, findings []any, id string) map[string]any {
	t.Helper()
	for _, item := range findings {
		f := item.(map[string]any)
		if f["id"] == id {
			return f
		}
	}
	t.Fatalf("未找到 finding %q，实际：%#v", id, findings)
	return nil
}

func assertReproduction(t *testing.T, f map[string]any, wantURL string) {
	t.Helper()
	if reproducible, _ := f["reproducible"].(bool); !reproducible {
		t.Fatalf("%v 应标记为可复现", f["id"])
	}
	repro, ok := f["reproduction"].(map[string]any)
	if !ok || repro["method"] != http.MethodGet || repro["url"] != wantURL || repro["observed_status"] != 200 {
		t.Fatalf("%v 复现信息不完整：%#v", f["id"], f["reproduction"])
	}
	if pre, ok := f["preconditions"].([]string); !ok || len(pre) == 0 {
		t.Fatalf("%v 缺少前置条件：%#v", f["id"], f["preconditions"])
	}
	if impact, _ := f["impact"].(string); strings.TrimSpace(impact) == "" {
		t.Fatalf("%v 缺少影响说明", f["id"])
	}
	ex, ok := f["exploitability"].(map[string]any)
	if !ok || ex["level"] == "" || ex["rationale"] == "" || ex["verified_in_current_response"] != true {
		t.Fatalf("%v 可利用性评估不完整：%#v", f["id"], f["exploitability"])
	}
	verification, ok := f["verification"].(map[string]any)
	if !ok || verification["method"] != "direct_http_observation" || verification["verified"] != true {
		t.Fatalf("%v 验证信息不完整：%#v", f["id"], f["verification"])
	}
	if id, _ := f["observation_id"].(string); !strings.HasPrefix(id, "obs-") || len(id) != len("obs-")+16 {
		t.Fatalf("%v observation_id 非法：%q", f["id"], id)
	}
}

func TestVulnAssessmentRejectsSoft404AndRecordsObservedFacts(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Unix) OpenSSL/1.1.1k")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("Set-Cookie", "sid=topsecretvalue; Path=/; SameSite=Lax")
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><meta content="WordPress 6.4.2" name="generator"></head><body>ok</body></html>`))
			return
		}
		// 软 404：既是 200，也在 HTML 里塞入看似赋值/规则的内容。没有正文签名校验时会误报。
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>Not found\nALLOW_OVERRIDE=yes\nContact: fake\nUser-agent: *\nDisallow: /\n</html>"))
	}))
	defer srv.Close()
	got, findings, err := vulnScanReal(WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}}),
		map[string]any{"target": srv.URL, "profile": "standard"})
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	for _, id := range []string{"missing-header-content-security-policy", "missing-header-x-content-type-options", "missing-header-x-frame-options", "plain-http", "cookie-flags-sid", "server-banner"} {
		f := findingByID(t, findings, id)
		assertReproduction(t, f, srv.URL+"/")
	}
	for _, item := range findings {
		if id, _ := item.(map[string]any)["id"].(string); strings.HasPrefix(id, "exposed-") {
			t.Fatalf("纯 HTML 软 404 不应被报告成暴露：%s", id)
		}
	}
	checks, ok := out["path_checks"].([]any)
	if !ok || len(checks) != 4 {
		t.Fatalf("standard 档应记录四条路径校验：%#v", out["path_checks"])
	}
	for _, item := range checks {
		check := item.(map[string]any)
		if check["status"] != 200 || check["classification"] != "not_confirmed" {
			t.Fatalf("软 404 应标记 not_confirmed：%#v", check)
		}
	}
	cookie := findingByID(t, findings, "cookie-flags-sid")
	if strings.Contains(cookie["evidence"].(string), "topsecretvalue") {
		t.Fatalf("Cookie 值不应进入证据：%s", cookie["evidence"])
	}
	banner := findingByID(t, findings, "server-banner")
	if ex := banner["exploitability"].(map[string]any); ex["level"] != "information_disclosure" || ex["verified_in_current_response"] != true {
		t.Fatalf("横幅只能作为已观察到的信息泄露线索：%#v", ex)
	}
	if rationale := banner["exploitability"].(map[string]any)["rationale"].(string); !strings.Contains(rationale, "CVE") {
		t.Fatalf("横幅可利用性应注明仍需按补丁号核对 CVE：%s", rationale)
	}

	// 实际响应头/生成器标签里的版本原样记录，不把横幅等同于漏洞可利用。
	versions := out["observed_versions"].([]map[string]any)
	wantVersions := map[string]string{"Apache": "2.4.49", "OpenSSL": "1.1.1k", "PHP": "8.1.2", "ASP.NET": "4.0.30319", "WordPress": "6.4.2"}
	foundVersions := make(map[string]string, len(versions))
	for _, v := range versions {
		foundVersions[v["product"].(string)] = v["version"].(string)
		if v["confidence"] != "banner" || v["conclusion"] != "observed_banner_only_not_vulnerability_proof" {
			t.Fatalf("版本线索结论过强：%#v", v)
		}
	}
	for product, version := range wantVersions {
		if foundVersions[product] != version {
			t.Fatalf("版本线索缺少 %s %s，实际 %#v", product, version, foundVersions)
		}
	}
	if len(versions) != len(wantVersions) {
		t.Fatalf("版本线索应去重且不猜测，实际 %#v", versions)
	}

	summary := out["summary"].(map[string]any)
	if summary["total"] != 6 || summary["reproducible"] != 6 {
		t.Fatalf("汇总数量错误：%#v", summary)
	}
	bySev := summary["by_severity"].(map[string]int)
	if bySev["medium"] != 2 || bySev["low"] != 3 || bySev["info"] != 1 {
		t.Fatalf("严重级别汇总错误：%#v", bySev)
	}
	byEx := summary["by_exploitability"].(map[string]int)
	if byEx["configuration_weakness"] != 5 || byEx["information_disclosure"] != 1 {
		t.Fatalf("可利用性分级汇总错误：%#v", byEx)
	}
	meta := out["assessment"].(map[string]any)
	if meta["engine"] != "ARTEX NEXT direct HTTP observation" || !strings.Contains(meta["limits"].(string), "不自动声明 CVE") {
		t.Fatalf("评估元数据边界不清：%#v", meta)
	}
	if _, err := time.Parse(time.RFC3339, meta["checked_at"].(string)); err != nil {
		t.Fatalf("checked_at 不是 RFC3339：%v", err)
	}
}

func TestVulnAssessmentConfirmsRealExposuresByBodySignature(t *testing.T) {
	bodies := map[string]struct {
		contentType, body string
	}{
		"/.git/HEAD":                {"text/plain", "ref: refs/heads/main\n"},
		"/.env":                     {"text/plain; charset=utf-8", "APP_ENV=production\nDB_PASSWORD=a-long-secret-value\n"},
		"/robots.txt":               {"text/plain", "User-agent: *\nDisallow: /admin\n"},
		"/.well-known/security.txt": {"text/plain", "Contact: mailto:security@example.test\nExpires: 2027-01-01T00:00:00Z\n"},
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "fixture-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ok"))
			return
		}
		if item, ok := bodies[r.URL.Path]; ok {
			w.Header().Set("Content-Type", item.contentType)
			_, _ = w.Write([]byte(item.body))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	got, findings, err := vulnScanReal(WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}}),
		map[string]any{"target": srv.URL, "profile": "standard"})
	if err != nil {
		t.Fatal(err)
	}
	out := got.(map[string]any)
	want := map[string]struct{ sev, level string }{
		"exposed-git/HEAD":                {"high", "confirmed_exposure"},
		"exposed-env":                     {"high", "confirmed_exposure"},
		"exposed-robots.txt":              {"info", "information_disclosure"},
		"exposed-well-known/security.txt": {"info", "information_disclosure"},
	}
	checks := out["path_checks"].([]any)
	if len(checks) != len(want) {
		t.Fatalf("路径校验数量错误：%#v", checks)
	}
	for path, expectation := range map[string]string{
		"/.git/HEAD": "exposed-git/HEAD", "/.env": "exposed-env",
		"/robots.txt": "exposed-robots.txt", "/.well-known/security.txt": "exposed-well-known/security.txt",
	} {
		f := findingByID(t, findings, expectation)
		if f["severity"] != want[expectation].sev || f["exploitability"].(map[string]any)["level"] != want[expectation].level {
			t.Fatalf("%s 分级错误：%#v", expectation, f)
		}
		assertReproduction(t, f, srv.URL+path)
	}
	for _, item := range checks {
		check := item.(map[string]any)
		if check["classification"] != "confirmed_exposure" || check["status"] != 200 {
			t.Fatalf("真实暴露未确认：%#v", check)
		}
	}
	env := findingByID(t, findings, "exposed-env")
	if strings.Contains(env["evidence"].(string), "a-long-secret-value") {
		t.Fatalf("dotenv 的真实口令值不应原样出现在证据字段：%s", env["evidence"])
	}
	summary := out["summary"].(map[string]any)
	if summary["total"] != 6 || summary["reproducible"] != 6 {
		t.Fatalf("汇总错误：%#v", summary)
	}
	bySev := summary["by_severity"].(map[string]int)
	if bySev["high"] != 2 || bySev["medium"] != 1 || bySev["info"] != 3 {
		t.Fatalf("严重级别汇总错误：%#v", bySev)
	}
	byEx := summary["by_exploitability"].(map[string]int)
	if byEx["confirmed_exposure"] != 2 || byEx["information_disclosure"] != 3 || byEx["configuration_weakness"] != 1 {
		t.Fatalf("可利用性汇总错误：%#v", byEx)
	}
}

func TestVulnAssessmentHSTSRequiresVerifiedHTTPSContext(t *testing.T) {
	f := map[string]any{
		"id": "missing-header-strict-transport-security", "title": "缺失安全响应头 Strict-Transport-Security",
		"severity": "medium", "target": "https://example.test", "evidence": "HTTPS response without HSTS",
	}
	assessVulnFinding(f, "https://example.test/", 200)
	assertReproduction(t, f, "https://example.test/")
	if ex := f["exploitability"].(map[string]any); ex["level"] != "configuration_weakness" {
		t.Fatalf("缺少 HSTS 只能作为配置缺口：%#v", ex)
	}
	if impact := f["impact"].(string); !strings.Contains(impact, "降级") {
		t.Fatalf("HSTS 影响说明错误：%s", impact)
	}
}
