package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func webSurfaceTestScope() context.Context {
	return WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}})
}

func TestWebSurfaceExtractsStaticCandidatesWithProvenance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<!doctype html><html><head><title>  Web &amp; Surface  Fixture </title>
<base href="/app/">
<script src="/assets/app.js?v=fixture-secret#frag"></script>
<script src="/missing.js"></script>
<script src="/assets/notjs.js"></script>
<script src="https://third-party.invalid/sdk.js"></script>
<script type="application/ld+json">{"url":"/should/not/parse"}</script>
<script>const inline = fetch('/api/inline/${tenant}/items?trace=${trace}&tag=alpha');</script>
</head><body>
<form action="/search?lang=en&lang=zh" method="get"><input name="q"><select name="sort"></select><textarea name="note"></textarea><input type="hidden" name="csrf" value="not-output-value"><button name="go">Go</button><input disabled name="ignored"></form>
<form action="https://external.invalid/collect" method="post"><input name="external_field"></form>
</body></html>`)
		case "/assets/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `
const pattern=/["']/g;
const afterRegex="/api/after-regex?ok=1";
const users = "/api/users/${userId}/profile?expand=roles&debug=1";
fetch("./widgets?limit=5");
const escaped = "\x2Fapi\x2Fescaped?x=1";
const same = "http://%s/api/health?probe=1";
const ext = "https://third-party.invalid/api/leak";
const proto = "//third-party.invalid/api/proto";
const asset = "/static/app.js";
const sourceMap = "/assets/app.js.map";
const comment = "// /api/comment/fake";
/* '/api/block/fake' */
const root="/";
const colon="/api/tenants/:tenantId/members";
const obj={url:"/api/orders/${order.id}?status=${status}"};
`, r.Host)
		case "/missing.js":
			http.NotFound(w, r)
		case "/assets/notjs.js":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html>/api/not-a-script</html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	got, findings, err := webSurfaceAdapter(webSurfaceTestScope(), map[string]any{"target": srv.URL + "/?campaign=secret-value"})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("静态线索采集不应直接产出漏洞 findings: %#v", findings)
	}
	res := got.(*webSurfaceResult)
	if res.Status != 200 || res.Title != "Web & Surface Fixture" || res.PageTruncated {
		t.Fatalf("页面元数据不正确: %#v", res)
	}
	if res.ScriptsReferenced != 4 || res.ScriptsFetched != 3 || res.InlineScripts != 1 {
		t.Fatalf("脚本计数不正确: %#v", res)
	}
	if res.ScriptsSkippedExternal != 1 || res.ScriptsSkippedNonJS != 1 || res.FormsSkippedExternal != 1 {
		t.Fatalf("跳过计数不正确: %#v", res)
	}
	if len(res.ScriptIssues) != 1 || res.ScriptIssues[0].URL != srv.URL+"/missing.js" || !strings.Contains(res.ScriptIssues[0].Error, "404") {
		t.Fatalf("应记录失败的脚本请求且不阻断其他脚本: %#v", res.ScriptIssues)
	}
	if len(res.Forms) != 1 {
		t.Fatalf("仅应保留同源表单: %#v", res.Forms)
	}
	form := res.Forms[0]
	if form.Action != "/search" || form.Method != "GET" || strings.Join(form.Fields, ",") != "csrf,go,note,q,sort" || strings.Join(form.QueryParams, ",") != "lang" {
		t.Fatalf("表单控件提取不正确: %#v", form)
	}

	byPath := map[string]webSurfaceEndpoint{}
	for _, ep := range res.Endpoints {
		byPath[ep.Path] = ep
	}
	wantSource := srv.URL + "/assets/app.js"
	checks := []struct {
		path, query, pathParams, formParams, methods, source string
	}{
		{"/api/after-regex", "ok", "", "", "", wantSource},
		{"/api/users/{userId}/profile", "debug,expand", "userId", "", "", wantSource},
		{"/assets/widgets", "limit", "", "", "", wantSource},
		{"/api/escaped", "x", "", "", "", wantSource},
		{"/api/health", "probe", "", "", "", wantSource},
		{"/api/tenants/:tenantId/members", "", "tenantId", "", "", wantSource},
		{"/api/orders/{id}", "status", "id", "", "", wantSource},
		{"/api/inline/{tenant}/items", "tag,trace", "tenant", "", "", "inline_script[0]"},
		{"/search", "lang", "", "csrf,go,note,q,sort", "GET", srv.URL + "/"},
	}
	for _, want := range checks {
		ep, ok := byPath[want.path]
		if !ok {
			t.Errorf("缺少接口候选 %q; got %#v", want.path, byPath)
			continue
		}
		if strings.Join(ep.QueryParams, ",") != want.query || strings.Join(ep.PathParams, ",") != want.pathParams || strings.Join(ep.FormParams, ",") != want.formParams || strings.Join(ep.Methods, ",") != want.methods {
			t.Errorf("%s 参数/方法不符: %#v", want.path, ep)
		}
		foundSource := false
		for _, src := range ep.Sources {
			if src == want.source {
				foundSource = true
			}
		}
		if !foundSource {
			t.Errorf("%s 缺少来源 %q: %#v", want.path, want.source, ep.Sources)
		}
	}
	for _, forbidden := range []string{
		"/should/not/parse", "/api/leak", "/api/proto", "/static/app.js", "/assets/app.js.map",
		"/api/comment/fake", "/api/block/fake", "/api/not-a-script", "/", "external_field",
	} {
		if _, ok := byPath[forbidden]; ok {
			t.Errorf("不应把噪声/跨域/静态资源列为接口: %q", forbidden)
		}
	}
	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"fixture-secret", "campaign=secret-value", "expand=roles", "tag=alpha", "not-output-value"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("结果不应回显查询值/表单值/脚本查询串 %q: %s", secret, encoded)
		}
	}
}

func TestWebSurfaceScriptLimitAndBoundedBodyAreDisclosed(t *testing.T) {
	var secondRequests, thirdRequests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>Limits</title>
<script src="/one.js"></script><script src="/two.js"></script><script src="/three.js"></script>
</head></html>`)
		case "/one.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "const first='/api/first?ok=1';\n"+strings.Repeat(" ", 1500)+"\nconst after='/api/after-limit';")
		case "/two.js":
			secondRequests.Add(1)
			fmt.Fprint(w, "const two='/api/second';")
		case "/three.js":
			thirdRequests.Add(1)
			fmt.Fprint(w, "const three='/api/third';")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	got, _, err := webSurfaceAdapter(webSurfaceTestScope(), map[string]any{
		"target": srv.URL, "max_scripts": 1, "max_body_bytes": webSurfaceMinBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	res := got.(*webSurfaceResult)
	if res.PageTruncated || res.ScriptsTruncated != 1 || res.ScriptsFetched != 1 || res.ScriptsSkippedLimit != 2 {
		t.Fatalf("截断/脚本上限应明确回告: %#v", res)
	}
	if len(res.Endpoints) != 1 || res.Endpoints[0].Path != "/api/first" {
		t.Fatalf("应分析有界前缀且不越界抓取后续脚本: %#v", res.Endpoints)
	}
	if secondRequests.Load() != 0 || thirdRequests.Load() != 0 {
		t.Fatalf("超过 max_scripts 的脚本不应被请求: two=%d three=%d", secondRequests.Load(), thirdRequests.Load())
	}
	if len(res.ScriptIssues) != 1 || !strings.Contains(res.ScriptIssues[0].Error, "有界前缀") {
		t.Fatalf("截断应进入脚本问题列表: %#v", res.ScriptIssues)
	}
	joined := strings.Join(res.Notes, " ")
	if !strings.Contains(joined, "有界前缀") {
		t.Fatalf("notes 应提示只分析有界前缀: %#v", res.Notes)
	}
}

func TestWebSurfaceBlocksOffHostRedirectAndValidatesInput(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		if r.URL.Path == "/final" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><script src="/ok.js"></script></html>`)
			return
		}
		if r.URL.Path == "/ok.js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `const ok="/api/after-same-host-redirect";`)
			return
		}
		http.Redirect(w, r, "http://offhost.invalid/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	got, _, err := webSurfaceAdapter(webSurfaceTestScope(), map[string]any{"target": srv.URL + "/start"})
	if err != nil {
		t.Fatal(err)
	}
	res := got.(*webSurfaceResult)
	if res.FinalURL != srv.URL+"/final" || len(res.Endpoints) != 1 || res.Endpoints[0].Path != "/api/after-same-host-redirect" {
		t.Fatalf("同主机重定向后应基于最终同源页面提取: %#v", res)
	}

	_, _, err = webSurfaceAdapter(webSurfaceTestScope(), map[string]any{"target": srv.URL})
	if !errors.Is(err, errWebSurfaceRedirectOffHost) {
		t.Fatalf("跨主机重定向必须被拒绝，实际: %v", err)
	}

	if _, _, err := webSurfaceAdapter(context.Background(), map[string]any{"target": srv.URL}); err == nil {
		t.Fatal("缺少工具 Scope 时必须报错")
	}
	for _, target := range []string{"", "ftp://example.test/file", "http://user:pass@example.test/"} {
		if _, _, err := webSurfaceAdapter(webSurfaceTestScope(), map[string]any{"target": target}); !errors.Is(err, ErrParamInvalid) {
			t.Errorf("target=%q 应返回 ErrParamInvalid，实际 %v", target, err)
		}
	}
	for _, args := range []map[string]any{
		{"target": srv.URL, "max_scripts": 0},
		{"target": srv.URL, "max_scripts": webSurfaceMaxScripts + 1},
		{"target": srv.URL, "max_body_bytes": webSurfaceMinBody - 1},
		{"target": srv.URL, "max_body_bytes": webSurfaceMaxBody + 1},
	} {
		if _, _, err := webSurfaceAdapter(webSurfaceTestScope(), args); !errors.Is(err, ErrParamInvalid) {
			t.Errorf("越界参数应返回 ErrParamInvalid: %#v -> %v", args, err)
		}
	}
}
