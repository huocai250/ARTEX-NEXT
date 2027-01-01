package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func apiSurfaceFixtureJSON() []byte {
	doc := map[string]any{
		"openapi":    "3.0.3",
		"info":       map[string]any{"title": "Demo API", "version": "1.2.3", "description": "TOP-SECRET-DESCRIPTION"},
		"servers":    []any{map[string]any{"url": "https://internal.invalid/TOP-SECRET-SERVER"}},
		"x-secret":   "TOP-SECRET-EXTENSION",
		"components": map[string]any{"schemas": map[string]any{"Secret": map[string]any{"example": "TOP-SECRET-SCHEMA"}}},
		"paths": map[string]any{
			"/users/{id}": map[string]any{
				"parameters": []any{
					map[string]any{"name": "id", "in": "path", "required": true},
					map[string]any{"name": "trace", "in": "header"},
				},
				"get": map[string]any{
					"description": "TOP-SECRET-OPERATION",
					"parameters": []any{
						map[string]any{"name": "expand", "in": "query", "example": "TOP-SECRET-EXAMPLE"},
						map[string]any{"name": "include", "in": "query"},
						map[string]any{"name": "expand", "in": "query"},
						map[string]any{"name": "bad name", "in": "query"},
						map[string]any{"name": "mystery", "in": "formData"},
					},
				},
				"post": map[string]any{
					"requestBody": map[string]any{"content": map[string]any{"application/json": map[string]any{"example": map[string]any{"secret": "TOP-SECRET-BODY"}}}},
					"parameters":  []any{map[string]any{"name": "dry_run", "in": "query"}},
				},
				"x-secret-method": "TOP-SECRET-METHOD",
			},
			"/orders": map[string]any{
				"post": map[string]any{
					"parameters": []any{
						map[string]any{"name": "limit", "in": "query"},
						map[string]any{"name": "X-Request-ID", "in": "header"},
						map[string]any{"name": "evil\nname", "in": "query"},
						map[string]any{"name": "mystery", "in": "formData"},
					},
				},
			},
			"not-a-path": map[string]any{"get": map[string]any{}},
			"/bad\npath": map[string]any{"get": map[string]any{}},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return raw
}

func TestAPISurfaceExtractsBoundedDeclaredContractWithoutExamplesOrOtherMetadata(t *testing.T) {
	var requests atomic.Int32
	var unsafe atomic.Bool
	fixture := apiSurfaceFixtureJSON()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			unsafe.Store(true)
		}
		if r.URL.Path == "/openapi.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fixture)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res, err := runAPISurface(context.Background(), Scope{}, srv.URL+"/some/page?token=do-not-echo#fragment", 5)
	if err != nil {
		t.Fatal(err)
	}
	if unsafe.Load() {
		t.Fatal("api_surface 只能对同源固定候选路径发送不带 Cookie 或 Authorization 的匿名 GET")
	}
	if requests.Load() != int32(len(apiSurfaceCandidates)) || res.RequestCount != len(apiSurfaceCandidates) {
		t.Fatalf("应逐个探测九个固定候选并在找不到更多规范时结束: requests=%d res=%+v", requests.Load(), res)
	}
	if res.Target != srv.URL || res.MaxDocuments != 3 || res.MaxEndpointsPerDoc != 120 || res.MaxParametersPerMethod != 16 {
		t.Fatalf("目标源或资源上限不符: %+v", res)
	}
	if len(res.Documents) != 1 {
		t.Fatalf("应只接受一份规范: %+v", res.Documents)
	}
	doc := res.Documents[0]
	if doc.Source != "/openapi.json" || doc.Title != "Demo API" || doc.APIVersion != "1.2.3" || doc.SpecVersion != "3.0.3" {
		t.Fatalf("规范元数据不符: %+v", doc)
	}
	rawEndpoints, _ := json.Marshal(doc.Endpoints)
	wantEndpoints := `[{"path":"/orders","method":"POST","parameters":[{"name":"X-Request-ID","in":"header"},{"name":"limit","in":"query"}]},{"path":"/users/{id}","method":"GET","parameters":[{"name":"trace","in":"header"},{"name":"id","in":"path"},{"name":"expand","in":"query"},{"name":"include","in":"query"}]},{"path":"/users/{id}","method":"POST","parameters":[{"name":"requestBody","in":"body"},{"name":"trace","in":"header"},{"name":"id","in":"path"},{"name":"dry_run","in":"query"}]}]`
	if string(rawEndpoints) != wantEndpoints {
		t.Fatalf("路由、方法、参数名及位置提取不符:\n got %s\nwant %s", rawEndpoints, wantEndpoints)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"TOP-SECRET-DESCRIPTION", "TOP-SECRET-EXTENSION", "TOP-SECRET-SCHEMA", "TOP-SECRET-SERVER",
		"TOP-SECRET-OPERATION", "TOP-SECRET-EXAMPLE", "TOP-SECRET-BODY", "TOP-SECRET-METHOD",
		"do-not-echo", "token=", "fragment", "internal.invalid", "x-secret", "example", "description",
	} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("结果不应包含原始查询或未提取的规范字段 %q: %s", secret, raw)
		}
	}
}

func TestAPISurfaceRejectsNonSpecsUnsupportedVersionsErrorsAndTruncatedBodies(t *testing.T) {
	var requests atomic.Int32
	validZero := []byte(`{"swagger":"2.0","info":{"title":"Zero Paths"},"paths":{}}`)
	hugeValid := strings.Repeat(" ", 600<<10) + string(apiSurfaceFixtureJSON())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/openapi.json":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(apiSurfaceFixtureJSON())
		case "/swagger.json":
			_, _ = io.WriteString(w, "<html><body>"+string(apiSurfaceFixtureJSON())+"</body></html>")
		case "/api-docs":
			_, _ = io.WriteString(w, `{"paths":{}}`)
		case "/v3/api-docs":
			_, _ = io.WriteString(w, `{"openapi":"4.0.0","paths":{}}`)
		case "/v2/api-docs":
			_, _ = io.WriteString(w, `{"swagger":"3.0","paths":{}}`)
		case "/swagger/v1/swagger.json":
			_, _ = io.WriteString(w, hugeValid)
		case "/openapi/v1.json":
			_, _ = io.WriteString(w, `{"openapi":"3.0.0","paths":[]}`)
		case "/api/openapi.json":
			_, _ = w.Write(validZero)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := runAPISurface(context.Background(), Scope{}, srv.URL, 5)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 9 || res.RequestCount != 9 || len(res.Documents) != 1 {
		t.Fatalf("应拒绝错误页、非规范、未知版本、错误结构和截断文档: requests=%d res=%+v", requests.Load(), res)
	}
	doc := res.Documents[0]
	if doc.Source != "/api/openapi.json" || doc.SpecVersion != "2.0" || doc.Title != "Zero Paths" || len(doc.Endpoints) != 0 {
		t.Fatalf("只应接受未截断的 Swagger 2.0 空路径规范: %+v", doc)
	}
	raw, _ := json.Marshal(res)
	for _, forbidden := range []string{"TOP-SECRET-", "Demo API", "<html>", "ServiceUnavailable"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("不应回显被拒绝候选的正文或秘密 %q: %s", forbidden, raw)
		}
	}
}

func TestAPISurfaceStopsAtThreeDocumentsAndCapsExtractedContract(t *testing.T) {
	// 解析器本身也必须限制单文档端点与每操作参数数量，不能仅依赖服务器返回小文档。
	paths := map[string]any{}
	for i := 0; i < apiSurfaceMaxEndpoints+30; i++ {
		parameters := make([]any, 0, apiSurfaceMaxParameters+10)
		if i == 0 {
			for j := 0; j < apiSurfaceMaxParameters+10; j++ {
				parameters = append(parameters, map[string]any{"name": fmt.Sprintf("q%02d", j), "in": "query"})
			}
		}
		paths[fmt.Sprintf("/p%03d", i)] = map[string]any{
			"get": map[string]any{"parameters": parameters},
		}
	}
	body, err := json.Marshal(map[string]any{
		"openapi": "3.1.0", "info": map[string]any{"title": strings.Repeat("T", 150)}, "paths": paths,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc, ok := parseAPISurfaceDocument(body)
	if !ok || doc.SpecVersion != "3.1.0" || len(doc.Endpoints) != apiSurfaceMaxEndpoints {
		t.Fatalf("应接受 OpenAPI 3.x 且端点最多 %d: ok=%v doc=%+v", apiSurfaceMaxEndpoints, ok, doc)
	}
	if len([]rune(doc.Title)) != 128 {
		t.Fatalf("标题应限制为 128 个字符，得到 %d", len([]rune(doc.Title)))
	}
	if len(doc.Endpoints[0].Parameters) != apiSurfaceMaxParameters {
		t.Fatalf("每个操作最多保留 %d 个参数: %+v", apiSurfaceMaxParameters, doc.Endpoints[0].Parameters)
	}
	for i, p := range doc.Endpoints[0].Parameters {
		if p.Name != fmt.Sprintf("q%02d", i) || p.In != "query" {
			t.Fatalf("参数应稳定截断，第 %d 项为 %+v", i, p)
		}
	}

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, `{"openapi":"3.0.1","paths":{}}`)
	}))
	defer server.Close()
	res, err := runAPISurface(context.Background(), Scope{}, server.URL, 5)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 3 || res.RequestCount != 3 || len(res.Documents) != 3 {
		t.Fatalf("达到三份有效规范后应停止继续探测: requests=%d res=%+v", requests.Load(), res)
	}
	for i, d := range res.Documents {
		if d.Source != apiSurfaceCandidates[i] {
			t.Fatalf("文档来源顺序不符: %+v", res.Documents)
		}
	}
}

func TestAPISurfaceRejectsInvalidInputAndRunsThroughRegisteredToolAdapter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		target  string
		timeout int
	}{
		{"ftp scheme", "ftp://example.test/", 5},
		{"userinfo", "http://user:pass@example.test/", 5},
		{"missing host", "https:///path", 5},
		{"too long", "https://example.test/" + strings.Repeat("a", 2100), 5},
		{"timeout zero", "https://example.test/", 0},
		{"timeout high", "https://example.test/", paramProbeMaxTimeout + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runAPISurface(context.Background(), Scope{}, tc.target, tc.timeout); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应拒绝非法输入，得到 %v", err)
			}
		})
	}

	fixture := apiSurfaceFixtureJSON()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi.json" {
			_, _ = w.Write(fixture)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("api_surface")
	if !ok {
		t.Fatal("api_surface 未注册")
	}
	if _, err := ValidateArgs(def, map[string]any{"target": "https://example.com/", "timeout_sec": 5}); err != nil {
		t.Fatalf("合法 API 规范发现参数应通过 Schema: %v", err)
	}
	for _, args := range []map[string]any{
		{"target": "https://example.com/", "timeout_sec": 0},
		{"target": "https://example.com/", "timeout_sec": paramProbeMaxTimeout + 1},
	} {
		if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("非法参数应被 Schema 拒绝 %v: %v", args, err)
		}
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "api-surface-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "api_surface",
		Args:         map[string]any{"target": srv.URL, "timeout_sec": 5},
		EvidenceRefs: []string{"api-surface-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered api_surface execution failed: %v %+v", err, res)
	}
	for _, expected := range []string{
		`"target":"` + srv.URL + `"`,
		`"documents":[{"source":"/openapi.json","title":"Demo API","api_version":"1.2.3","spec_version":"3.0.3"`,
		`"path":"/orders","method":"POST"`,
		`"path":"/users/{id}","method":"GET"`,
		`"name":"requestBody","in":"body"`,
		`"name":"expand","in":"query"`,
	} {
		if !strings.Contains(res.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, res.RawOutput)
		}
	}
	for _, secret := range []string{"do-not-echo", "token=", "TOP-SECRET-", "example", "description", "internal.invalid"} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询、示例或其他未提取字段 %q: %s", secret, res.RawOutput)
		}
	}
}
