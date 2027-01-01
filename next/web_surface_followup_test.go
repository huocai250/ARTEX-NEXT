package next

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestWebSurfaceFollowUpsOnlyRouteStaticInputAndAPICandidates(t *testing.T) {
	empty := buildWebSurfaceFollowUps(nil)
	if empty != nil {
		t.Fatalf("nil 结果不应产生建议: %+v", empty)
	}
	staticOnly := buildWebSurfaceFollowUps(&webSurfaceResult{
		Endpoints: []webSurfaceEndpoint{{Path: "/assets/app.js", Sources: []string{"/"}}},
		Forms:     []webSurfaceForm{{Action: "/search", Method: "get", Source: "form"}},
	})
	if len(staticOnly) != 0 {
		t.Fatalf("纯静态资源和无命名输入的表单不应被当成参数/API 验证目标: %+v", staticOnly)
	}

	res := &webSurfaceResult{
		Endpoints: []webSurfaceEndpoint{
			{Path: "/orders", QueryParams: []string{"next", "state"}, Methods: []string{"GET"}},
			{Path: "/api/users", QueryParams: []string{"page"}, Methods: []string{"GET", "POST"}},
			{Path: "/checkout", FormParams: []string{"coupon"}},
		},
		Forms: []webSurfaceForm{{Action: "/login", Method: "post", Fields: []string{"username", "password"}}},
	}
	actions := buildWebSurfaceFollowUps(res)
	if len(actions) != 2 {
		t.Fatalf("应分别生成参数验证与 API 规范探测建议: %+v", actions)
	}
	param, api := actions[0], actions[1]
	if param.SkillID != "parameter_discovery" || param.Priority != "medium" {
		t.Fatalf("参数候选路由错误: %+v", param)
	}
	if want := []string{"http_probe", "param_probe", "http_replay"}; !reflect.DeepEqual(param.SuggestedTools, want) {
		t.Fatalf("参数验证工具顺序 = %v, want %v", param.SuggestedTools, want)
	}
	if !strings.Contains(param.Reason, "2 个带查询参数") || !strings.Contains(param.Reason, "共 3 个参数名") || !strings.Contains(param.Reason, "3 个命名表单") {
		t.Fatalf("参数建议应只汇总静态候选数量: %s", param.Reason)
	}
	if strings.Contains(param.Reason, "next") || strings.Contains(param.Reason, "/orders") {
		t.Fatalf("建议不应复述原始参数名或候选路径: %s", param.Reason)
	}
	if !strings.Contains(param.Boundary, "不代表候选路由存在") || !strings.Contains(param.Boundary, "不是漏洞结论") {
		t.Fatalf("参数建议必须保留静态线索与已验证漏洞之间的边界: %s", param.Boundary)
	}
	if api.SkillID != "api_discovery" || api.Priority != "low" {
		t.Fatalf("疑似 API 路由错误: %+v", api)
	}
	if want := []string{"api_surface", "http_replay"}; !reflect.DeepEqual(api.SuggestedTools, want) {
		t.Fatalf("API 验证工具 = %v, want %v", api.SuggestedTools, want)
	}
	if !strings.Contains(api.Reason, "1 个疑似 API") || !strings.Contains(api.Reason, "只读探测") || !strings.Contains(api.Boundary, "不能证明其中接口已实现") {
		t.Fatalf("API 建议不得把规范入口或静态路径当成已存在接口: %+v", api)
	}

	formOnly := buildWebSurfaceFollowUps(&webSurfaceResult{
		Forms: []webSurfaceForm{{Action: "/login", Method: "post", Fields: []string{"username", "password"}}},
	})
	if len(formOnly) != 1 || formOnly[0].SkillID != "parameter_discovery" || formOnly[0].Priority != "low" {
		t.Fatalf("仅表单输入应只给出低优先级参数验证建议: %+v", formOnly)
	}
	if want := []string{"http_probe", "http_replay"}; !reflect.DeepEqual(formOnly[0].SuggestedTools, want) {
		t.Fatalf("表单输入不应直接建议 GET 专用的 param_probe: %v", formOnly[0].SuggestedTools)
	}
}

func TestWebSurfaceAttachesNextActionsFromRealPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><body>
			<form action="/search" method="get"><input name="q"><button>搜索</button></form>
			<script>const endpoint = "/api/orders?status=open";</script>
			</body></html>`))
	}))
	defer srv.Close()
	res, err := runWebSurface(t.Context(), Scope{Hosts: []string{"127.0.0.1"}}, srv.URL, 4, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NextActions) != 2 {
		t.Fatalf("真实静态页面应附带参数与疑似 API 两类验证建议: %+v", res.NextActions)
	}
	if res.NextActions[0].SkillID != "parameter_discovery" || res.NextActions[1].SkillID != "api_discovery" {
		t.Fatalf("建议顺序或技能错误: %+v", res.NextActions)
	}
	// 静态提取仅产生建议；runWebSurface 自身仍只请求了首页。
	if len(res.Forms) == 0 || len(res.Endpoints) == 0 {
		t.Fatalf("前置静态提取结果不能丢失: forms=%v endpoints=%v", res.Forms, res.Endpoints)
	}
}

func TestWebSurfaceNextActionsSurviveClosedLoopFeedbackTruncation(t *testing.T) {
	res := &webSurfaceResult{Target: "https://example.test/"}
	res.Endpoints = []webSurfaceEndpoint{{Path: "/api/orders", QueryParams: []string{"status"}, Methods: []string{"GET"}}}
	res.NextActions = buildWebSurfaceFollowUps(res)
	// 模拟大量静态候选导致结果远超共享提示的反馈上限。
	for i := 0; i < 160; i++ {
		res.Endpoints = append(res.Endpoints, webSurfaceEndpoint{
			Path: "/assets/" + strings.Repeat("catalog-", 6) + string(rune('a'+i%26)), QueryParams: []string{"page", "sort"},
			Sources: []string{strings.Repeat("inline_script[0] ", 4)},
		})
	}
	feedback := toolOutputFeedback(ToolResult{ParsedOutput: res})
	if len([]rune(feedback)) > maxToolFeedbackChars+80 || !strings.Contains(feedback, "output truncated at") {
		t.Fatalf("测试夹具应实际触发有界反馈截断: chars=%d", len([]rune(feedback)))
	}
	if !strings.Contains(feedback, `"next_actions":[{"skill_id":"parameter_discovery"`) || !strings.Contains(feedback, `"skill_id":"api_discovery"`) {
		t.Fatalf("大体积静态候选截断后仍必须保留两类可执行路由: %s", feedback)
	}
}
