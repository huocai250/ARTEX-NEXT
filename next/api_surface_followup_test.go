package next

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestAPISurfaceFollowUpsRespectDeclarationAndMethodBoundaries(t *testing.T) {
	if got := buildAPISurfaceFollowUps(nil); got != nil {
		t.Fatalf("nil 结果不应生成建议: %+v", got)
	}
	empty := buildAPISurfaceFollowUps(&apiSurfaceResult{Documents: []apiSurfaceDocument{{Source: "/openapi.json", SpecVersion: "3.1.0"}}})
	if empty != nil {
		t.Fatalf("没有声明操作的规范不应生成接口验证建议: %+v", empty)
	}

	res := &apiSurfaceResult{Documents: []apiSurfaceDocument{{Source: "/openapi.json", SpecVersion: "3.1.0", Endpoints: []apiSurfaceEndpoint{
		{Path: "/orders", Method: "GET", Parameters: []apiSurfaceParameter{{Name: "status", In: "query"}, {Name: "id", In: "path"}}},
		{Path: "/orders", Method: "POST", Parameters: []apiSurfaceParameter{{Name: "body", In: "cookie"}}},
	}}}}
	actions := buildAPISurfaceFollowUps(res)
	if len(actions) != 1 {
		t.Fatalf("应生成一条 API 声明验证建议: %+v", actions)
	}
	action := actions[0]
	if action.SkillID != "api_discovery" || action.Priority != "low" {
		t.Fatalf("API 声明建议的路由错误: %+v", action)
	}
	if want := []string{"http_probe", "param_probe", "http_replay"}; !reflect.DeepEqual(action.SuggestedTools, want) {
		t.Fatalf("工具顺序 = %v, want %v", action.SuggestedTools, want)
	}
	if !strings.Contains(action.Reason, "1 份公开规范") || !strings.Contains(action.Reason, "2 个声明操作") || !strings.Contains(action.Reason, "2 个带声明参数") || !strings.Contains(action.Reason, "1 个为 GET、1 个 GET 声明了查询参数") {
		t.Fatalf("建议应只汇总声明数量，实际: %s", action.Reason)
	}
	if strings.Contains(action.Reason, "/orders") || strings.Contains(action.Reason, "status") || strings.Contains(action.Reason, "cookie") {
		t.Fatalf("建议不得复述路径或参数名: %+v", action)
	}
	if !strings.Contains(action.Boundary, "不保证列出的路径当前已部署") || !strings.Contains(action.Boundary, "不自动调用状态变更操作") {
		t.Fatalf("必须保留声明与真实接口、自动调用之间的边界: %s", action.Boundary)
	}

	postOnly := buildAPISurfaceFollowUps(&apiSurfaceResult{Documents: []apiSurfaceDocument{{Endpoints: []apiSurfaceEndpoint{
		{Path: "/jobs", Method: "POST", Parameters: []apiSurfaceParameter{{Name: "token", In: "query"}}},
	}}}})
	if len(postOnly) != 1 || !reflect.DeepEqual(postOnly[0].SuggestedTools, []string{"http_replay"}) {
		t.Fatalf("非 GET 或状态变更声明不应建议 param_probe/http_probe 自动探测: %+v", postOnly)
	}
	getWithoutQuery := buildAPISurfaceFollowUps(&apiSurfaceResult{Documents: []apiSurfaceDocument{{Endpoints: []apiSurfaceEndpoint{
		{Path: "/users/{id}", Method: "GET", Parameters: []apiSurfaceParameter{{Name: "id", In: "path"}}},
	}}}})
	if len(getWithoutQuery) != 1 || !reflect.DeepEqual(getWithoutQuery[0].SuggestedTools, []string{"http_probe", "http_replay"}) {
		t.Fatalf("仅路径参数的 GET 声明不应建议 param_probe: %+v", getWithoutQuery)
	}
}

func TestAPISurfaceRunAttachesNextActionsFromPublicFixture(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/openapi.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"openapi":"3.0.3","info":{"title":"fixture","version":"1.0"},"paths":{"/items":{"get":{"parameters":[{"name":"q","in":"query"}]}}}}`))
	}))
	defer srv.Close()
	res, err := runAPISurface(t.Context(), Scope{Hosts: []string{"127.0.0.1"}}, srv.URL, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Documents) != 1 || len(res.NextActions) != 1 {
		t.Fatalf("真实规范提取后应附带一条有边界的验证建议: docs=%d actions=%+v", len(res.Documents), res.NextActions)
	}
	if res.NextActions[0].SkillID != "api_discovery" || !reflect.DeepEqual(res.NextActions[0].SuggestedTools, []string{"http_probe", "param_probe", "http_replay"}) {
		t.Fatalf("公开规范建议路由错误: %+v", res.NextActions[0])
	}
}

func TestAPISurfaceNextActionsSurviveClosedLoopFeedbackTruncation(t *testing.T) {
	res := &apiSurfaceResult{Target: "https://example.test"}
	res.Documents = []apiSurfaceDocument{{Source: "/openapi.json", SpecVersion: "3.0.3", Endpoints: []apiSurfaceEndpoint{
		{Path: "/items", Method: "GET", Parameters: []apiSurfaceParameter{{Name: "q", In: "query"}}},
	}}}
	res.NextActions = buildAPISurfaceFollowUps(res)
	// 大量已声明操作会让完整 JSON 超过 8KiB；建议仍必须被下一轮规划看见。
	for i := 0; i < 160; i++ {
		res.Documents[0].Endpoints = append(res.Documents[0].Endpoints, apiSurfaceEndpoint{
			Path: "/resources/" + strings.Repeat("catalog-", 6) + string(rune('a'+i%26)), Method: "GET",
			Parameters: []apiSurfaceParameter{{Name: strings.Repeat("filter", 5), In: "query"}},
		})
	}
	feedback := toolOutputFeedback(ToolResult{ParsedOutput: res})
	if len([]rune(feedback)) > maxToolFeedbackChars+80 || !strings.Contains(feedback, "output truncated at") {
		t.Fatalf("测试夹具应实际触发有界反馈截断: chars=%d", len([]rune(feedback)))
	}
	if !strings.Contains(feedback, `"next_actions":[{"skill_id":"api_discovery"`) {
		t.Fatalf("大体积规范提取截断后仍必须保留验证路由: %s", feedback)
	}
}
