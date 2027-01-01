package next

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type catalogCaptureClient struct {
	requests []Request
}

func (c *catalogCaptureClient) Complete(_ context.Context, req Request) (Response, error) {
	c.requests = append(c.requests, req)
	if req.Purpose == string(AgentAdvisor) {
		return Response{Text: `{"recommendations":[]}`}, nil
	}
	if req.Purpose == string(AgentFollowup) {
		return Response{Text: `{"tasks":[{"plan":{"action":"inspect","tool":"webshell_session","parameters":{"action":"ping"}}}]}`}, nil
	}
	return Response{Text: `{}`}, nil
}

func catalogSeenByPlanner(t *testing.T, req Request) []ToolCatalogEntry {
	t.Helper()
	if len(req.Messages) < 2 {
		t.Fatalf("LLM 请求缺少提示词或用户输入: %#v", req.Messages)
	}
	var payload struct {
		Tools []ToolCatalogEntry `json:"tools"`
	}
	if err := json.Unmarshal([]byte(req.Messages[len(req.Messages)-1].Content), &payload); err != nil {
		t.Fatalf("LLM 用户输入不是含目录的 JSON: %v", err)
	}
	if !strings.Contains(req.Messages[0].Content, "真实工具及参数 Schema") || !strings.Contains(req.Messages[0].Content, "不能臆造参数") {
		t.Fatalf("规划提示词未要求遵循真实参数 Schema: %s", req.Messages[0].Content)
	}
	return payload.Tools
}

func TestPlannerReceivesExecutableToolSchemas(t *testing.T) {
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	client := &catalogCaptureClient{}
	advisor := &Advisor{LLM: client, Tools: sys.Registry}
	if _, err := advisor.llmAdvise(context.Background(), testTask(), AdvisorInput{Objective: "验证授权目标"}); err != nil {
		t.Fatalf("参谋规划失败: %v", err)
	}
	if len(client.requests) != 1 {
		t.Fatalf("应捕获一次参谋请求，实际 %d", len(client.requests))
	}
	advisorTools := catalogSeenByPlanner(t, client.requests[0])
	registryTools := sys.Registry.List()
	if len(advisorTools) != len(registryTools) || len(advisorTools) < 14 {
		t.Fatalf("参谋工具目录应覆盖全部 %d 个可运行工具，实际 %d", len(registryTools), len(advisorTools))
	}
	foundDeploy := false
	for _, entry := range advisorTools {
		if entry.Name != "webshell_deploy" {
			continue
		}
		foundDeploy = true
		params := map[string]ParamSpec{}
		for _, p := range entry.Parameters {
			params[p.Name] = p
		}
		artifact, ok := params["artifact_id"]
		if !ok || !artifact.Required || artifact.Pattern != `^[0-9a-f]{32}$` {
			t.Fatalf("投放工具未向模型暴露 artifact_id 约束: %#v", artifact)
		}
		method, ok := params["upload_method"]
		if !ok || method.Default != "put" || len(method.Enum) != 2 || method.Enum[0] != "put" || method.Enum[1] != "post" {
			t.Fatalf("投放工具未向模型暴露上传方法枚举: %#v", method)
		}
		if params["target"].Required != true || params["timeout_sec"].Max == nil || *params["timeout_sec"].Max != 300 {
			t.Fatalf("投放工具目标/超时 Schema 异常: %#v", entry.Parameters)
		}
	}
	if !foundDeploy {
		t.Fatal("参谋工具目录缺少 webshell_deploy")
	}

	followup := &Followup{LLM: client, Tools: sys.Registry}
	if _, err := followup.llmFollowup(context.Background(), testTask(), FollowupInput{Objective: "继续验证"}); err != nil {
		t.Fatalf("续跳规划失败: %v", err)
	}
	if len(client.requests) != 2 {
		t.Fatalf("应捕获参谋与续跳各一次请求，实际 %d", len(client.requests))
	}
	followupTools := catalogSeenByPlanner(t, client.requests[1])
	if len(followupTools) != len(registryTools) {
		t.Fatalf("续跳工具目录应覆盖全部工具，实际 %d/%d", len(followupTools), len(registryTools))
	}
	foundSession := false
	for _, entry := range followupTools {
		if entry.Name == "webshell_session" {
			var artifact, challenge *ParamSpec
			for _, p := range entry.Parameters {
				param := p
				switch p.Name {
				case "artifact_id":
					artifact = &param
				case "challenge":
					challenge = &param
				}
			}
			foundSession = artifact != nil && !artifact.Required && artifact.Pattern == `^[0-9a-f]{32}$` &&
				challenge != nil && challenge.Pattern == `^[A-Za-z0-9._~-]{16,128}$`
		}
	}
	if !foundSession {
		t.Fatal("续跳目录中 webshell_session 缺少可选 artifact_id 或控制验证 challenge Schema")
	}
	foundGenerate := false
	for _, entry := range followupTools {
		if entry.Name != "webshell_generate" {
			continue
		}
		for _, p := range entry.Parameters {
			if p.Name == "access_token" && !p.Required && p.Pattern == `^[A-Za-z0-9._~-]{16,128}$` {
				foundGenerate = strings.Contains(entry.Description, "runtime_hints") && strings.Contains(entry.Description, "不回显原始 hints")
			}
			if p.Name == "runtime_hints" && p.MaxLen != webShellRuntimeHintsMaxBytes {
				t.Fatalf("runtime_hints 大小限制未暴露给模型: %#v", p)
			}
			if p.Name == "language" && p.Default != "auto" {
				t.Fatalf("WebShell 语言应默认自动适配: %#v", p)
			}
		}
	}
	if !foundGenerate {
		t.Fatal("续跳目录中 webshell_generate 应允许省略 access_token")
	}
	for label, req := range map[string]Request{"参谋": client.requests[0], "续跳": client.requests[1]} {
		guidance := req.Messages[0].Content
		if !strings.Contains(guidance, "可省略 access_token") || !strings.Contains(guidance, "由服务端生成短期随机凭证") ||
			!strings.Contains(guidance, "artifact_id") || !strings.Contains(guidance, "remote_session") ||
			!strings.Contains(guidance, "绝不在计划中回写 access_token") || !strings.Contains(guidance, "runtime_hints") ||
			!strings.Contains(guidance, "未知线索的 PHP 回退不算适配确认") {
			t.Fatalf("%s 提示词未说明自动凭证引用规则: %s", label, guidance)
		}
	}
}

func TestToolCatalogDoesNotExposeCallbacksAndCopiesSchema(t *testing.T) {
	registry := NewToolRegistry()
	param := ParamSpec{Name: "target", Type: ParamTarget, Required: true, Enum: []string{"a", "b"}}
	if err := registry.Register(ToolSpec{
		Name: "fixture_tool", Description: "fixture", Risk: RiskLow, Parameters: []ParamSpec{param},
		Run: func(context.Context, map[string]any) (any, error) { return "ok", nil },
	}); err != nil {
		t.Fatal(err)
	}
	catalog := toolCatalogForPlanner(registry)
	if len(catalog) != 1 || catalog[0].Name != "fixture_tool" || len(catalog[0].Parameters) != 1 {
		t.Fatalf("目录生成异常: %#v", catalog)
	}
	catalog[0].Parameters[0].Enum[0] = "mutated"
	catalog[0].Parameters[0].Required = false
	if original := registry.List()[0].Parameters[0]; original.Required != true || original.Enum[0] != "a" {
		t.Fatalf("目录必须深拷贝可变 Schema: %#v", original)
	}
	raw, _ := json.Marshal(catalog)
	if strings.Contains(string(raw), `"Run"`) || strings.Contains(string(raw), `"Targets"`) {
		t.Fatalf("目录不应序列化进程内回调: %s", raw)
	}
	if got := toolCatalogForPlanner(nil); got != nil {
		t.Fatalf("空注册表应返回空目录: %#v", got)
	}
}
