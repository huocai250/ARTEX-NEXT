// 第三轮修复回归测试（H1/H2 + 中1-中6 + 低7/低8）。
// 作者：火柴(huocai250)，AGPL-3.0。全部本地 mock/loopback，不发外网请求。
package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// H1+低7: llm/test 纳入 admin，viewer 不可读 LLM 配置。
func TestLLMTestAdminAndViewerConfig(t *testing.T) {
	if got := requiredRole("POST", "/api/next/llm/test"); got != RoleAdmin {
		t.Fatalf("llm/test 最低角色应 admin，得 %s", got)
	}
	if got := requiredRole("GET", "/api/next/llm/config"); got != RoleOperator {
		t.Fatalf("GET llm/config 最低角色应 operator（viewer 不可读），得 %s", got)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"pong"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer upstream.Close()
	cfg := LLMConfig{
		Providers:    []ProviderEntry{{Name: "local", Kind: "openai", BaseURL: upstream.URL, APIKeyEnv: "ARTEX_TEST_KEY", Enabled: true}},
		Models:       []ModelEntry{{ID: "m1", Provider: "local", UpstreamModel: "m1", Enabled: true}},
		DefaultModel: "m1",
	}
	stack, err := BuildLLMStack(cfg, NewUsageTracker(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	api := &LLMAdminAPI{Stack: stack, Store: &MemoryLLMConfigStore{}, Usage: NewUsageTracker()}
	inner := http.NewServeMux()
	api.Register(inner)
	for _, tc := range []struct {
		role   APIRole
		method string
		path   string
		body   string
		want   int
	}{
		{RoleViewer, "GET", "/api/next/llm/config", "", 403},
		{RoleOperator, "GET", "/api/next/llm/config", "", 200},
		{RoleOperator, "POST", "/api/next/llm/test", `{"provider":"local","model":"m1"}`, 403},
		{RoleViewer, "POST", "/api/next/llm/test", `{"provider":"local","model":"m1"}`, 403},
		{RoleAdmin, "POST", "/api/next/llm/test", `{"provider":"local","model":"m1"}`, 200},
	} {
		role := tc.role
		h := APIMiddleware(inner, nil, func(*http.Request) APIRole { return role })
		code, out := call(t, h, tc.method, tc.path, tc.body, nil)
		if code != tc.want {
			t.Fatalf("%s %s %s 应 %d 得 %d %v", role, tc.method, tc.path, tc.want, code, out)
		}
	}
}

// H1: 临时 config 密钥引用白名单 + origin 绑定，防密钥外送 SSRF。
func TestTempConfigSecretWhitelist(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"pong"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer upstream.Close()
	t.Setenv("ARTEX_TEST_KEY", "sk-test-secret-value")
	cfg := LLMConfig{
		Providers:    []ProviderEntry{{Name: "local", Kind: "openai", BaseURL: upstream.URL, APIKeyEnv: "ARTEX_TEST_KEY", Enabled: true}},
		Models:       []ModelEntry{{ID: "m1", Provider: "local", UpstreamModel: "m1", Enabled: true}},
		DefaultModel: "m1",
	}
	stack, err := BuildLLMStack(cfg, NewUsageTracker(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	api := &LLMAdminAPI{Stack: stack, Store: &MemoryLLMConfigStore{}, Usage: NewUsageTracker()}
	h := api.Handler()
	temp := func(base, keyEnv string, headers string) string {
		return fmt.Sprintf(`{"config":{"providers":[{"name":"tmp","kind":"openai","base_url":%q,"api_key_env":%q,"custom_headers":%s,"enabled":true}],"models":[{"id":"m1","provider":"tmp","upstream_model":"m1","enabled":true}],"default_model":"m1"}}`,
			base, keyEnv, headers)
	}
	// 白名单外变量名：拒。
	if code, out := call(t, h, "POST", "/api/next/llm/test",
		temp(upstream.URL, "AWS_SECRET_ACCESS_KEY", `{}`), nil); code != 400 {
		t.Fatalf("白名单外 api_key_env 应 400，得 %d %v", code, out)
	}
	// 白名单内变量名但发往任意 URL：拒（密钥外送）。
	if code, out := call(t, h, "POST", "/api/next/llm/test",
		temp("https://evil.example.com/v1", "ARTEX_TEST_KEY", `{}`), nil); code != 400 {
		t.Fatalf("白名单 Key 发往异 origin 应 400，得 %d %v", code, out)
	}
	// env: 头引用白名单外变量：拒。
	if code, out := call(t, h, "POST", "/api/next/llm/test",
		temp(upstream.URL, "", `{"X-Api-Key":"env:OTHER_SECRET"}`), nil); code != 400 {
		t.Fatalf("白名单外 env: 头应 400，得 %d %v", code, out)
	}
	// 同 origin + 白名单 Key：放行测试。
	if code, out := call(t, h, "POST", "/api/next/llm/test",
		temp(upstream.URL, "ARTEX_TEST_KEY", `{}`), nil); code != 200 {
		t.Fatalf("同 origin 白名单 Key 应 200，得 %d %v", code, out)
	}
	// 无密钥临时配置（本地网关）：放行，不额外限制。
	if code, out := call(t, h, "POST", "/api/next/llm/test",
		temp(upstream.URL, "", `{}`), nil); code != 200 {
		t.Fatalf("无密钥临时配置应 200，得 %d %v", code, out)
	}
}

// H2: 变量/命令替换出现即拒（不论合规目标）；解释器/脚本按网络能力；
// WebFetch 同门。合规字面量命令不误拒。
func TestLegacyGateSubstitutionAndInterpreters(t *testing.T) {
	ctx := context.Background()
	g := &LegacyGate{Scope: Scope{Domains: []string{"example.com"}}}
	denied := []string{
		"curl https://api.example.com/$(id)",      // 合规目标+命令替换
		"curl $URL https://api.example.com/",      // 变量+合规目标
		"curl https://api.example.com/${PATH}",    // ${} 替换
		"curl https://api.example.com/%SECRET%",   // Windows 变量
		"python3 -c 'import socket'",              // 网络相关解释器无管控
		"sudo python3 exploit.py api.example.com", // wrapper+解释器带目标
		"./scan.sh api.example.com",               // 脚本带网络目标
		"curl https://api.example.com/ | python3", // 管道进解释器
		"powershell -enc aQBmAA==",                // PowerShell
	}
	for _, cmd := range denied {
		if err := g.Check(ctx, "bash", cmd); err == nil {
			t.Fatalf("应拒绝: %s", cmd)
		}
	}
	allowed := []string{
		"echo $HOME",       // H4 纯本地变量放行
		"ls $HOME",         // H4 纯本地变量放行
		"echo `id`",        // H4 纯本地命令替换放行
		"diff <(ls) <(ls)", // H4 纯本地进程替换放行
		"bash -c 'curl https://api.example.com/'", // H4 shell 包裹字面合规命令
		"find . -exec id \\;",                     // H4 本地 find -exec
		"python3 local_report.py",                 // H4 本地 python 脚本
		"grep example.com access.log",             // H4 域名串只是文本
		"curl https://api.example.com/v1",         // 合规字面量
		"/usr/bin/curl https://api.example.com/v1",
		"grep '$100' notes.txt", // 单引号字面量不展开
		"echo python",           // 非命令位
		"ls -la",
		"git status",
		"timeout 5 curl https://api.example.com/", // wrapper+合规网络工具
		"sudo ls -la",
	}
	for _, cmd := range allowed {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("应放行: %s (%v)", cmd, err)
		}
	}
	// 管控在位：解释器可运行，但目标仍查 Scope。
	contained := &LegacyGate{
		Scope:     Scope{Domains: []string{"example.com"}},
		Contained: func() bool { return true },
	}
	if err := contained.Check(ctx, "bash", "python3 scan.py https://api.example.com/"); err != nil {
		t.Fatalf("管控在位+范围内目标应放行: %v", err)
	}
	if err := contained.Check(ctx, "bash", "python3 scan.py https://evil.example.org/"); err == nil {
		t.Fatal("管控在位但目标越界应拒绝")
	}
	// WebFetch 同门：越界拒、范围内放行、Scope 空拒。
	if err := g.Check(ctx, "webfetch", "GET https://evil.example.org/"); err == nil {
		t.Fatal("WebFetch 越界应拒绝")
	}
	if err := g.Check(ctx, "webfetch", "GET https://api.example.com/page"); err != nil {
		t.Fatalf("WebFetch 范围内应放行: %v", err)
	}
	if err := (&LegacyGate{}).Check(ctx, "webfetch", "GET https://api.example.com/"); err == nil {
		t.Fatal("Scope 空时 WebFetch 应拒绝")
	}
	// 自定义工具代码执行同按网络能力。
	if err := g.Check(ctx, "custom-tool", "mytool print(1)"); err == nil {
		t.Fatal("custom-tool 无管控应拒绝")
	}
	if err := contained.Check(ctx, "custom-tool", "mytool print(1)"); err != nil {
		t.Fatalf("custom-tool 管控在位应放行: %v", err)
	}
}

// 中1: Worker 执行器开关口径与 ExecRunner 真执行。
func TestWorkerExecRunnerGate(t *testing.T) {
	on := func(string) string { return "on" }
	off := func(string) string { return "off" } // 第九轮 M2 默认开
	if !ExecEnabledFromEnv(on) || ExecEnabledFromEnv(off) {
		t.Fatal("ARTEX_NEXT_TOOL_EXEC 开关口径不对")
	}
	out, code, err := ExecRunner{}.Run(context.Background(),
		[]string{"go", "version"})
	if err != nil || code != 0 || !strings.Contains(out, "go") {
		// CI 无 go 在 PATH 时跳过真执行断言（开关口径已验）。
		if _, lookErr := os.Stat(filepath.Join(runtime.GOROOT(), "bin", "go")); lookErr == nil {
			out, code, err = ExecRunner{}.Run(context.Background(),
				[]string{filepath.Join(runtime.GOROOT(), "bin", "go"), "version"})
			if err != nil || code != 0 {
				t.Fatalf("ExecRunner 真执行失败: %v %d %s", err, code, out)
			}
		}
	}
}

// 中2: 任务绑定项目授权强制主体/记录/project_id。
func TestTaskProjectBinding(t *testing.T) {
	tasks := NewTaskManager(nil)
	projects := NewMemoryProjectStore()
	api := &QueryAPI{Tasks: tasks, Projects: projects}
	h := api.Handler()
	// 不带 project_id：自动建项目绑定，任务恒有 project_id 且落库一致。
	code, created := call(t, h, "POST", "/api/next/tasks",
		`{"title":"评估","scope":{"domains":["example.com"],"subject":"测试单位","record":"AUTH-1"}}`, nil)
	if code != 201 || created["project_id"] == "" || created["project_id"] == nil {
		t.Fatalf("自动绑定失败 %d %v", code, created)
	}
	stored, err := tasks.Get(created["id"].(string))
	if err != nil || stored.ProjectID != created["project_id"] {
		t.Fatalf("project_id 未随任务落库: %+v %v", stored, err)
	}
	// 带 project_id + 子集 Scope：放行，项目约束并入。
	proj := &Project{Name: "项目A", Subject: "测试单位", Record: "AUTH-2",
		Scope: Scope{Domains: []string{"example.com"}, ExcludedHosts: []string{"bad.example.com"},
			Subject: "测试单位", Record: "AUTH-2"}}
	if err := projects.SaveProject(context.Background(), proj); err != nil {
		t.Fatal(err)
	}
	code, created = call(t, h, "POST", "/api/next/tasks",
		fmt.Sprintf(`{"title":"子任务","project_id":%q,"scope":{"domains":["api.example.com"]}}`, proj.ID), nil)
	if code != 201 {
		t.Fatalf("子集 Scope 建任务应 201，得 %d %v", code, created)
	}
	stored, _ = tasks.Get(created["id"].(string))
	if stored.Scope.Subject != "测试单位" || stored.Scope.Record != "AUTH-2" ||
		len(stored.Scope.ExcludedHosts) != 1 {
		t.Fatalf("项目约束未并入任务 Scope: %+v", stored.Scope)
	}
	// 超集 Scope / 主体不一致 / 项目不存在：拒绝。
	for name, body := range map[string]string{
		"超集":    fmt.Sprintf(`{"title":"x","project_id":%q,"scope":{"domains":["other.org"]}}`, proj.ID),
		"主体不符":  fmt.Sprintf(`{"title":"x","project_id":%q,"scope":{"domains":["example.com"],"subject":"别家","record":"AUTH-2"}}`, proj.ID),
		"项目不存在": `{"title":"x","project_id":"proj_nope","scope":{"domains":["example.com"],"subject":"测试单位","record":"AUTH-2"}}`,
		"无主体记录": `{"title":"x","scope":{"domains":["example.com"]}}`,
	} {
		if code, out := call(t, h, "POST", "/api/next/tasks", body, nil); code != 400 {
			t.Fatalf("%s 应 400，得 %d %v", name, code, out)
		}
	}
}

// 中3: OS 密钥库（Linux 受保护文件兜底路径）+ keyring: 引用接线。
func TestOSKeyringAndRefs(t *testing.T) {
	if runtime.GOOS == "linux" {
		dir := t.TempDir()
		t.Setenv("PATH", dir) // 隐藏 secret-tool，走受保护文件兜底
		secretFile := filepath.Join(dir, "secrets.json")
		t.Setenv("ARTEX_NEXT_SECRET_FILE", secretFile)
		kr := OSKeyring{}
		ctx := context.Background()
		if _, err := kr.Get(ctx, "deepseek"); !errors.Is(err, ErrSecretNotFound) {
			t.Fatalf("未存密钥应 ErrSecretNotFound，得 %v", err)
		}
		if err := kr.Set(ctx, "deepseek", "sk-os-keyring-value"); err != nil {
			t.Fatal(err)
		}
		got, err := kr.Get(ctx, "deepseek")
		if err != nil || got != "sk-os-keyring-value" {
			t.Fatalf("密钥库往返失败: %q %v", got, err)
		}
		if info, err := os.Stat(secretFile); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("受保护文件权限应 0600: %v %v", info, err)
		}
		v, err := ResolveSecretRef(ctx, "keyring:deepseek", nil)
		if err != nil || v != "sk-os-keyring-value" {
			t.Fatalf("keyring: 引用解析失败: %q %v", v, err)
		}
		if err := kr.Delete(ctx, "deepseek"); err != nil {
			t.Fatal(err)
		}
		if _, err := kr.Get(ctx, "deepseek"); !errors.Is(err, ErrSecretNotFound) {
			t.Fatalf("删除后应不存在，得 %v", err)
		}
	}
	// 配置校验：keyring: 引用合法，明文 Key 仍拒绝。
	cfg := LLMConfig{
		Providers: []ProviderEntry{{Name: "p", Kind: "openai",
			BaseURL: "https://api.example.com/v1", APIKeyEnv: "keyring:deepseek", Enabled: true}},
		Models:       []ModelEntry{{ID: "m", Provider: "p", UpstreamModel: "m", Enabled: true}},
		DefaultModel: "m",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("keyring: api_key_env 应合法: %v", err)
	}
	cfg.Providers[0].APIKeyEnv = "sk-plaintext-key"
	if err := cfg.Validate(); err == nil {
		t.Fatal("明文 Key 应拒绝")
	}
}

// 中4: 流式接 Agent 主链路（AgentClient 真流式 + 首 chunk 前故障转移）。
type streamMockClient struct {
	chunks []StreamChunk
	err    error
}

func (m streamMockClient) Complete(context.Context, Request) (Response, error) {
	return Response{}, m.err
}
func (m streamMockClient) StreamComplete(_ context.Context, _ Request,
	onChunk func(StreamChunk) error) error {
	for _, c := range m.chunks {
		if err := onChunk(c); err != nil {
			return err
		}
	}
	return m.err
}

func TestRouterStreamFailoverAndAgentClient(t *testing.T) {
	reg := NewModelRegistry()
	_ = reg.Register(ModelInfo{ID: "m1", Provider: "p1", UpstreamModel: "m1",
		Capabilities: []string{"chat"}, Enabled: true, Priority: 10})
	_ = reg.Register(ModelInfo{ID: "m2", Provider: "p2", UpstreamModel: "m2",
		Capabilities: []string{"chat"}, Enabled: true, Priority: 1})
	router := NewGatewayRouter(reg, map[string]Client{
		"p1": streamMockClient{err: errors.New("503 unavailable")},
		"p2": streamMockClient{chunks: []StreamChunk{
			{Text: "hel"}, {Text: "lo", Done: true, Usage: &Usage{InputTokens: 3, OutputTokens: 2}},
		}},
	}, NewUsageTracker())
	var got strings.Builder
	resp, err := router.StreamComplete(context.Background(),
		RouteRequest{PreferredModel: "m1", Fallbacks: []string{"m2"}, Strict: true},
		Request{Messages: []Message{{Role: RoleUser, Content: "hi"}}},
		func(c StreamChunk) error { got.WriteString(c.Text); return nil })
	if err != nil || got.String() != "hello" || resp.Model != "m2" || resp.Usage.Total() != 5 {
		t.Fatalf("流式故障转移失败: %q %+v %v", got.String(), resp, err)
	}
	// 已产出 chunk 后出错：不故障转移、不重复下发。
	router2 := NewGatewayRouter(reg, map[string]Client{
		"p1": streamMockClient{chunks: []StreamChunk{{Text: "partial"}},
			err: errors.New("stream broke")},
		"p2": streamMockClient{chunks: []StreamChunk{{Text: "full", Done: true}}},
	}, NewUsageTracker())
	got.Reset()
	_, err = router2.StreamComplete(context.Background(),
		RouteRequest{PreferredModel: "m1", Fallbacks: []string{"m2"}, Strict: true},
		Request{}, func(c StreamChunk) error { got.WriteString(c.Text); return nil })
	if err == nil || got.String() != "partial" {
		t.Fatalf("已产出后不应转移: %q %v", got.String(), err)
	}
	// AgentClient 实现 StreamClient（SSE 端点不再恒降级）。
	cfg := LLMConfig{
		Providers:    []ProviderEntry{{Name: "local", Kind: "openai", BaseURL: "http://127.0.0.1:1", Enabled: true}},
		Models:       []ModelEntry{{ID: "m1", Provider: "local", UpstreamModel: "m1", Enabled: true}},
		DefaultModel: "m1",
	}
	stack, err := BuildLLMStack(cfg, NewUsageTracker(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stack.AgentClient(AgentAdvisor).(StreamClient); !ok {
		t.Fatal("AgentClient 应实现 StreamClient")
	}
}

// 中4: Tool Calling 循环经 ToolSystem 全门控执行并回填。
type toolLoopMockLLM struct{ rounds int }

func (m *toolLoopMockLLM) Complete(_ context.Context, req Request) (Response, error) {
	m.rounds++
	if len(req.Tools) == 0 {
		return Response{Text: "no tools offered"}, nil
	}
	for _, msg := range req.Messages {
		if msg.Role == RoleTool {
			return Response{Text: `{"plans":[]}`, Usage: Usage{InputTokens: 5, OutputTokens: 5}}, nil
		}
	}
	return Response{ToolCalls: []ToolCall{{ID: "c1", Name: "echo_target",
		Arguments: json.RawMessage(`{"target":"api.example.com"}`)}},
		Usage: Usage{InputTokens: 5, OutputTokens: 5}}, nil
}

func TestToolCallingLoopGated(t *testing.T) {
	tools := NewToolSystem(NewToolRegistry())
	err := tools.RegisterDef(ToolDef{
		Name: "echo_target", Category: "recon", Description: "回显目标",
		ExecMode: "adapter", Risk: RiskLow,
		Params: []ParamSpec{{Name: "target", Type: ParamTarget, Required: true}},
		Adapter: func(_ context.Context, args map[string]any) (any, []any, error) {
			return map[string]any{"target": args["target"]}, nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: "t1", Scope: Scope{Domains: []string{"example.com"},
		Subject: "测试单位", Record: "AUTH-1"}}
	llm := &toolLoopMockLLM{}
	resp, err := RunToolLoop(context.Background(), llm, Request{
		Tools:    tools.LLMTools(),
		Messages: []Message{{Role: RoleUser, Content: "plan"}},
	}, 4, func(ctx context.Context, call ToolCall) (string, error) {
		return tools.ExecuteToolCall(ctx, task, "strategy", []string{"ev1"}, call)
	})
	if err != nil || resp.Text != `{"plans":[]}` || llm.rounds != 2 || resp.Usage.Total() != 20 {
		t.Fatalf("工具循环失败: %+v rounds=%d %v", resp, llm.rounds, err)
	}
	// 越界目标工具调用被门控拒绝（错误回填而非执行）。
	if _, err := tools.ExecuteToolCall(context.Background(), task, "strategy",
		[]string{"ev1"}, ToolCall{ID: "c2", Name: "echo_target",
			Arguments: json.RawMessage(`{"target":"evil.example.org"}`)}); err == nil {
		t.Fatal("越界工具调用应被门控拒绝")
	}
	// Strategy 主链路：ToolExec 在位时 llmPlan 走工具循环。
	strategy := &StrategyAgent{LLM: &toolLoopMockLLM{}, ToolExec: tools}
	plans, err := strategy.llmPlan(context.Background(), task, StrategyInput{
		Objective: "评估", Entries: []SurfaceEntry{{ID: "ev1", Target: "api.example.com"}},
	})
	if err != nil || len(plans) != 0 {
		t.Fatalf("strategy 工具循环编排失败: %v %v", plans, err)
	}
}

// 中5: egress DNS rebinding 拦截（解析 IP 校验 + 混合结果整单拒）。
func TestEgressDNSRebinding(t *testing.T) {
	resolve := func(ips ...string) func(context.Context, string) ([]net.IP, error) {
		return func(context.Context, string) ([]net.IP, error) {
			var out []net.IP
			for _, s := range ips {
				out = append(out, net.ParseIP(s))
			}
			return out, nil
		}
	}
	mk := func(lookup func(context.Context, string) ([]net.IP, error), allowPrivate bool) *EgressProxy {
		p, err := NewEgressProxy(EgressConfig{
			Enabled: true, AllowHosts: []string{"api.example.com", "*.example.com"},
			DenyHosts: []string{"169.254.0.0/16"}, LookupIP: lookup,
			AllowPrivateResolved: allowPrivate, RequestsPerSec: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ctx := context.Background()
	// 白名单域名解析到回环/元数据：拒（私网授权域名第十二轮放行，见下）。
	for name, ips := range map[string][]string{
		"回环":   {"127.0.0.1"},
		"元数据":  {"169.254.169.254"},
		"混合":   {"93.184.216.34", "127.0.0.1"},
		"排除网段": {"169.254.1.1"},
	} {
		if err := mk(resolve(ips...), false).validateHostResolution(ctx, "api.example.com", 443); err == nil {
			t.Fatalf("%s 解析应被 rebinding 拦截", name)
		}
	}
	// 公网解析：放行；私网+显式 AllowPrivateResolved：放行（内网域名目标）。
	if err := mk(resolve("93.184.216.34"), false).validateHostResolution(ctx, "api.example.com", 443); err != nil {
		t.Fatalf("公网解析应放行: %v", err)
	}
	if err := mk(resolve("10.0.0.5"), true).validateHostResolution(ctx, "api.example.com", 443); err != nil {
		t.Fatalf("显式允许私网解析应放行: %v", err)
	}
	// 第十二轮：白名单授权域名解析私网直接放行；未授权域名私网仍拒。
	if err := mk(resolve("10.0.0.5"), false).validateHostResolution(ctx, "api.example.com", 443); err != nil {
		t.Fatalf("授权域名私网解析应放行: %v", err)
	}
	if err := mk(resolve("10.0.0.5"), false).validateHostResolution(ctx, "other.corp", 443); err == nil {
		t.Fatal("未授权域名私网解析应拒绝")
	}
	// CONNECT 到 rebinding 域名：403 且不拨号。
	p := mk(resolve("127.0.0.1"), false)
	req := httptest.NewRequest("CONNECT", "http://api.example.com:443", nil)
	req.Host = "api.example.com:443"
	rec := httptest.NewRecorder()
	// 直连模式在 dialValidated 校验，CONNECT 应失败（502）而非建隧道。
	p.ServeHTTP(rec, req)
	if rec.Code == 200 {
		t.Fatal("rebinding CONNECT 不应建隧道")
	}
	// 白名单显式 IP（回环测试目标）普通代理真通。
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("backend-ok"))
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")
	p2, err := NewEgressProxy(EgressConfig{
		Enabled: true, AllowHosts: []string{host}, RequestsPerSec: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("GET", backend.URL+"/", nil)
	rec = httptest.NewRecorder()
	p2.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "backend-ok") {
		t.Fatalf("显式白名单 IP 代理应通: %d %s", rec.Code, rec.Body.String())
	}
}

// 低8: 集群提交/回报角色分离 + node 绑定。
func TestClusterRoleSeparationAndNodeBinding(t *testing.T) {
	reg := NewClusterRegistry()
	q := NewClusterQueue(reg)
	h := q.QueueHandler()
	workerCtx := WithClusterWorker(context.Background())
	// Worker 身份提交：403。
	req := httptest.NewRequest("POST", "/api/next/cluster/tasks",
		strings.NewReader(`{"task_id":"t1","kind":"tool"}`)).WithContext(workerCtx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("Worker 提交应 403，得 %d", rec.Code)
	}
	// 控制面提交（无节点，pending）：200。
	code, out := call(t, h, "POST", "/api/next/cluster/tasks",
		`{"task_id":"t1","kind":"tool","scope":{"domains":["example.com"]},"payload":{"tool":"dns_lookup"}}`, nil)
	if code != 200 {
		t.Fatalf("控制面提交应 200，得 %d %v", code, out)
	}
	taskID := out["id"].(string)
	// 未领取直接回报：拒。
	if err := q.Complete(taskID, "n1", nil, ""); err == nil {
		t.Fatal("未领取任务回报应拒")
	}
	// 注册两节点，n2 领取绑定 n2（不被 Dispatch 另选）。
	_ = reg.Register(Node{ID: "n1", Addr: "http://n1", Capacity: 1})
	_ = reg.Register(Node{ID: "n2", Addr: "http://n2", Capacity: 1})
	claimed, ok := q.Claim("n2", nil)
	if !ok || claimed.NodeID != "n2" {
		t.Fatalf("Claim 应绑定领取者 n2: %+v %v", claimed, ok)
	}
	// 空 node / 错 node 回报：拒；绑定 node 回报：成功。
	if err := q.Complete(taskID, "", nil, ""); err == nil {
		t.Fatal("空 node_id 回报应拒")
	}
	if err := q.Complete(taskID, "n1", nil, ""); err == nil {
		t.Fatal("错 node 回报应拒")
	}
	if err := q.Complete(taskID, "n2", json.RawMessage(`{"ok":true}`), ""); err != nil {
		t.Fatalf("绑定 node 回报应成功: %v", err)
	}
	// Worker 身份看清单：403。
	req = httptest.NewRequest("GET", "/api/next/cluster/tasks", nil).WithContext(workerCtx)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("Worker 看清单应 403，得 %d", rec.Code)
	}
}
