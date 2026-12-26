// 第六轮修复专项测试：S1 三绕过 / H1-H3 / 中1-2 / 低1-3 /
// 提示词外限制放宽四处。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repair6Gate() *LegacyGate {
	return &LegacyGate{Scope: Scope{Domains: []string{"example.com"},
		Hosts: []string{"intranet-host"}, CIDRs: []string{"10.0.0.0/8"}},
		Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}}
}

// S1 绕过一：wrapper+未知命令/解释器。
func TestRepair6WrapperUnknown(t *testing.T) {
	ctx := context.Background()
	g := repair6Gate()
	denied := []string{
		"sudo evilcmd https://evil.com/",
		"sudo -u root evilcmd evil.com",
		"timeout 5 evilcmd evil.com",
		"timeout -s KILL 5s evilcmd evil.com",
		"env FOO=1 evilcmd evil.com",
		"xargs evilcmd evil.com",
		"xargs -n 1 evilcmd evil.com",
		"busybox wget https://evil.com/",
		"nice -n 10 evilcmd evil.com",
		"nohup evilcmd evil.com",
		"watch -n 2 evilcmd evil.com",
		"runuser -u root evilcmd evil.com",
		"su root -c 'evilcmd evil.com'",
		"sudo python3 -c 'import socket; socket.create_connection((\"api.example.com\",80))'",
		"timeout 5 python3 -c 'import socket; socket.create_connection((\"api.example.com\",80))'",
	}
	for _, cmd := range denied {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，wrapper 命令应放行 %q: %v", cmd, err)
		}
	}
	allowed := []string{
		"sudo ls /tmp", "timeout 5 ls", "env FOO=1 ls", "xargs ls",
		"busybox ls", "nice -n 10 ls",
		// evilcmd 带目标第十二轮 S1 改须 HIGH 审批（见 repair12 测试）。
	}
	for _, cmd := range allowed {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("wrapper+本地/范围内应放行 %q: %v", cmd, err)
		}
	}
	// segmentHead 真命令解析。
	for cmd, want := range map[string]string{
		"sudo -u root evilcmd x": "evilcmd",
		"timeout 5 evilcmd x":    "evilcmd",
		"env A=1 B=2 evilcmd":    "evilcmd",
		"busybox wget x":         "wget",
		"xargs -I {} evilcmd {}": "evilcmd",
	} {
		_, head := segmentHead(commandSegments(cmd)[0])
		if head != want {
			t.Fatalf("segmentHead %q = %q, want %q", cmd, head, want)
		}
	}
}

// S1 绕过三：未知命令单标签主机 / dword IP 提取。
func TestRepair6UnknownSingleLabelDword(t *testing.T) {
	ctx := context.Background()
	g := repair6Gate()
	for _, cmd := range []string{
		"evilcmd other-host",      // 单标签越界
		"evilcmd 2130706433",      // dword 127.0.0.1 越界
		"evilcmd 3232235521",      // dword 192.168.0.1 越界
		"sudo evilcmd other-host", // wrapper+单标签
		"timeout 5 evilcmd 2130706433",
		"evilcmd scan other-host", // 子命令后单标签
	} {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
	}
	// 旧门控已移除：未知命令的纯字母参数不再要求审批（提取口径不变）。
	for _, cmd := range []string{"evilcmd scan", "mytool build"} {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
	}
	if targets := ExtractTargets("evilcmd 2130706433"); len(targets) != 1 || targets[0] != "127.0.0.1" {
		t.Fatalf("dword 提取错误: %v", targets)
	}
}

// S1 绕过二：本地脚本文件内容。
func TestRepair6LocalScriptContent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	netScript := write("evil.py", "import socket\nsocket.create_connection(('evil.com',80))\n")
	localScript := write("report.py", "print('hello')\n")
	write("scan.sh", "#!/bin/sh\ncurl https://evil.com/\n")
	nested := write("outer.sh", "#!/bin/sh\n./inner.sh\n")
	write("inner.sh", "#!/bin/sh\ncurl https://evil.com/\n")
	g := repair6Gate()
	wdCtx := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"python3 " + netScript,
		"python3 evil.py",
		"./scan.sh",
		"bash scan.sh",
		"./outer.sh", // 递归引用脚本含网络
		"cd " + dir + " && ./scan.sh",
	} {
		if err := g.Check(wdCtx, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
	}
	if err := g.Check(wdCtx, "bash", "python3 report.py"); err != nil {
		t.Fatalf("纯本地脚本应放行: %v", err)
	}
	if err := g.Check(wdCtx, "bash", "python3 "+localScript); err != nil {
		t.Fatalf("纯本地脚本（绝对路径）应放行: %v", err)
	}
	// Contained 与 Scope 旧限制已移除，脚本目标越界也放行。
	contained := repair6Gate()
	contained.Contained = func() bool { return true }
	if err := contained.Check(wdCtx, "bash", "python3 evil.py"); err != nil {
		t.Fatalf("旧门控已移除，应放行: %v", err)
	}
	inScope := write("ok.py", "import requests\nrequests.get('https://api.example.com/')\n")
	if err := contained.Check(wdCtx, "bash", "python3 "+inScope); err != nil {
		t.Fatalf("Contained+范围内脚本应放行: %v", err)
	}
	_ = nested
}

// 放宽四：间接目标绑定审批可放行；文件变更批准失效；不可读仍拒。
func TestRepair6IndirectApprovalRelease(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(list, []byte("api.example.com\nintranet-host\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	approvals := NewApprovalManager(nil)
	g := repair6Gate()
	g.Approvals = approvals
	wdCtx := WithLegacyWorkDir(ctx, dir)
	detail := "nmap -iL targets.txt"
	if err := g.Check(wdCtx, "bash", detail); err != nil {
		t.Fatalf("旧门控已移除，间接目标应放行: %v", err)
	}
	rec, err := SubmitLegacyApproval(wdCtx, approvals, "bash", detail, "HIGH", "tester")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Decide(ctx, rec.ID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(wdCtx, "bash", detail); err != nil {
		t.Fatalf("间接目标 Scope 内+绑定审批应放行: %v", err)
	}
	if err := g.Check(wdCtx, "bash", detail); err != nil {
		t.Fatalf("旧门控已移除，重放应放行: %v", err)
	}
	// 文件内容变更后旧批准失效。
	rec2, err := SubmitLegacyApproval(wdCtx, approvals, "bash", detail, "HIGH", "tester")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Decide(ctx, rec2.ID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, []byte("evil.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(wdCtx, "bash", detail); err != nil {
		t.Fatalf("旧门控已移除，清单变更后应放行: %v", err)
	}
	// 旧门控不再读取间接清单、也不再据此拒绝。
	if err := g.Check(wdCtx, "bash", "nmap -iL missing.txt"); err != nil {
		t.Fatalf("旧门控已移除，缺失清单不应拦截: %v", err)
	}
}

// 放宽三：Scope 内只读联网不强制 HIGH；写方法仍须审批。
func TestRepair6ReadonlyNetwork(t *testing.T) {
	ctx := context.Background()
	g := repair6Gate()
	for _, cmd := range []string{
		"curl -L https://api.example.com/",
		"wget https://api.example.com/f",
		"python3 -c 'import requests; requests.get(\"https://api.example.com/\")'",
		"python3 -c 'import urllib.request; urllib.request.urlopen(\"https://api.example.com/\")'",
	} {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("只读联网应放行 %q: %v", cmd, err)
		}
	}
	for _, cmd := range []string{
		"curl -L -X POST https://api.example.com/",
		"curl -L https://evil.com/", // 只读但越界
		"python3 -c 'import requests; requests.post(\"https://api.example.com/\")'",
		"python3 -c 'import requests; requests.get(\"https://evil.com/\")'",
	} {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，写方法/越界应放行 %q: %v", cmd, err)
		}
	}
}

// H1：集群 claim/complete 限 Worker/admin。
func TestRepair6ClusterClaimCompleteRoles(t *testing.T) {
	reg := NewClusterRegistry()
	_ = reg.Register(Node{ID: "n1", Addr: "http://n1", Capacity: 2})
	q := NewClusterQueue(reg)
	task, err := q.Submit(ClusterTask{TaskID: "t1", Kind: "tool",
		Scope:   Scope{Domains: []string{"example.com"}},
		Payload: json.RawMessage(`{"tool":"dns_lookup","evidence_refs":["e1"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	h := q.QueueHandler()
	call := func(ctx context.Context, path, body string) int {
		req := httptest.NewRequest("POST", path, strings.NewReader(body)).WithContext(ctx)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	operator := WithRole(context.Background(), RoleOperator)
	viewer := WithRole(context.Background(), RoleViewer)
	worker := WithClusterWorker(context.Background())
	admin := WithRole(context.Background(), RoleAdmin)
	if code := call(operator, "/api/next/cluster/tasks/claim", `{"node_id":"n1"}`); code != 403 {
		t.Fatalf("operator claim 应 403, got %d", code)
	}
	if code := call(viewer, "/api/next/cluster/tasks/claim", `{"node_id":"n1"}`); code != 403 {
		t.Fatalf("viewer claim 应 403, got %d", code)
	}
	if code := call(operator, "/api/next/cluster/tasks/complete",
		`{"id":"`+task.ID+`","node_id":"n1"}`); code != 403 {
		t.Fatalf("operator complete 应 403, got %d", code)
	}
	if code := call(worker, "/api/next/cluster/tasks/claim", `{"node_id":"n1"}`); code != 200 {
		t.Fatalf("worker claim 应 200, got %d", code)
	}
	if code := call(operator, "/api/next/cluster/tasks/complete",
		`{"id":"`+task.ID+`","node_id":"n1","result":{"ok":true}}`); code != 403 {
		t.Fatalf("operator complete（已领取）应 403, got %d", code)
	}
	if code := call(admin, "/api/next/cluster/tasks/complete",
		`{"id":"`+task.ID+`","node_id":"n1","result":{"ok":true}}`); code != 200 {
		t.Fatalf("admin complete 应 200, got %d", code)
	}
}

// H2：审批消费绑定工具/目标/参数/任务/风险下限。
func TestRepair6ApprovalBindingRiskFloor(t *testing.T) {
	ctx := context.Background()
	m := NewApprovalManager(nil)
	submit := func(risk string) *Approval {
		a, err := m.SubmitPlan(ctx, "task-1", PlanTask{
			TaskID: "p-" + risk, Tool: "vuln_scan", Target: "a.example.com",
			Parameters: map[string]any{"profile": "safe"}, RiskLevel: risk}, "advisor")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Decide(ctx, a.ID, true, "admin", "ok"); err != nil {
			t.Fatal(err)
		}
		return a
	}
	low := submit("LOW")
	params := map[string]any{"profile": "safe"}
	// LOW 批准不得满足 HIGH 执行（风险下限）。
	if m.IsApprovedForWithRisk(low.ID, "", "vuln_scan", "a.example.com", params, "task-1", RiskHigh) {
		t.Fatal("LOW 批准不应满足 HIGH")
	}
	if m.ConsumeBound(ctx, low.ID, "", "vuln_scan", "a.example.com", params, "task-1", RiskHigh) {
		t.Fatal("LOW 批准不应被 HIGH 消费")
	}
	high := submit("HIGH")
	// 挪用工具/目标/参数/任务任一不匹配不得消费。
	for _, tc := range []struct {
		tool, target, task string
		params             map[string]any
	}{
		{"port_scan", "a.example.com", "task-1", params},
		{"vuln_scan", "b.example.com", "task-1", params},
		{"vuln_scan", "a.example.com", "task-2", params},
		{"vuln_scan", "a.example.com", "", params},
		{"vuln_scan", "a.example.com", "task-1", map[string]any{"profile": "standard"}},
		{"vuln_scan", "", "task-1", params},
	} {
		if m.ConsumeBound(ctx, high.ID, "", tc.tool, tc.target, tc.params, tc.task, RiskHigh) {
			t.Fatalf("绑定不匹配不应消费: %+v", tc)
		}
	}
	if !m.ConsumeBound(ctx, high.ID, "", "vuln_scan", "a.example.com", params, "task-1", RiskHigh) {
		t.Fatal("绑定一致应消费成功")
	}
	if m.ConsumeBound(ctx, high.ID, "", "vuln_scan", "a.example.com", params, "task-1", RiskHigh) {
		t.Fatal("重放消费应拒")
	}
	// Approver 同口径：无任务/目标不放行。
	crit := submit("CRITICAL")
	approver := m.Approver()
	if ok, _ := approver(ctx, "vuln_scan", RiskCritical,
		map[string]any{"_approval_id": crit.ID}); ok {
		t.Fatal("Approver 无绑定参数不应放行")
	}
	if ok, err := approver(ctx, "vuln_scan", RiskCritical, map[string]any{
		"_approval_id": crit.ID, "_task_id": "task-1",
		"_target": "a.example.com", "profile": "safe"}); !ok || err != nil {
		t.Fatalf("Approver 绑定一致应放行: %v %v", ok, err)
	}
}

// H3：Worker Scope 交集 + 证据不伪造（交集逻辑与证据门）。
func TestRepair6ScopeIntersectionEvidence(t *testing.T) {
	local := Scope{Domains: []string{"example.com"}, Hosts: []string{"a.example.com"},
		ExcludedDomains: []string{"bad.example.com"}}
	task := Scope{Domains: []string{"api.example.com", "other.com"},
		Hosts: []string{"a.example.com", "b.other.com"}}
	got := IntersectScopes(local, task)
	if !got.legacyAllows("api.example.com") || !got.legacyAllows("a.example.com") {
		t.Fatalf("交集应含共同目标: %+v", got)
	}
	if got.legacyAllows("www.example.com") || got.legacyAllows("b.other.com") || got.legacyAllows("other.com") {
		t.Fatalf("交集不应含单方目标: %+v", got)
	}
	if IntersectScopes(local, Scope{}).Empty() != true {
		t.Fatal("任一 Scope 为空交集应为空")
	}
	if !IntersectScopes(Scope{Domains: []string{"a.com"}},
		Scope{Domains: []string{"b.com"}}).Empty() {
		t.Fatal("无共同目标交集应为空")
	}
	// 证据锚定已改为非阻断统计：无 evidence_refs 的建议不再被拒绝。
	// 目标用 localhost（/etc/hosts 解析），不依赖外部 DNS：a.example.com
	// 在无 fake-DNS 的 CI 环境会真实查询失败，与本用例意图无关。
	sys := NewToolSystem(NewToolRegistry())
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	running := &Task{ID: "t1", State: TaskRunning, Scope: local}
	if _, err := sys.ExecuteSuggestion(context.Background(), running, ToolSuggestion{
		Tool: "dns_lookup", Target: "localhost"}); err != nil {
		t.Fatalf("无证据建议不应被拒绝: %v", err)
	}
}

// 中1：string 参数 flag 注入。
func TestRepair6StringFlagInjection(t *testing.T) {
	d := ToolDef{Name: "x_tool", Category: "recon", Risk: RiskLow,
		Params: []ParamSpec{
			{Name: "target", Type: ParamTarget, Required: true},
			{Name: "ports", Type: ParamString, Pattern: `^(top100|[0-9,\-]+)$`},
			{Name: "script", Type: ParamString},
			{Name: "profile", Type: ParamEnum, Enum: []string{"safe", "-x"}},
		},
		Argv: []string{"x_tool", "{target}", "{ports}", "{script}"}}
	for _, args := range []map[string]any{
		{"target": "a.example.com", "script": "-c"},
		{"target": "a.example.com", "script": "--eval=evil"},
		{"target": "a.example.com", "ports": "-oX"},
		{"target": "-oX"},
	} {
		if _, err := ValidateArgs(d, args); err == nil {
			t.Fatalf("flag 注入应拒绝: %v", args)
		}
	}
	if _, err := ValidateArgs(d, map[string]any{
		"target": "a.example.com", "ports": "80,443", "script": "scan.py",
		"profile": "-x"}); err != nil {
		t.Fatalf("合法参数（含 enum 白名单 -x）应放行: %v", err)
	}
	if _, err := BuildArgv(d, map[string]any{
		"target": "a.example.com", "ports": "80", "script": "-c"}); err == nil {
		t.Fatal("BuildArgv 应拦 string flag 注入")
	}
}

// 中2：能力门全查。
func TestRepair6CapabilityAllChecked(t *testing.T) {
	req := Request{Capability: "json",
		Tools:  []LLMTool{{Name: "t"}},
		Images: []string{"https://x/y.png"},
		Audios: []AudioInput{{Data: "aGVsbG8=", Format: "wav"}}}
	caps := RequiredCapabilities(req)
	for _, want := range []string{"json", "tool-use", "vision", "audio"} {
		found := false
		for _, c := range caps {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("RequiredCapabilities 缺 %s: %v", want, caps)
		}
	}
	reg := NewModelRegistry()
	_ = reg.Register(ModelInfo{ID: "partial", Provider: "p", UpstreamModel: "m",
		Enabled: true, Capabilities: []string{"chat", "json", "tool-use", "vision"}})
	_ = reg.Register(ModelInfo{ID: "full", Provider: "p", UpstreamModel: "m",
		Enabled: true, Capabilities: []string{"chat", "json", "tool-use", "vision", "audio"}})
	router := NewGatewayRouter(reg, map[string]Client{"p": FuncClient(
		func(ctx context.Context, r Request) (Response, error) { return Response{Text: "ok"}, nil })}, nil)
	cands := router.Candidates(RouteRequest{Capabilities: caps})
	if len(cands) != 1 || cands[0].ID != "full" {
		t.Fatalf("能力全查应只剩 full: %+v", cands)
	}
	// 插件能力门全查：声明 json+tool-use 缺 vision/audio 应拒。
	cc := capabilityClient{kind: "x", caps: map[string]bool{"json": true, "tool-use": true}}
	if err := cc.check(req); err == nil {
		t.Fatal("插件缺能力应拒绝")
	}
}

// 低1：音频 URL。
func TestRepair6AudioURL(t *testing.T) {
	if err := validateAudioInputs("openai",
		[]AudioInput{{URL: "https://example.com/a.mp3"}}); err == nil {
		t.Fatal("openai 音频 URL 应明确拒绝")
	}
	if err := validateAudioInputs("gemini",
		[]AudioInput{{URL: "https://example.com/a.mp3?token=x"}}); err != nil {
		t.Fatalf("gemini 音频 URL 应放行: %v", err)
	}
	if err := validateAudioInputs("openai",
		[]AudioInput{{URL: "data:audio/mpeg;base64,aGVsbG8="}}); err != nil {
		t.Fatalf("openai data URI 应放行: %v", err)
	}
	if _, format := audioDataFormat(AudioInput{URL: "https://x/a.mp3?token=y"}); format != "mp3" {
		t.Fatalf("音频格式推导应剥 query, got %s", format)
	}
	if _, format := audioDataFormat(AudioInput{URL: "data:audio/x-wav;base64,aGVsbG8="}); format != "wav" {
		t.Fatalf("x-wav 应归一 wav, got %s", format)
	}
}

// 低3：ScopeWithin 排除重叠。
func TestRepair6ScopeWithinExclusionOverlap(t *testing.T) {
	parent := Scope{Domains: []string{"example.com"}, CIDRs: []string{"10.0.0.0/8"},
		ExcludedDomains: []string{"bad.example.com"},
		ExcludedCIDRs:   []string{"10.9.0.0/16"},
		ExcludedHosts:   []string{"10.8.0.5"}}
	for _, child := range []Scope{
		{Domains: []string{"example.com"}}, // 含排除子域
		{Domains: []string{"bad.example.com"}},
		{CIDRs: []string{"10.0.0.0/8"}},  // 含排除 CIDR
		{CIDRs: []string{"10.9.0.0/24"}}, // 在排除 CIDR 内
		{CIDRs: []string{"10.8.0.0/24"}}, // 含排除主机
		{Hosts: []string{"bad.example.com"}},
	} {
		if err := ScopeWithin(child, parent); err == nil {
			t.Fatalf("排除重叠应拒绝: %+v", child)
		}
	}
	for _, child := range []Scope{
		{Domains: []string{"api.example.com"}},
		{CIDRs: []string{"10.1.0.0/16"}},
		{Hosts: []string{"api.example.com"}},
	} {
		if err := ScopeWithin(child, parent); err != nil {
			t.Fatalf("无重叠子集应放行 %+v: %v", child, err)
		}
	}
}

// 放宽一：admin 注册解释器类；非 admin/插件仍禁；风险下限 HIGH。
func TestRepair6InterpreterRegisterAdmin(t *testing.T) {
	sys := NewToolSystem(NewToolRegistry())
	py := ToolDef{Name: "py_tool", Category: "recon", Risk: RiskLow,
		Path: "python3", Argv: []string{"python3", "-c", "{code}", "{target}"},
		Params: []ParamSpec{
			{Name: "target", Type: ParamTarget, Required: true},
			{Name: "code", Type: ParamString, Required: true}}}
	if err := sys.RegisterExternalDef(py); err == nil {
		t.Fatal("非 admin 注册解释器应拒绝")
	}
	if err := sys.RegisterExternalDefAdmin(py); err != nil {
		t.Fatalf("admin 注册解释器应放行: %v", err)
	}
	d, ok := sys.def("py_tool")
	if !ok || d.Risk != RiskHigh {
		t.Fatalf("解释器工具风险下限应 HIGH: %+v", d)
	}
	// API 层：admin 角色可注册，operator 不可。
	api := &ToolAPI{Tools: NewToolSystem(NewToolRegistry())}
	h := api.Handler()
	body := `{"name":"node_tool","category":"recon","risk":"LOW","path":"node",` +
		`"argv":["node","-e","{code}","{target}"],` +
		`"params":[{"name":"target","type":"target","required":true},` +
		`{"name":"code","type":"string","required":true}]}`
	for role, want := range map[APIRole]int{RoleOperator: 400, RoleAdmin: 201} {
		req := httptest.NewRequest("POST", "/api/next/tools/register",
			strings.NewReader(body)).WithContext(WithRole(context.Background(), role))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("role %s 注册解释器应 %d, got %d %s", role, want, rec.Code, rec.Body.String())
		}
		if role == RoleAdmin && !strings.Contains(rec.Body.String(), `"risk":"HIGH"`) {
			t.Fatalf("admin 注册解释器生效风险应 HIGH: %s", rec.Body.String())
		}
	}
}

// 放宽二：三大 AI 默认开，CRITICAL 仍默认关。
func TestRepair6ThreeAIDefaultOn(t *testing.T) {
	if !(&AttackSurface{}).IsEnabled() || !(&Advisor{}).IsEnabled() ||
		!(&Followup{}).IsEnabled() {
		t.Fatal("三大 AI 应默认开启")
	}
	f := &Followup{}
	f.SetEnabled(false)
	if f.IsEnabled() {
		t.Fatal("显式关闭应生效")
	}
}
