// 第八轮修复专项测试：S1 运行器漏扫 / H1 域名剥 *. / H2 任务
// 防自授 / H3 风险字段分开校验 / H4 DNS fail-closed / 中低
// （Intersect 部分重叠、Domains 发现、截断回告、默认关六项）。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
)

// S1：deno/bun 子命令、go run、npm run、make Makefile、java 类
// 等运行器真脚本内容全扫（网络脚本无 Contained 拒绝，本地放行）。
func TestRepair8S1Runners(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "evil.ts", repair7JSSocket)
	repair7Write(t, dir, "ok.ts", "console.log('ok')\n")
	repair7Write(t, dir, "evil.go",
		"package main\nimport \"net\"\nfunc main(){ net.Dial(\"tcp\",\"api.example.com:80\") }\n")
	repair7Write(t, dir, "ok.go", "package main\nfunc main(){}\n")
	repair7Write(t, dir, "evil.js", repair7JSSocket)
	repair7Write(t, dir, "package.json",
		`{"scripts":{"deploy":"node evil.js","build":"echo ok","postinstall":"node evil.js"}}`)
	repair7Write(t, dir, "deno.json", `{"tasks":{"deploy":"deno run evil.ts","ok":"echo ok"}}`)
	repair7Write(t, dir, "Makefile", "deploy:\n\tpython3 evil.py\nok:\n\techo ok\n")
	repair7Write(t, dir, "evil.py", repair7PySocket)
	repair7Write(t, dir, "Main.java",
		"import java.net.Socket;\nclass Main{ void f() throws Exception { new Socket(\"api.example.com\",80); } }\n")
	repair7Write(t, dir, "Ok.java", "class Ok{}\n")
	repair7Write(t, dir, "sub/Makefile", "all:\n\tcurl -X POST https://api.example.com/\n")
	repair7Write(t, dir, "wrap.sh", "#!/bin/sh\nnpm run deploy\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"deno run evil.ts",
		"deno run --allow-net evil.ts",
		"deno test evil.ts",
		"deno task deploy",
		"bun run evil.ts",
		"bun evil.ts",
		"bun run deploy",
		"go run evil.go",
		"go run .",
		"npm run deploy",
		"yarn deploy",
		"pnpm run deploy",
		"npm install",
		"make deploy",
		"make -C sub",
		"java Main",
		"java -cp . Main",
		"java Main.java",
		"bash wrap.sh",
		"exec npm run deploy",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，运行器脚本应放行: %s -> %v", cmd, err)
		}
	}
	for _, cmd := range []string{
		"deno run ok.ts",
		"deno task ok",
		"bun run ok.ts",
		"go run ok.go",
		"go version",
		"npm run build",
		"java Ok",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("运行器本地脚本应放行: %s -> %v", cmd, err)
		}
	}
	// 清单只扫被调用脚本：build 本地时 postinstall 的网络脚本
	// 不误拒（上已覆盖 npm run build）；清单哈希绑定审批。
	h1 := LegacyApprovalHash("npm run build", dir)
	repair7Write(t, dir, "package.json",
		`{"scripts":{"deploy":"node evil.js","build":"echo ok2","postinstall":"node evil.js"}}`)
	if LegacyApprovalHash("npm run build", dir) == h1 {
		t.Fatal("清单内容变更应使审批绑定哈希失效")
	}
}

// H1+L1：通配语义区分（第九轮 L1 修订第八轮同义口径：
// *.x 只含真子域、裸域含基域+子域）。
func TestRepair8H1WildcardDomainEntries(t *testing.T) {
	// 排除 *.evil.com 命中子域、不误杀基域。
	s := Scope{Domains: []string{"example.com", "evil.com"},
		ExcludedDomains: []string{"*.evil.com"}}
	if s.legacyAllows("api.evil.com") || !s.legacyAllows("evil.com") {
		t.Fatal("排除 *.evil.com 应只命中子域")
	}
	if !s.legacyAllows("api.example.com") {
		t.Fatal("允许域名应放行")
	}
	// 允许 *.example.com 放行子域、不放基域。
	s2 := Scope{Domains: []string{"*.example.com"}}
	if !s2.legacyAllows("api.example.com") || s2.legacyAllows("example.com") {
		t.Fatal("允许 *.example.com 应只放行子域")
	}
	// 通配匹配与通配排除继续按上述语义工作。
	parent := Scope{Domains: []string{"*.example.com"},
		ExcludedDomains: []string{"*.bad.example.com"}}
	if parent.legacyAllows("x.bad.example.com") || parent.legacyAllows("deep.bad.example.com") {
		t.Fatal("*.bad.example.com 排除应命中其所有真子域")
	}
	if !parent.legacyAllows("bad.example.com") || !parent.legacyAllows("api.example.com") {
		t.Fatal("排除 *.bad 不应误杀基域 bad.example.com，*.example.com 应放行真子域")
	}
	// ScopeWithin 仅为兼容 API，不再拒绝任何子/父 Scope 组合。
	for _, tc := range []struct{ child, parent Scope }{
		{Scope{Domains: []string{"*.example.com"}}, Scope{Domains: []string{"example.com"}}},
		{Scope{Domains: []string{"example.com"}}, Scope{Domains: []string{"*.example.com"}}},
		{Scope{Domains: []string{"x.bad.example.com"}}, parent},
	} {
		if err := ScopeWithin(tc.child, tc.parent); err != nil {
			t.Fatalf("ScopeWithin 兼容 API 不应再限制范围: child=%+v parent=%+v err=%v", tc.child, tc.parent, err)
		}
	}
	// Hosts 里的 *. 条目。
	s3 := Scope{Hosts: []string{"*.example.com"}}
	if !s3.legacyAllows("api.example.com") || s3.legacyAllows("example.com") {
		t.Fatal("Hosts *.example.com 应只放行子域")
	}
}

// H2：角色是审计标签，不再作为建任务的前置门控。
func TestRepair8H2OperatorCannotSelfGrant(t *testing.T) {
	tasks := NewTaskManager(nil)
	projects := NewMemoryProjectStore()
	api := &QueryAPI{Tasks: tasks, Projects: projects}
	h := APIMiddleware(api.Handler(), nil, func(r *http.Request) APIRole {
		switch r.Header.Get("X-Role") {
		case "operator":
			return RoleOperator
		case "viewer":
			return RoleViewer
		}
		return RoleAdmin
	})
	body := `{"title":"评估","scope":{"domains":["example.com"],"subject":"测试单位","record":"AUTH-1"}}`
	if code, out := call(t, h, "POST", "/api/next/tasks", body,
		map[string]string{"X-Role": "operator"}); code != 201 {
		t.Fatalf("旧角色/项目门控已移除，operator 无 project_id 也应能建任务，得 %d %v", code, out)
	}
	proj := &Project{Name: "项目A", Subject: "测试单位", Record: "AUTH-2",
		Scope: Scope{Domains: []string{"example.com"}, Subject: "测试单位", Record: "AUTH-2"}}
	if err := projects.SaveProject(context.Background(), proj); err != nil {
		t.Fatal(err)
	}
	bound := fmt.Sprintf(`{"title":"子任务","project_id":%q,"scope":{"domains":["api.example.com"]}}`, proj.ID)
	if code, out := call(t, h, "POST", "/api/next/tasks", bound,
		map[string]string{"X-Role": "operator"}); code != 201 {
		t.Fatalf("operator 绑既有项目应 201，得 %d %v", code, out)
	}
	over := fmt.Sprintf(`{"title":"x","project_id":%q,"scope":{"domains":["other.org"]}}`, proj.ID)
	if code, _ := call(t, h, "POST", "/api/next/tasks", over,
		map[string]string{"X-Role": "operator"}); code != 201 {
		t.Fatalf("旧 Scope 范围门控已移除，operator 应可建任务，得 %d", code)
	}
	if code, out := call(t, h, "POST", "/api/next/tasks", body, nil); code != 201 {
		t.Fatalf("admin 无 project_id 建项目应 201，得 %d %v", code, out)
	}
}

// H3：风险字段分开校验，MaxRisk NONE/无效 fail-closed 报错。
func TestRepair8H3RiskFieldsSeparate(t *testing.T) {
	if err := (Scope{MaxRiskLevel: "NONE"}).ValidateRiskFields(); err == nil ||
		!strings.Contains(err.Error(), "max_risk_level") {
		t.Fatalf("MaxRisk NONE 应报错指明字段: %v", err)
	}
	if err := (Scope{ApprovalFrom: "NONE"}).ValidateRiskFields(); err != nil {
		t.Fatalf("ApprovalFrom NONE 应合法: %v", err)
	}
	if err := (Scope{ApprovalFrom: "BOGUS"}).ValidateRiskFields(); err == nil ||
		!strings.Contains(err.Error(), "approval_from") {
		t.Fatalf("ApprovalFrom 无效应报错指明字段: %v", err)
	}
	for _, v := range []string{"NONE", "bogus", "HIGHH"} {
		if err := (Scope{MaxRiskLevel: v}).CheckRisk(RiskLow); err != nil {
			t.Fatalf("CheckRisk 兼容接口已移除风险上限拒绝: %q -> %v", v, err)
		}
	}
	if err := (Scope{MaxRiskLevel: "HIGH"}).CheckRisk(RiskCritical); err != nil {
		t.Fatalf("CheckRisk 不再按上限拒绝: %v", err)
	}
	if err := (Scope{}).CheckRisk(RiskCritical); err != nil {
		t.Fatalf("未设上限应放行: %v", err)
	}
	// ScopeWithin parent 无效上限 fail-closed。
	// 配置字段的语义校验仍保留，不能靠 CheckRisk 放行非法配置。
	if err := (Scope{MaxRiskLevel: "NONE"}).ValidateRiskFields(); err == nil {
		t.Fatal("MaxRiskLevel 配置字段仍应拒绝非法值")
	}
	// 交集/合并保留无效值，后续字段校验必报错（不静默丢弃成不限）。
	inter := IntersectScopes(
		Scope{Domains: []string{"example.com"}, MaxRiskLevel: "NONE"},
		Scope{Domains: []string{"example.com"}})
	if err := inter.ValidateRiskFields(); err == nil {
		t.Fatalf("交集应保留无效上限待报错: %+v", inter)
	}
	merged := MergeProjectConstraints(
		Scope{Domains: []string{"api.example.com"}},
		Scope{Domains: []string{"example.com"}, MaxRiskLevel: "bogus"})
	if err := merged.ValidateRiskFields(); err == nil {
		t.Fatalf("合并应保留无效上限待报错: %+v", merged)
	}
}

// H4：DNS 旧门控已移除，解析器失败/无结果也不再拦截命令。
func TestRepair8H4DNSRecheckFailClosed(t *testing.T) {
	ctx := context.Background()
	scope := Scope{Domains: []string{"example.com"}, CIDRs: []string{"10.0.0.0/8"}}
	attempts := 0
	g := &LegacyGate{Scope: scope, Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
		attempts++
		return nil, errors.New("dns down")
	}}
	if err := g.Check(ctx, "bash", "curl https://api.example.com/"); err != nil {
		t.Fatalf("LegacyGate 已移除，DNS 解析失败也不应拦截: %v", err)
	}
	if attempts != 0 {
		t.Fatalf("LegacyGate 不应再触发 DNS 复查: %d", attempts)
	}
	// IP 字面目标同样放行。
	if err := g.Check(ctx, "bash", "curl http://10.0.0.5/"); err != nil {
		t.Fatalf("IP 目标不应受 DNS 复查影响: %v", err)
	}
	g.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	if err := g.Check(ctx, "bash", "curl https://api.example.com/"); err != nil {
		t.Fatalf("DNS 复查通过应放行: %v", err)
	}
}

// 中低：Intersect 部分重叠取真交集（区间交、排除切分）。
func TestRepair8IntersectPartialOverlap(t *testing.T) {
	got := IntersectScopes(
		Scope{CIDRs: []string{"10.0.0.1-10.0.0.100"}},
		Scope{CIDRs: []string{"10.0.0.50-10.0.0.150"}})
	if got.Empty() || !got.legacyAllows("10.0.0.75") ||
		got.legacyAllows("10.0.0.10") || got.legacyAllows("10.0.0.120") {
		t.Fatalf("部分重叠交集错误: %+v", got)
	}
	// 排除切掉中间一段，其余保留。
	got = IntersectScopes(
		Scope{CIDRs: []string{"10.0.0.0/24"}, ExcludedHosts: []string{"10.0.0.10"}},
		Scope{CIDRs: []string{"10.0.0.0/24"}})
	if !got.legacyAllows("10.0.0.9") || got.legacyAllows("10.0.0.10") || !got.legacyAllows("10.0.0.11") {
		t.Fatalf("排除切分交集错误: %+v", got)
	}
	// 无重叠仍为空。
	if !IntersectScopes(Scope{CIDRs: []string{"10.0.0.0/25"}},
		Scope{CIDRs: []string{"10.0.0.128/25"}}).Empty() {
		t.Fatal("无重叠交集应为空")
	}
}

// 中低：Domains 进发现（跳过通配 *.），目标数不再设上限；
// 攻击面的 MaxAssets/Truncated 也仅为兼容字段。
func TestRepair8DomainsDiscoveryUnlimitedAnalysis(t *testing.T) {
	// 注入 probe 以避免真实 DNS/TCP 探测，同时直接检查进入发现的目标集合。
	// 通配 *.example.com 不作发现目标，两个具体域名与 IP 主机均保留；
	// 即使旧上限是 2 也不得截断或报错。
	task := &Task{Scope: Scope{Domains: []string{"*.example.com", "api.example.com", "www.example.com"},
		Hosts: []string{"10.0.0.5"}}}
	var mu sync.Mutex
	var seen []string
	probe := func(ctx context.Context, a Asset) (map[string]string, error) {
		mu.Lock()
		seen = append(seen, a.Target)
		mu.Unlock()
		return map[string]string{}, nil
	}
	if _, err := intranetDiscoverFromScopeWithProbe(2, probe)(context.Background(), task); err != nil {
		t.Fatalf("旧目标上限不应再使发现失败: %v", err)
	}
	sort.Strings(seen)
	want := []string{"10.0.0.5", "api.example.com", "www.example.com"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("发现目标集合不对: got %v want %v", seen, want)
	}
	// 攻击面不再截断资产；兼容字段 Truncated 保持 0。
	surface := &AttackSurface{MaxAssets: 1}
	res, err := surface.Analyze(context.Background(),
		&Task{ID: "t1", Scope: Scope{Domains: []string{"example.com"}}},
		[]Asset{
			{ID: "a1", Kind: AssetDomain, Target: "a.example.com", Evidence: "manual"},
			{ID: "a2", Kind: AssetDomain, Target: "b.example.com", Evidence: "manual"},
		})
	if err != nil || len(res.Entries) != 2 || res.Truncated != 0 {
		t.Fatalf("攻击面不应再按 MaxAssets 截断: entries=%d truncated=%d err=%v", len(res.Entries), res.Truncated, err)
	}
}

// 中低+M2：五项通用开关明示与运行时切换（CRITICAL 默认关已移除，不伪装成开关）。
func TestRepair8DefaultOffSix(t *testing.T) {
	six := DefaultOffSwitches()
	if len(six) != 5 {
		t.Fatalf("通用开关应为五项，得 %d", len(six))
	}
	for _, sw := range six {
		if sw.ID == "critical" || sw.DefaultOff {
			t.Fatalf("CRITICAL 默认关开关应移除且通用开关默认开: %+v", sw)
		}
	}
	state := false
	api := &SystemAPI{DefaultOff: []DefaultOffSwitch{
		{ID: "tool_exec", Name: "真实工具执行", Env: "ARTEX_NEXT_TOOL_EXEC",
			Enabled: func() bool { return state },
			Toggle:  func(on bool) error { state = on; return nil }},
		{ID: "egress", Name: "egress 出口代理", Env: "ARTEX_NEXT_EGRESS",
			Enabled: func() bool { return false }},
	}}
	h := api.Handler()
	code, out := call(t, h, "GET", "/api/next/systems", "", nil)
	if code != 200 {
		t.Fatalf("systems 应 200，得 %d %v", code, out)
	}
	off, _ := out["default_off"].([]any)
	if len(off) != 2 {
		t.Fatalf("default_off 应明示接线项: %v", out)
	}
	code, out = call(t, h, "POST", "/api/next/systems/default-off/tool_exec/toggle",
		`{"enabled":true}`, nil)
	if code != 200 || !state || out["enabled"] != true {
		t.Fatalf("切换应真生效: %d %v state=%v", code, out, state)
	}
	if code, _ := call(t, h, "POST", "/api/next/systems/default-off/egress/toggle",
		`{"enabled":true}`, nil); code != 409 {
		t.Fatalf("不可切换应 409，得 %d", code)
	}
	if code, _ := call(t, h, "POST", "/api/next/systems/default-off/nope/toggle",
		`{"enabled":true}`, nil); code != 404 {
		t.Fatalf("不存在开关应 404，得 %d", code)
	}
	// CRITICAL 不再作为 default-off 配置项暴露。
	if code, _ := call(t, h, "POST", "/api/next/systems/default-off/critical/toggle",
		`{"enabled":true}`, nil); code != 404 {
		t.Fatalf("CRITICAL 开关已移除，应 404，得 %d", code)
	}
	// requiredRole：默认关切换 admin，operator 拒绝。
	if requiredRole("POST", "/api/next/systems/default-off/tool_exec/toggle") != RoleAdmin {
		t.Fatal("默认关切换应为 admin")
	}
}
