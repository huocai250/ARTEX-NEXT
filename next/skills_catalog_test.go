package next

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSecuritySkillCatalogIntegrity(t *testing.T) {
	all := AllSecuritySkills()
	if len(all) != 54 {
		t.Fatalf("want 54 curated skills, got %d", len(all))
	}
	seen := map[string]bool{}
	stages := map[string]int{}
	builtins := map[string]bool{"manual_only": true}
	for _, def := range BuiltinTools() {
		builtins[def.Name] = true
	}
	for _, sk := range all {
		if seen[sk.ID] || len(sk.Name) == 0 || len(sk.Triggers) == 0 || len(sk.Tools) == 0 || len(sk.Steps) == 0 {
			t.Fatalf("invalid skill: %+v", sk)
		}
		toolSeen := map[string]bool{}
		for _, tool := range sk.Tools {
			if !builtins[tool] {
				t.Fatalf("skill %s recommends non-existent Next tool %q", sk.ID, tool)
			}
			if toolSeen[tool] {
				t.Fatalf("skill %s recommends duplicate tool %q", sk.ID, tool)
			}
			toolSeen[tool] = true
		}
		seen[sk.ID] = true
		stages[sk.Stage]++
	}
	for _, id := range []string{"sql_injection", "webshell_mgmt", "evasion_amsi", "impact_assessment", "report_archive"} {
		if got, ok := GetSecuritySkill(id); !ok || got.ID != id {
			t.Fatalf("missing core skill %q", id)
		}
	}
	if len(stages) != 6 {
		t.Fatalf("expected six kill-chain stages, got %v", stages)
	}
	// The catalog is embedded and must be useful offline without any target traffic.
	all[0].Steps[0] = "tampered"
	if AllSecuritySkills()[0].Steps[0] == "tampered" {
		t.Fatal("AllSecuritySkills leaked backing storage")
	}
}

func TestSecuritySkillRecommendation(t *testing.T) {
	hits := RecommendSecuritySkills("vulnerability", "sql注入", 3)
	if len(hits) == 0 || hits[0].ID != "sql_injection" {
		t.Fatalf("SQL trigger should rank sql_injection first: %+v", hits)
	}
	hits = RecommendSecuritySkills("post-exploitation", "webshell", 3)
	if len(hits) == 0 || hits[0].ID != "webshell_mgmt" {
		t.Fatalf("webshell trigger should rank webshell_mgmt first: %+v", hits)
	}
	// A stage filter is authoritative; an unrelated query must not return another stage.
	if hits := RecommendSecuritySkills("reporting", "sql injection", 5); len(hits) != 0 {
		t.Fatalf("stage filter leaked skills: %+v", hits)
	}
	// Empty query is stage browsing; excessive limits are bounded.
	if hits := RecommendSecuritySkills("vulnerability", "", 99); len(hits) != 10 {
		t.Fatalf("recommend limit must cap at 10, got %d", len(hits))
	}
	if got, ok := GetSecuritySkill("not_a_skill"); ok || got.ID != "" {
		t.Fatal("unknown skill must not resolve")
	}
}

func TestSecuritySkillGuidesParamProbeAsSignalOnly(t *testing.T) {
	for _, id := range []string{"js_endpoint_extract", "api_discovery", "parameter_discovery", "xss"} {
		skill, ok := GetSecuritySkill(id)
		if !ok {
			t.Fatalf("missing skill %q", id)
		}
		found := false
		for _, tool := range skill.Tools {
			if tool == "param_probe" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("skill %q should recommend the real param_probe adapter: %v", id, skill.Tools)
		}
	}
	paramSkill, _ := GetSecuritySkill("parameter_discovery")
	paramSteps := strings.Join(paramSkill.Steps, " ")
	if !strings.Contains(paramSteps, "随机标记回显") || !strings.Contains(paramSteps, "区分静态线索、探测信号和漏洞结论") {
		t.Fatalf("parameter skill must keep the signal/evidence boundary: %v", paramSkill.Steps)
	}
	xssSkill, _ := GetSecuritySkill("xss")
	xssSteps := strings.Join(xssSkill.Steps, " ")
	if !strings.Contains(xssSteps, "仅作为反射信号") || !strings.Contains(xssSteps, "受控浏览器") {
		t.Fatalf("XSS skill must require context and browser confirmation beyond reflection: %v", xssSkill.Steps)
	}
}

func TestSecuritySkillGuidesSqliProbeAsSignalOnly(t *testing.T) {
	skill, ok := GetSecuritySkill("sql_injection")
	if !ok {
		t.Fatal("missing sql_injection skill")
	}
	if len(skill.Tools) == 0 || skill.Tools[0] != "sqli_probe" {
		t.Fatalf("SQL 注入技能应推荐真实的 sqli_probe 适配器: %v", skill.Tools)
	}
	steps := strings.Join(skill.Steps, " ")
	for _, phrase := range []string{"选稳定GET查询参数", "信号不等于注入", "用http_replay复核", "不盲扫或提取数据"} {
		if !strings.Contains(steps, phrase) {
			t.Fatalf("SQL 注入技能缺少证据边界 %q: %v", phrase, skill.Steps)
		}
	}
}

func TestSecuritySkillGuidesCorsProbeAsPolicySignal(t *testing.T) {
	skill, ok := GetSecuritySkill("cors_misconfig")
	if !ok {
		t.Fatal("missing cors_misconfig skill")
	}
	wantTools := []string{"cors_probe", "http_replay", "manual_only"}
	if len(skill.Tools) != len(wantTools) {
		t.Fatalf("CORS skill tools = %v, want %v", skill.Tools, wantTools)
	}
	for i, want := range wantTools {
		if skill.Tools[i] != want {
			t.Fatalf("CORS skill tools = %v, want %v", skill.Tools, wantTools)
		}
	}
	steps := strings.Join(skill.Steps, " ")
	if !strings.Contains(steps, "信号不等于敏感数据可读") || !strings.Contains(steps, "区分通配符无凭据的公开策略") || !strings.Contains(steps, "现代浏览器拒绝的通配符加凭据组合") {
		t.Fatalf("CORS skill must keep policy-signal and browser-boundary distinctions: %v", skill.Steps)
	}
}

func TestSecuritySkillGuidesRedirectProbeAsLocationSignal(t *testing.T) {
	skill, ok := GetSecuritySkill("open_redirect")
	if !ok {
		t.Fatal("missing open_redirect skill")
	}
	wantTools := []string{"redirect_probe", "http_replay", "manual_only"}
	if len(skill.Tools) != len(wantTools) {
		t.Fatalf("开放重定向技能工具 = %v, want %v", skill.Tools, wantTools)
	}
	for i, want := range wantTools {
		if skill.Tools[i] != want {
			t.Fatalf("开放重定向技能工具 = %v, want %v", skill.Tools, wantTools)
		}
	}
	steps := strings.Join(skill.Steps, " ")
	if !strings.Contains(steps, "Location信号") || !strings.Contains(steps, "随机保留域目标") || !strings.Contains(steps, "同源白名单边界") {
		t.Fatalf("开放重定向技能必须要求受控目标信号与独立重放复核: %v", skill.Steps)
	}
}

func TestSecuritySkillGuidesSstiProbeAsArithmeticSignalOnly(t *testing.T) {
	skill, ok := GetSecuritySkill("ssti")
	if !ok {
		t.Fatal("missing ssti skill")
	}
	wantTools := []string{"ssti_probe", "http_replay", "manual_only"}
	if len(skill.Tools) != len(wantTools) {
		t.Fatalf("SSTI 技能工具 = %v, want %v", skill.Tools, wantTools)
	}
	for i, want := range wantTools {
		if skill.Tools[i] != want {
			t.Fatalf("SSTI 技能工具 = %v, want %v", skill.Tools, wantTools)
		}
	}
	steps := strings.Join(skill.Steps, " ")
	if !strings.Contains(steps, "只将两次随机乘法结果作为待复核信号") || !strings.Contains(steps, "复核引擎与转义边界") {
		t.Fatalf("SSTI 技能必须保留算术信号与独立复核边界: %v", skill.Steps)
	}
}

func TestSecuritySkillGuidesXssProbeAsEncodingSignalOnly(t *testing.T) {
	skill, ok := GetSecuritySkill("xss")
	if !ok {
		t.Fatal("missing xss skill")
	}
	wantTools := []string{"xss_probe", "param_probe", "http_replay", "manual_only"}
	if len(skill.Tools) != len(wantTools) {
		t.Fatalf("XSS 技能工具 = %v, want %v", skill.Tools, wantTools)
	}
	for i, want := range wantTools {
		if skill.Tools[i] != want {
			t.Fatalf("XSS 技能工具 = %v, want %v", skill.Tools, wantTools)
		}
	}
	steps := strings.Join(skill.Steps, " ")
	if !strings.Contains(steps, "xss_probe检查HTML响应") || !strings.Contains(steps, "仅作为反射信号") || !strings.Contains(steps, "受控浏览器确认脚本执行") {
		t.Fatalf("XSS 技能必须保留信号与独立执行验证边界: %v", skill.Steps)
	}
}

func TestSecuritySkillGuidesCommandInjectionProbeAsArithmeticSignalOnly(t *testing.T) {
	skill, ok := GetSecuritySkill("command_injection")
	if !ok {
		t.Fatal("missing command_injection skill")
	}
	wantTools := []string{"command_injection_probe", "http_replay", "manual_only"}
	if len(skill.Tools) != len(wantTools) {
		t.Fatalf("命令注入技能工具 = %v, want %v", skill.Tools, wantTools)
	}
	for i, want := range wantTools {
		if skill.Tools[i] != want {
			t.Fatalf("命令注入技能工具 = %v, want %v", skill.Tools, wantTools)
		}
	}
	steps := strings.Join(skill.Steps, " ")
	if !strings.Contains(steps, "仅作为shell求值待复核信号") || !strings.Contains(steps, "不把算术回显直接当作任意命令执行") {
		t.Fatalf("命令注入技能必须保留无害算术回显与任意命令执行的边界: %v", skill.Steps)
	}
}

func TestSecuritySkillGuidesPathTraversalProbeAsSignatureOnly(t *testing.T) {
	skill, ok := GetSecuritySkill("path_traversal")
	if !ok {
		t.Fatal("missing path_traversal skill")
	}
	wantTools := []string{"path_traversal_probe", "http_replay", "manual_only"}
	if len(skill.Tools) != len(wantTools) {
		t.Fatalf("路径遍历技能工具 = %v, want %v", skill.Tools, wantTools)
	}
	for i, want := range wantTools {
		if skill.Tools[i] != want {
			t.Fatalf("路径遍历技能工具 = %v, want %v", skill.Tools, wantTools)
		}
	}
	steps := strings.Join(skill.Steps, " ")
	if !strings.Contains(steps, "仅作为越界读取待复核信号") || !strings.Contains(steps, "不把结构签名直接当作任意文件读取") {
		t.Fatalf("路径遍历技能必须保留结构签名与任意文件读取的边界: %v", skill.Steps)
	}
}

func TestSecuritySkillGuidesAPISurfaceAsReadOnlyDiscovery(t *testing.T) {
	skill, ok := GetSecuritySkill("api_discovery")
	if !ok {
		t.Fatal("missing api_discovery skill")
	}
	wantTools := []string{"api_surface", "web_surface", "param_probe", "http_replay", "http_probe"}
	if len(skill.Tools) != len(wantTools) {
		t.Fatalf("API 发现技能工具 = %v, want %v", skill.Tools, wantTools)
	}
	for i, want := range wantTools {
		if skill.Tools[i] != want {
			t.Fatalf("API 发现技能工具 = %v, want %v", skill.Tools, wantTools)
		}
	}
	steps := strings.Join(skill.Steps, " ")
	if !strings.Contains(steps, "只读探测") || !strings.Contains(steps, "不代表实际可达、可未授权访问或存在漏洞") {
		t.Fatalf("API 发现技能必须保留只读契约发现与可达性/漏洞结论的边界: %v", skill.Steps)
	}
}

func TestSecuritySkillGuidesCrlfProbeAsHeaderSignalOnly(t *testing.T) {
	skill, ok := GetSecuritySkill("http_response_splitting")
	if !ok {
		t.Fatal("missing http_response_splitting skill")
	}
	wantTools := []string{"crlf_probe", "http_replay", "manual_only"}
	if len(skill.Tools) != len(wantTools) {
		t.Fatalf("CRLF 注入技能工具 = %v, want %v", skill.Tools, wantTools)
	}
	for i, want := range wantTools {
		if skill.Tools[i] != want {
			t.Fatalf("CRLF 注入技能工具 = %v, want %v", skill.Tools, wantTools)
		}
	}
	steps := strings.Join(skill.Steps, " ")
	if !strings.Contains(steps, "正文反射或传输错误不算命中") || !strings.Contains(steps, "复核头处理边界") {
		t.Fatalf("CRLF 注入技能必须保留证据边界: %v", skill.Steps)
	}
}

func TestSecuritySkillToolAdapter(t *testing.T) {
	sys := NewToolSystem(nil)
	adapter := sys.securitySkillAdapter()
	call := func(args map[string]any) (any, error) {
		v, raw, err := adapter(context.Background(), args)
		if err == nil && raw != nil {
			t.Fatal("advisory skill adapter must not emit raw command output")
		}
		return v, err
	}
	v, err := call(map[string]any{"action": "list", "stage": "recon"})
	if err != nil {
		t.Fatal(err)
	}
	out := v.(map[string]any)
	if out["total"] != 54 || out["count"] != 8 {
		t.Fatalf("unexpected recon index: %+v", out)
	}
	for _, item := range out["skills"].([]SecuritySkill) {
		if item.Steps != nil || item.Tools != nil {
			t.Fatalf("list must stay compact: %+v", item)
		}
	}
	v, err = call(map[string]any{"action": "get", "id": "sql_injection"})
	if err != nil || v.(map[string]any)["skill"].(SecuritySkill).ID != "sql_injection" {
		t.Fatalf("get failed: %v %+v", err, v)
	}
	v, err = call(map[string]any{"action": "recommend", "stage": "vulnerability", "query": "ssrf", "limit": 3})
	if err != nil || v.(map[string]any)["count"].(int) < 1 {
		t.Fatalf("recommend failed: %v %+v", err, v)
	}
	for _, args := range []map[string]any{
		{"action": "get", "id": "missing"},
		{"action": "get"},
		{"action": "recommend", "limit": 11},
		{"action": "recommend", "limit": 0},
		{"action": "delete"},
	} {
		if _, err := call(args); !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("args %v: want ErrParamInvalid, got %v", args, err)
		}
	}
	// End-to-end through the public suggestion executor, not only the closure.
	sys.RegisterBuiltins()
	res, err := sys.ExecuteSuggestion(context.Background(), toolTask(), ToolSuggestion{Source: "test", Tool: "security_skill", Args: map[string]any{"action": "get", "id": "webshell_mgmt"}})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("execute security_skill: %v %+v", err, res)
	}
	if !strings.Contains(fmt.Sprint(res.ParsedOutput), "remote_session") {
		t.Fatalf("execution lost detailed steps: %+v", res)
	}
}
