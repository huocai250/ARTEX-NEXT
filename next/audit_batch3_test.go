package next

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// 审计第三批 5/6/25：五项开关名实——session 恒开带说明、
// tool_exec 说明只管外部执行器，无 CRITICAL 第六项。
func TestDefaultOffSwitchesTruthful(t *testing.T) {
	sw := DefaultOffSwitches()
	if len(sw) != 5 {
		t.Fatalf("应为五项开关, got %d", len(sw))
	}
	byID := map[string]DefaultOffSwitch{}
	for _, s := range sw {
		byID[s.ID] = s
		if s.DefaultOff {
			t.Fatalf("%s 不应默认关", s.ID)
		}
	}
	if _, ok := byID["critical"]; ok {
		t.Fatal("CRITICAL 开关不应存在")
	}
	if !strings.Contains(byID["session"].Note, "恒开") {
		t.Fatalf("session 须明示恒开: %q", byID["session"].Note)
	}
	if !strings.Contains(byID["tool_exec"].Note, "适配器照常") {
		t.Fatalf("tool_exec 须明示只管外部执行器: %q", byID["tool_exec"].Note)
	}
}

// session 未接线时状态也恒开；toggle 明确 409 并说明恒开。
func TestSessionSwitchAlwaysOnReporting(t *testing.T) {
	api := &SystemAPI{}
	req := httptest.NewRequest(http.MethodGet, "/api/next/systems", nil)
	rec := httptest.NewRecorder()
	api.listSystems(rec, req)
	var out struct {
		DefaultOff []struct {
			ID         string `json:"id"`
			Enabled    bool   `json:"enabled"`
			Toggleable bool   `json:"toggleable"`
			Note       string `json:"note"`
		} `json:"default_off"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, it := range out.DefaultOff {
		if it.ID == "session" && (!it.Enabled || it.Note == "") {
			t.Fatalf("session 应恒开且带说明: %+v", it)
		}
	}
	// 接线后 session Toggle 为空 -> 409 且说明恒开，不说改 env 重启。
	sw := DefaultOffSwitches()
	for i := range sw {
		if sw[i].ID == "session" {
			sw[i].Enabled = func() bool { return true }
		}
	}
	api2 := &SystemAPI{DefaultOff: sw}
	req2 := httptest.NewRequest(http.MethodPost, "/api/next/systems/default-off/session/toggle",
		strings.NewReader(`{"enabled":false}`))
	req2.SetPathValue("id", "session")
	rec2 := httptest.NewRecorder()
	api2.toggleDefaultOff(rec2, req2)
	if rec2.Code != http.StatusConflict || !strings.Contains(rec2.Body.String(), "恒开") {
		t.Fatalf("session toggle 应 409 说明恒开: %d %s", rec2.Code, rec2.Body.String())
	}
}

// 审计第三批 33/工具健康：适配器平台无关、坏路径与执行器状态如实。
func TestToolHealthTruthful(t *testing.T) {
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	// 无外部路径：适配器健康（Termux/android 亦然，口径不查平台）。
	if ok, msg := sys.Health("port_scan"); !ok {
		t.Fatalf("适配器应健康: %s", msg)
	}
	// SetExecEnabled 保留为兼容 API，但外置执行器保持可用；适配器仍健康。
	sys.SetExecEnabled(false)
	if !sys.ExecEnabled() {
		t.Fatal("兼容开关不得静默关闭外部执行器")
	}
	if ok, _ := sys.Health("vuln_scan"); !ok {
		t.Fatal("执行器关时适配器仍应健康")
	}
	// 坏外部路径 + 执行器开：不健康并说明不回退。
	bad := NewToolSystem(nil)
	defs := ApplyToolPathsFromEnv(BuiltinTools(), func(k string) string {
		if k == "ARTEX_NEXT_TOOL_PORT_SCAN_PATH" {
			return "/nonexistent/nmap-xyz"
		}
		return ""
	})
	if err := bad.registerDefs(defs); err != nil {
		t.Fatal(err)
	}
	bad.SetExecEnabled(true)
	ok, msg := bad.Health("port_scan")
	if ok || !strings.Contains(msg, "不回退") {
		t.Fatalf("坏路径+执行器开应不健康并说明: %v %s", ok, msg)
	}
	// 外部执行器不能通过兼容开关关闭，坏路径必须持续明确报告为不健康，
	// 不能向调用方误报“走适配器健康”。
	bad.SetExecEnabled(false)
	ok, msg = bad.Health("port_scan")
	if ok || !strings.Contains(msg, "未找到") || !strings.Contains(msg, "不回退") {
		t.Fatalf("兼容开关不应掩盖无效外部路径，仍须说明不回退: %v %s", ok, msg)
	}
	// 无适配器外部工具：使用当前平台真实存在的可执行文件验证健康口径，
	// 避免把 Linux 的 /bin/true 假设带到 Windows。
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ext := NewToolSystem(nil)
	if err := ext.RegisterDef(ToolDef{
		Name: "ext_tool", Category: "custom", Risk: RiskLow,
		Path: executable, Argv: []string{"ext_tool"},
	}); err != nil {
		t.Fatal(err)
	}
	ext.SetExecEnabled(true)
	if ok, msg := ext.Health("ext_tool"); !ok {
		t.Fatalf("无适配器+路径存在且执行器可用应健康: %s", msg)
	}
}

// 审计第三批 7/27：session 审计回调真触发；工具执行审计落库。
func TestSessionAuditCallbackFires(t *testing.T) {
	var events []SessionAuditEvent
	m := NewSessionManager(SessionConfig{
		Audit: func(ev SessionAuditEvent) { events = append(events, ev) },
	})
	if _, err := m.CreateSession(context.Background(), CreateSessionRequest{Target: "10.0.0.1", Purpose: "test"}); err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("session 审计回调应触发（此前为空实现）")
	}
	if events[0].Time.IsZero() {
		t.Fatal("审计事件应带时间")
	}
}

type fakeAuditStore struct{ recs []ToolAuditRecord }

func (f *fakeAuditStore) SaveToolAudit(_ context.Context, rec ToolAuditRecord) error {
	f.recs = append(f.recs, rec)
	return nil
}

func TestToolExecutionAuditStored(t *testing.T) {
	sys := NewToolSystem(nil)
	store := &fakeAuditStore{}
	sys.AuditStore = store
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: "t1"}
	if _, err := sys.ExecuteSuggestion(context.Background(), task, ToolSuggestion{
		Source: "manual", Tool: "dns_lookup", Target: "example.com",
	}); err != nil {
		// DNS 可能无网：执行失败也应落审计，只查记录存在。
		t.Logf("execute err (ok in offline env): %v", err)
	}
	if len(store.recs) != 1 {
		t.Fatalf("工具执行应落一条审计, got %d", len(store.recs))
	}
	if store.recs[0].ToolName != "dns_lookup" || store.recs[0].TaskID != "t1" {
		t.Fatalf("审计记录字段不对: %+v", store.recs[0])
	}
	// 参数校验拒绝也落审计。
	if _, err := sys.ExecuteSuggestion(context.Background(), task, ToolSuggestion{
		Source: "manual", Tool: "dns_lookup", Target: "bad target!",
	}); err == nil {
		t.Fatal("坏目标应被参数校验拒绝")
	}
	if len(store.recs) != 2 || store.recs[1].Status != "denied" {
		t.Fatalf("拒绝应落审计: %+v", store.recs)
	}
}

// 审计第三批 39/40：env 布尔/数值无效回退（警告不改变返回值口径）。
func TestEnvParsingFallbacks(t *testing.T) {
	get := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	if !ExecEnabledFromEnv(get(map[string]string{"ARTEX_NEXT_TOOL_EXEC": "yes"})) {
		t.Fatal("tool_exec=yes 应开")
	}
	if ExecEnabledFromEnv(get(map[string]string{"ARTEX_NEXT_TOOL_EXEC": "off"})) {
		t.Fatal("tool_exec=off 应关")
	}
	if !ExecEnabledFromEnv(get(map[string]string{"ARTEX_NEXT_TOOL_EXEC": "garbage"})) {
		t.Fatal("tool_exec 垃圾值应回默认开")
	}
	if n := DiscoveryMaxHostsFromEnv(get(map[string]string{"ARTEX_NEXT_DISCOVERY_MAX_HOSTS": "abc"})); n != 256 {
		t.Fatalf("discovery 垃圾值应回 256, got %d", n)
	}
	if n := MaxAdviceFromEnv(get(map[string]string{"ARTEX_NEXT_MAX_ADVICE": "-3"})); n != 12 {
		t.Fatalf("max_advice 负数应回 12, got %d", n)
	}
}

// 保留项：pending_approvals 是公开 API 兼容字段，保留且恒显式返回 0，
// 不能因 omitempty 在零值时消失，导致旧客户端把“字段缺失”误读为未知状态。
func TestPendingApprovalsCompatibilityFieldExplicitZero(t *testing.T) {
	b, err := json.Marshal(PipelineResult{TaskID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"pending_approvals":0`) {
		t.Fatalf("pending_approvals 应显式为 0: %s", b)
	}
}
