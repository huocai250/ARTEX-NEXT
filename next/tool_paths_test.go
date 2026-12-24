// 工具路径接线测试（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"os/exec"
	"strings"
	"testing"
)

func fakeEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestToolEnvKey(t *testing.T) {
	cases := map[string]string{
		"port_scan":   "ARTEX_NEXT_TOOL_PORT_SCAN_PATH",
		"vuln_scan":   "ARTEX_NEXT_TOOL_VULN_SCAN_PATH",
		"http-probe2": "ARTEX_NEXT_TOOL_HTTP_PROBE2_PATH",
	}
	for name, want := range cases {
		if got := ToolEnvKey(name); got != want {
			t.Errorf("ToolEnvKey(%q)=%q want %q", name, got, want)
		}
	}
}

func TestApplyToolPathsFromEnv(t *testing.T) {
	defs := BuiltinTools()
	env := fakeEnv(map[string]string{
		"ARTEX_NEXT_TOOL_PORT_SCAN_PATH":  "/usr/local/bin/nmap",
		"ARTEX_NEXT_TOOL_VULN_SCAN_PATH":  "  /opt/scanner  ",
		"ARTEX_NEXT_TOOL_DNS_LOOKUP_PATH": "   ", // 空白=未配置
	})
	out := ApplyToolPathsFromEnv(defs, env)
	byName := map[string]ToolDef{}
	for _, d := range out {
		byName[d.Name] = d
	}
	if byName["port_scan"].Path != "/usr/local/bin/nmap" {
		t.Fatalf("port_scan 路径未覆盖: %+v", byName["port_scan"])
	}
	if byName["vuln_scan"].Path != "/opt/scanner" {
		t.Fatalf("vuln_scan 路径应去空白: %q", byName["vuln_scan"].Path)
	}
	if byName["dns_lookup"].Path != "" || byName["http_probe"].Path != "" {
		t.Fatal("未配置的工具 Path 应保持原样")
	}
	// 入参不被修改。
	for _, d := range defs {
		if d.Path != "" {
			t.Fatalf("入参被修改: %s Path=%q", d.Name, d.Path)
		}
	}
	// 覆盖后 BuildArgv 以新路径为 argv[0]。
	argv, err := BuildArgv(byName["port_scan"], map[string]any{"target": "127.0.0.1", "ports": "80"})
	if err != nil || argv[0] != "/usr/local/bin/nmap" {
		t.Fatalf("BuildArgv 应使用覆盖路径: %v err=%v", argv, err)
	}
}

func TestExecEnabledFromEnv(t *testing.T) {
	// 第九轮 M2：默认开，off/false/0/no 显式关。
	for v, want := range map[string]bool{
		"on": true, "ON": true, " on ": true, "true": true, "1": true,
		"off": false, "": true, "0": false, "false": false, "no": false,
	} {
		if got := ExecEnabledFromEnv(fakeEnv(map[string]string{"ARTEX_NEXT_TOOL_EXEC": v})); got != want {
			t.Errorf("ARTEX_NEXT_TOOL_EXEC=%q -> %v want %v", v, got, want)
		}
	}
	if !ExecEnabledFromEnv(fakeEnv(nil)) {
		t.Fatal("未配置应默认开（第九轮 M2）")
	}
}

func TestDiscoverTools(t *testing.T) {
	echoPath, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("本机无 echo，跳过可用路径用例")
	}
	defs := []ToolDef{
		{Name: "echo_tool", Category: "test", Path: echoPath, ExecMode: "command", OutputFormat: "text"},
		{Name: "missing_tool", Category: "test", Path: "/nonexistent/definitely-not-here-xyz", ExecMode: "command", OutputFormat: "text"},
		{Name: "unset_tool", Category: "test", ExecMode: "command", OutputFormat: "text"},
	}
	got := DiscoverTools(defs)
	if len(got) != 3 {
		t.Fatalf("应返回 3 条: %+v", got)
	}
	if !got[0].Available || got[0].ResolvedPath == "" || !strings.HasPrefix(got[0].Health, "ok") {
		t.Fatalf("echo 应可用: %+v", got[0])
	}
	if got[1].Available || got[1].Health == "" || got[1].ResolvedPath != "" {
		t.Fatalf("不存在路径应 unavailable: %+v", got[1])
	}
	if got[2].Available {
		t.Fatalf("无路径应 unavailable: %+v", got[2])
	}
}

func TestDiscoverToolsFromEnv(t *testing.T) {
	echoPath, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("本机无 echo")
	}
	env := fakeEnv(map[string]string{"ARTEX_NEXT_TOOL_PORT_SCAN_PATH": echoPath})
	got := DiscoverToolsFromEnv(BuiltinTools(), env)
	byName := map[string]ToolDiscovery{}
	for _, d := range got {
		byName[d.Name] = d
	}
	if !byName["port_scan"].Available || byName["port_scan"].Path != echoPath {
		t.Fatalf("env 覆盖后 port_scan 应可用: %+v", byName["port_scan"])
	}
	if byName["vuln_scan"].Available {
		t.Fatalf("未配置 vuln_scan 应 unavailable: %+v", byName["vuln_scan"])
	}
}

func TestDiscoverToolsAlternativeAndVersion(t *testing.T) {
	echoPath, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("本机无 echo")
	}
	defs := []ToolDef{
		{Name: "scanner_a", Category: "vuln", Version: "2.1", Path: echoPath, ExecMode: "command", OutputFormat: "text"},
		{Name: "scanner_b", Category: "vuln", Version: "1.0", Path: "/nonexistent/xyz", ExecMode: "command", OutputFormat: "text"},
		{Name: "lonely", Category: "unique", Version: "0.9", ExecMode: "command", OutputFormat: "text"},
	}
	got := DiscoverTools(defs)
	if got[0].Version != "2.1" || got[0].Alternative != "" {
		t.Fatalf("可用工具应带版本且无替代: %+v", got[0])
	}
	if got[1].Alternative != "兼容工具: scanner_a" {
		t.Fatalf("同类别不可用应给兼容工具替代: %+v", got[1])
	}
	if got[2].Alternative == "" {
		t.Fatalf("无兼容工具应给远程 Worker 替代: %+v", got[2])
	}
}
