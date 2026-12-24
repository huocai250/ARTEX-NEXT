// Guard 误拒回归：代码属性链不当域名、本地 subprocess
// 查工具不当网络写、范围内真实目标脚本 scoped_auto 放行。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestExtractTargetsCodeAttributesNotDomains(t *testing.T) {
	code := "import subprocess, os, sys\n" +
		"r = subprocess.run(['where', 'curl'], capture_output=True)\n" +
		"print(r.returncode, r.stdout, r.stderr)\n" +
		"print(os.path, sys.argv, resp.text, resp.status_code)\n" +
		"site = 'www.hbu.edu.cn'\n"
	targets := ExtractTargets(code)
	joined := strings.Join(targets, ",")
	if strings.Contains(joined, "returncode") || strings.Contains(joined, "stdout") ||
		strings.Contains(joined, "os.path") || strings.Contains(joined, "sys.argv") ||
		strings.Contains(joined, "resp.text") {
		t.Fatalf("代码属性链被误提取为目标: %v", targets)
	}
	if !strings.Contains(joined, "www.hbu.edu.cn") {
		t.Fatalf("真实域名未提取: %v", targets)
	}
	// URL / host:port 形态未知后缀仍提取（fail-closed 不变）。
	if got := ExtractTargets("curl https://evil.zzz/x"); len(got) != 1 {
		t.Fatalf("URL 目标应提取: %v", got)
	}
}

func guardFPgate() *LegacyGate {
	return &LegacyGate{
		Scope: Scope{Domains: []string{"hbu.edu.cn", "hebut.edu.cn"}},
		Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		},
	}
}

func TestLocalSubprocessWhichScriptPasses(t *testing.T) {
	dir := t.TempDir()
	repair7Write(t, dir, "which1.py",
		"import subprocess, shutil\n"+
			"for t in ['curl', 'nmap', 'sqlmap']:\n"+
			"    r = subprocess.run(['where', t], capture_output=True)\n"+
			"    print(t, r.returncode, shutil.which(t))\n")
	g := guardFPgate()
	wd := WithLegacyWorkDir(context.Background(), dir)
	if err := g.Check(wd, "bash", "python which1.py"); err != nil {
		t.Fatalf("本地查工具脚本不应被拒: %v", err)
	}
}

func TestInScopeSocketScriptScopedAutoPasses(t *testing.T) {
	dir := t.TempDir()
	repair7Write(t, dir, "probe.py",
		"import socket, ssl, subprocess\n"+
			"site = 'www.hbu.edu.cn'\n"+
			"s = socket.create_connection((site, 443))\n"+
			"r = subprocess.run(['where', 'curl'], capture_output=True)\n"+
			"print(r.returncode)\n")
	g := guardFPgate()
	g.Mode = NewExecutionModeManager(ModeScopedAuto)
	wd := WithLegacyWorkDir(context.Background(), dir)
	if err := g.Check(wd, "bash", "python probe.py"); err != nil {
		t.Fatalf("范围内真实目标脚本 scoped_auto 应放行: %v", err)
	}
	// 越界真实目标仍拒。
	repair7Write(t, dir, "out.py",
		"import socket\ns = socket.create_connection(('www.evil.com', 443))\n")
	if err := g.Check(wd, "bash", "python out.py"); err == nil {
		t.Fatal("越界目标脚本应拒绝")
	}
}
