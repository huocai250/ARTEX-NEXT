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
	// 范围门控已移除：越界真实目标也不再由 LegacyGate 拒绝。
	repair7Write(t, dir, "out.py",
		"import socket\ns = socket.create_connection(('www.evil.com', 443))\n")
	if err := g.Check(wd, "bash", "python out.py"); err != nil {
		t.Fatalf("范围门控已移除，越界目标脚本应放行: %v", err)
	}
}

func TestExtractTargetsSingleLabelCodeWordsNotTargets(t *testing.T) {
	// sys 单标签误拒回归：代码模块名/变量/切片/字典键形态
	// 不当目标，只认 URL、真实域名、IP 与工具参数位单标签。
	cases := map[string]string{
		"host-var":  "import sys\nhost = 'www.hbu.edu.cn'\nprint(sys.argv)\n",
		"slice":     "import sys\ndata = open('x','rb').read()\nprint(data[sys:2])\n",
		"userhost":  "import sys\ns = 'admin@sys'\n",
		"hostport":  "import sys\ns = 'sys:443'\n",
		"curl-list": "import sys, subprocess\nr = subprocess.run(['curl','-s',sys.argv[1]])\n",
		"assign":    "import sys\nhost = sys\n",
		"dict-key":  "import sys\nports = {'sys':443, 'os':80}\n",
		"argparse":  "import argparse, sys\np.add_argument('--host', default='x')\nprint(sys.argv)\n",
		"target-eq": "import sys\ncmd = 'tool --host=sys'\n",
		"mk-like":   "import base64, sys\ntools = ['curl','nmap']\nfor t in tools:\n    print(t, sys.platform)\n",
	}
	for name, code := range cases {
		for _, tg := range ExtractTargets(code) {
			if tg == "sys" || tg == "host" || tg == "print" || tg == "os" {
				t.Fatalf("%s: 代码单标签被误提取为目标 %q（全部 %v）", name, tg, ExtractTargets(code))
			}
		}
	}
	// 真实目标仍提取：域名、IP、含数字内网主机 host:port、
	// localhost、工具参数位单标签、shell -c 内工具单标签。
	must := map[string]string{
		"curl https://www.hbu.edu.cn/x": "www.hbu.edu.cn",
		"curl 10.1.2.3":                 "10.1.2.3",
		"curl db01:5432":                "db01",
		"curl localhost:8787":           "localhost",
		"nmap otherhost":                "otherhost",
		"bash -c 'curl otherhost'":      "otherhost",
		"ssh admin@db01":                "db01",
		"dig @resolver1 example.com":    "resolver1",
	}
	for cmd, want := range must {
		found := false
		for _, tg := range ExtractTargets(cmd) {
			if tg == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%q 应提取目标 %q，实际 %v", cmd, want, ExtractTargets(cmd))
		}
	}
	// 脚本内真实工具行单标签仍提取查 Scope。
	if got := ExtractTargets("#!/bin/sh\ncurl intranet-host\n"); len(got) != 1 || got[0] != "intranet-host" {
		t.Fatalf("脚本内工具行单标签应提取: %v", got)
	}
}

func TestSysScriptPassesGate(t *testing.T) {
	// 用户场景：mk.py/load.py 含 sys 与工具名清单，范围内
	// 真实目标脚本 scoped_auto 应放行，不再报目标 sys。
	dir := t.TempDir()
	repair7Write(t, dir, "mk.py",
		"import base64, sys\n"+
			"host = 'www.hbu.edu.cn'\n"+
			"tools = ['curl','nmap','sqlmap']\n"+
			"data = open('src_main.txt','rb').read()\n"+
			"print(host, sys.platform, data[sys:2] if False else len(data))\n")
	repair7Write(t, dir, "load.py",
		"import socket, ssl, sys\n"+
			"site = 'www.hbu.edu.cn'\n"+
			"s = socket.create_connection((site, 443))\n"+
			"print(sys.argv)\n")
	g := guardFPgate()
	g.Mode = NewExecutionModeManager(ModeScopedAuto)
	wd := WithLegacyWorkDir(context.Background(), dir)
	if err := g.Check(wd, "bash", "python mk.py && python load.py 0"); err != nil {
		t.Fatalf("含 sys 的范围内脚本不应被拒: %v", err)
	}
	// 范围门控已移除：越界真实域名同样放行。
	repair7Write(t, dir, "out2.py",
		"import socket, sys\ns = socket.create_connection(('www.evil.com', 443))\nprint(sys.argv)\n")
	if err := g.Check(wd, "bash", "python out2.py"); err != nil {
		t.Fatalf("范围门控已移除，越界目标脚本应放行: %v", err)
	}
	// 范围门控已移除：无可校验目标不再因旧门控失败。
	if err := g.Check(wd, "bash", "curl myhost:8080"); err != nil {
		t.Fatalf("范围门控已移除，无可校验目标应放行: %v", err)
	}
}
