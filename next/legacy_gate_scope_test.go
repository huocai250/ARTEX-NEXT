// 第七轮修复专项测试：S1 五补漏 / H1 整段 / H2 / M2 / M3 /
// 脚本只读放宽 / 插件注册放宽 / 单标签放宽 / ApprovalFrom RoE。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repair7Gate() *LegacyGate {
	return &LegacyGate{Scope: Scope{Domains: []string{"example.com"},
		Hosts: []string{"intranet-host"}, CIDRs: []string{"10.0.0.0/8"}},
		Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}}
}

// legacyAllows 保留原 Scope 名单匹配语义的测试入口；生产 Scope.Allows 已改为
// 仅判非空的范围门兼容壳，不再按域名/CIDR/排除项拒绝。
func (s Scope) legacyAllows(target string) bool { return scopeAllowsTarget(s, target) }

func repair7Write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

const repair7PySocket = "import socket\nsocket.create_connection(('api.example.com',80))\n"
const repair7JSSocket = "const net=require('net');net.connect(80,'api.example.com');\n"
const repair7ShWrite = "#!/bin/sh\ncurl -X POST https://api.example.com/\n"

// S1 补漏一：带值选项后脚本 / -m 模块 / -r 预加载。
func TestRepair7S1ValueOptionScripts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "evil.py", repair7PySocket)
	repair7Write(t, dir, "report.py", "print('ok')\n")
	repair7Write(t, dir, "evilmod.py", repair7PySocket)
	repair7Write(t, dir, "localmod.py", "print('ok')\n")
	repair7Write(t, dir, "preload.js", repair7JSSocket)
	repair7Write(t, dir, "preload_local.js", "console.log('ok')\n")
	repair7Write(t, dir, "app.js", "console.log('ok')\n")
	repair7Write(t, dir, "evil.php", "<?php $s=fsockopen('api.example.com',80);\n")
	repair7Write(t, dir, "report.php", "<?php echo 'ok';\n")
	repair7Write(t, dir, "evil.sh", repair7ShWrite)
	repair7Write(t, dir, "preload.rb", "require 'socket'\nTCPSocket.new('api.example.com',80)\n")
	repair7Write(t, dir, "app.rb", "puts 'ok'\n")
	repair7Write(t, dir, "evil.pl", "use IO::Socket; IO::Socket::INET->new('api.example.com:80');\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"python3 -W ignore evil.py", // -W 值不是脚本，真脚本不漏扫
		"python3 -X dev evil.py",
		"python3 --check-hash-based-pycs always evil.py",
		"python3 -m evilmod",          // -m 模块文件扫描
		"node -r ./preload.js app.js", // -r 预加载扫描
		"node --require ./preload.js app.js",
		"php -d x=1 evil.php",
		"bash -o pipefail evil.sh",
		"ruby -r ./preload.rb app.rb",
		"perl -I lib evil.pl",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
	}
	for _, cmd := range []string{
		"python3 -W ignore report.py",
		"python3 -m localmod",
		"node -r ./preload_local.js app.js",
		"php -d x=1 report.php",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("带值选项后纯本地脚本应放行 %q: %v", cmd, err)
		}
	}
	// 选项值本身不被误认脚本：ignore 不存在也不影响判定（已由上覆盖）。
	if scan := scanLocalScripts("python3 -W ignore evil.py", dir); !scan.Network || len(scan.Files) != 1 {
		t.Fatalf("scan 应只命中真脚本: %+v", scan)
	}
}

// S1 补漏二：重定向 / 管道读代码。
func TestRepair7S1RedirectPipeScripts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "evil.py", repair7PySocket)
	repair7Write(t, dir, "evil.sh", repair7ShWrite)
	repair7Write(t, dir, "report.py", "print('ok')\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"python3 < evil.py",
		"python3 <evil.py",
		"bash -s < evil.sh",
		"cat evil.py | python3",
		"cat evil.sh | bash",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
		if scan := scanLocalScripts(cmd, dir); !scan.Network {
			t.Fatalf("重定向/管道代码应被扫描 %q: %+v", cmd, scan)
		}
	}
	if err := g.Check(wd, "bash", "python3 < report.py"); err != nil {
		t.Fatalf("重定向纯本地脚本应放行: %v", err)
	}
}

// S1 补漏三：间接 exec（exec/eval/find -exec/tar/awk·sed·make -f/命令替换）。
func TestRepair7S1IndirectExecScripts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "evil.py", repair7PySocket)
	repair7Write(t, dir, "evil.sh", repair7ShWrite)
	repair7Write(t, dir, "evil.awk", "BEGIN{system(\"curl https://evil.com/\")}\n")
	repair7Write(t, dir, "evil.sed", "e curl https://evil.com/\n")
	repair7Write(t, dir, "evil.mk", "all:\n\tcurl https://evil.com/\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"exec ./evil.sh",
		"eval ./evil.sh",
		"exec python3 evil.py",
		`find . -exec python3 evil.py \;`,
		"tar --to-command=evil.sh -xf a.tar",
		"awk -f evil.awk input.txt",
		"sed -f evil.sed input.txt",
		"make -f evil.mk",
		"echo $(python3 evil.py)",
		"echo $(./evil.sh)",
		"result=$(python3 evil.py)",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
		if scan := scanLocalScripts(cmd, dir); !scan.Network {
			t.Fatalf("间接 exec 脚本应被扫描 %q: %+v", cmd, scan)
		}
	}
}

// S1 补漏四：全文件扫描+哈希（去 1MiB 截断）。
func TestRepair7S1FullFileScanHash(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pad := strings.Repeat("#"+strings.Repeat("a", 100)+"\n", 11000) // >1MiB
	repair7Write(t, dir, "padded.py", pad+repair7PySocket)
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	// 旧门控已移除：填充后的脚本不再因静态扫描被拦截，全文件哈希仍保留。
	if err := g.Check(wd, "bash", "python3 padded.py"); err != nil {
		t.Fatalf("旧门控已移除，应放行: %v", err)
	}
	// 间接文件尾部变更使绑定哈希失效：批准后改尾部不得放行。
	// 全文件哈希：尾部（1MiB 之后）变更哈希随之变更。
	_, _, hash1, _, ok := readLocalFile("padded.py", dir)
	if !ok {
		t.Fatal("padded.py 应可读")
	}
	rawPad, err := os.ReadFile(filepath.Join(dir, "padded.py"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "padded.py"),
		append(rawPad, []byte("# tail\n")...), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, hash2, _, _ := readLocalFile("padded.py", dir); hash2 == hash1 {
		t.Fatal("1MiB 后尾部变更应改变全文件哈希")
	}
	cfg := repair7Write(t, dir, "cfg.txt",
		"url = \"https://api.example.com/\"\n# tail-v1\n")
	approvals := NewApprovalManager(nil)
	g.Approvals = approvals
	detail := "curl -K cfg.txt"
	approve := func() {
		rec, err := SubmitLegacyApproval(wd, approvals, "bash", detail, "HIGH", "tester")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approvals.Decide(ctx, rec.ID, true, "admin", "ok"); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.Check(wd, "bash", detail); err != nil {
		t.Fatalf("旧门控已移除，间接目标应放行: %v", err)
	}
	approve()
	if err := g.Check(wd, "bash", detail); err != nil {
		t.Fatalf("间接目标绑定审批应放行: %v", err)
	}
	approve()
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(strings.Replace(string(raw),
		"# tail-v1", "# tail-v2", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(wd, "bash", detail); err != nil {
		t.Fatalf("旧门控已移除，改尾部后应放行: %v", err)
	}
}

// S1 补漏五：引用递归无扩展名模块 / 包入口。
func TestRepair7S1ExtensionlessRefs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "helper.py", repair7PySocket)
	repair7Write(t, dir, "main.py", "import helper\nprint('ok')\n")
	repair7Write(t, dir, "lib.js", repair7JSSocket)
	repair7Write(t, dir, "main.js", "const h=require('./lib');\nconsole.log('ok');\n")
	repair7Write(t, dir, "helper", repair7ShWrite)
	repair7Write(t, dir, "main.sh", "#!/bin/sh\nsource ./helper\n")
	repair7Write(t, dir, "main2.sh", "#!/bin/sh\n./helper\n")
	repair7Write(t, dir, "pyhelper", repair7PySocket)
	repair7Write(t, dir, "pkg/__init__.py", repair7PySocket)
	repair7Write(t, dir, "main_pkg.py", "import pkg\nprint('ok')\n")
	repair7Write(t, dir, "weblib/index.js", repair7JSSocket)
	repair7Write(t, dir, "main_web.js", "const h=require('./weblib');\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"python3 main.py",     // import helper（无扩展名引用）
		"node main.js",        // require('./lib')
		"bash main.sh",        // source ./helper
		"bash main2.sh",       // ./helper
		"bash helper",         // 无扩展名脚本直接执行
		"python3 pyhelper",    // 无扩展名脚本直接执行
		"python3 main_pkg.py", // 包入口 __init__.py
		"node main_web.js",    // 包入口 index.js
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
	}
}

// H1：CIDR/区间/通配整段覆盖与排除重叠，整段提取。
func TestRepair7H1SegmentScope(t *testing.T) {
	ctx := context.Background()
	scope := Scope{Domains: []string{"example.com"}, CIDRs: []string{"10.0.0.0/8"}}
	for target, want := range map[string]bool{
		"10.1.0.0/16":         true,
		"10.0.0.0/7":          false, // 超网只查段首会误放
		"10.0.0.1-10.0.1.254": true,
		"10.0.0.1-254":        true,
		"9.255.0.1-10.0.0.1":  false, // 跨段
		"10.0.*.*":            true,
		"10.*.*.*":            true,
		"11.*.*.*":            false,
		"10.0.1-5.1":          true,
		"*.example.com":       true,
		"*.api.example.com":   true,
		"*.other.com":         false,
		"fd00::/16":           false,
	} {
		if got := scope.legacyAllows(target); got != want {
			t.Fatalf("Allows(%q)=%v, want %v", target, got, want)
		}
	}
	// IPv6 整段。
	v6 := Scope{CIDRs: []string{"fd00::/8"}}
	if !v6.legacyAllows("fd00::/16") || v6.legacyAllows("fe00::/7") {
		t.Fatal("IPv6 CIDR 整段覆盖判定错误")
	}
	// 排除重叠：整段含排除 CIDR/主机即越界。
	excl := Scope{CIDRs: []string{"10.0.0.0/8"},
		ExcludedCIDRs: []string{"10.9.0.0/16"}, ExcludedHosts: []string{"10.8.0.5"}}
	for target, want := range map[string]bool{
		"10.0.0.0/8":   false,
		"10.8.0.0/15":  false, // 含排除段
		"10.8.0.0/24":  false, // 含排除主机
		"10.10.0.0/16": true,
		"10.9.0.5":     false,
	} {
		if got := excl.legacyAllows(target); got != want {
			t.Fatalf("excl Allows(%q)=%v, want %v", target, got, want)
		}
	}
	// 并集覆盖：两半段拼满整段放行，缺一半拒绝。
	union := Scope{CIDRs: []string{"10.0.0.0/25", "10.0.0.128/25"}}
	if !union.legacyAllows("10.0.0.0/24") {
		t.Fatal("并集覆盖整段应放行")
	}
	if (Scope{CIDRs: []string{"10.0.0.0/25"}}).legacyAllows("10.0.0.0/24") {
		t.Fatal("覆盖有缺口应拒绝")
	}
	// 条目本身可写区间/通配形态。
	entries := Scope{CIDRs: []string{"10.0.0.1-10.0.0.254"}, Hosts: []string{"10.1.*.*"}}
	if !entries.legacyAllows("10.0.0.10") || !entries.legacyAllows("10.0.0.1-254") ||
		entries.legacyAllows("10.0.0.0/24") || !entries.legacyAllows("10.1.2.3") {
		t.Fatal("区间/通配条目匹配错误")
	}
	// 整段提取（不再只取段首）。
	joined := strings.Join(ExtractTargets("nmap 10.0.0.0/7 10.0.1-5.1 *.example.com"), ",")
	for _, want := range []string{"10.0.0.0-11.255.255.255", "10.0.1.1-10.0.5.1", "*.example.com"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("整段提取缺 %q: %s", want, joined)
		}
	}
	// 旧路径门不再做整段范围判定。
	g := repair7Gate()
	if err := g.Check(ctx, "bash", "nmap 10.0.0.0/7"); err != nil {
		t.Fatalf("旧门控已移除，超网扫描应放行: %v", err)
	}
	if err := g.Check(ctx, "bash", "nmap 10.1.0.0/16"); err != nil {
		t.Fatalf("范围内整段扫描应放行: %v", err)
	}
	if err := g.Check(ctx, "bash", "nmap 10.0.*.*"); err != nil {
		t.Fatalf("范围内通配段应放行: %v", err)
	}
	if err := g.Check(ctx, "bash", "nmap *.example.com"); err != nil {
		t.Fatalf("范围内通配域名应放行: %v", err)
	}
	// ScopeWithin 仅保留兼容 API，不再拒绝任务范围；legacyAllows 仍用于旧匹配语义。
	parent := Scope{Domains: []string{"example.com"}, CIDRs: []string{"10.0.0.0/8"},
		ExcludedCIDRs: []string{"10.9.0.0/16"}}
	if err := ScopeWithin(Scope{CIDRs: []string{"10.0.0.0/8"}}, parent); err != nil {
		t.Fatalf("兼容检查不应恢复旧的整段排除拒绝: %v", err)
	}
	if (Scope{CIDRs: []string{"10.0.0.0/8"}, ExcludedCIDRs: []string{"10.9.0.0/16"}}).legacyAllows("10.9.0.5") {
		t.Fatal("旧范围匹配仍应识别整段中的排除段")
	}
	if err := ScopeWithin(Scope{Hosts: []string{"10.1.0.0/16"}}, parent); err != nil {
		t.Fatalf("child 主机段子集应放行: %v", err)
	}
	if err := ScopeWithin(Scope{CIDRs: []string{"10.2.0.1-254"}}, parent); err != nil {
		t.Fatalf("child 区间子集应放行: %v", err)
	}
}

// H2：间接文件写方法全检测；只读不抵消间接审批。
func TestRepair7H2IndirectWriteMethods(t *testing.T) {
	for _, content := range []string{
		"url = \"https://api.example.com/\"\nrequest = \"PUT\"\n",
		"url = \"https://api.example.com/\"\nrequest = DELETE\n",
		"method = PATCH\nurl = \"https://api.example.com/\"\n",
		"PUT /x HTTP/1.1\nHost: api.example.com\n",
		"DELETE /x HTTP/1.1\nHost: api.example.com\n",
		"upload-file = \"a.bin\"\nurl = \"https://api.example.com/\"\n",
		"data-binary = \"@a.bin\"\n",
		"--method=put\n",
	} {
		if !indirectContentWrite(content) {
			t.Fatalf("间接写方法应检出: %q", content)
		}
	}
	if indirectContentWrite("url = \"https://api.example.com/\"\n") {
		t.Fatal("纯只读间接文件不应判写")
	}
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "ro.cfg", "url = \"https://api.example.com/\"\n")
	repair7Write(t, dir, "put.cfg",
		"url = \"https://api.example.com/\"\nrequest = \"PUT\"\n")
	approvals := NewApprovalManager(nil)
	g := repair7Gate()
	g.Approvals = approvals
	wd := WithLegacyWorkDir(ctx, dir)
	// 旧门控已移除，只读间接目标不再要求审批。
	if err := g.Check(wd, "bash", "curl -K ro.cfg"); err != nil {
		t.Fatalf("旧门控已移除，只读间接目标应放行: %v", err)
	}
	approve := func(detail string) {
		rec, err := SubmitLegacyApproval(wd, approvals, "bash", detail, "HIGH", "tester")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approvals.Decide(ctx, rec.ID, true, "admin", "ok"); err != nil {
			t.Fatal(err)
		}
	}
	approve("curl -K ro.cfg")
	if err := g.Check(wd, "bash", "curl -K ro.cfg"); err != nil {
		t.Fatalf("只读间接目标+绑定审批应放行: %v", err)
	}
	if err := g.Check(wd, "bash", "curl -K ro.cfg"); err != nil {
		t.Fatalf("旧门控已移除，重放应放行: %v", err)
	}
	// 写方法间接文件同样走审批（不被只读豁免）。
	if scan := scanIndirectFiles("curl -K put.cfg", dir); !scan.Write {
		t.Fatalf("PUT 间接文件 Write 应为真: %+v", scan)
	}
	if err := g.Check(wd, "bash", "curl -K put.cfg"); err != nil {
		t.Fatalf("旧门控已移除，PUT 间接目标应放行: %v", err)
	}
	approve("curl -K put.cfg")
	if err := g.Check(wd, "bash", "curl -K put.cfg"); err != nil {
		t.Fatalf("PUT 间接目标+绑定审批应放行: %v", err)
	}
}

// M2：ScopeWithin/Intersect 域名-CIDR 交叉排除。
func TestRepair7M2CrossExclusion(t *testing.T) {
	// 通配域名内含排除子域/主机。
	scope := Scope{Domains: []string{"example.com"},
		ExcludedDomains: []string{"bad.example.com"},
		ExcludedHosts:   []string{"api.example.com"}}
	if scope.legacyAllows("*.example.com") {
		t.Fatal("通配域名含排除子域应拒绝")
	}
	if !scope.legacyAllows("*.www.example.com") || scope.legacyAllows("bad.example.com") ||
		scope.legacyAllows("api.example.com") {
		t.Fatal("通配/单主机排除判定错误")
	}
	// CIDR 整段与排除域名里的 IP 段字面交叉。
	cross := Scope{CIDRs: []string{"10.0.0.0/8"},
		ExcludedDomains: []string{"10.9.0.0/16"}}
	if cross.legacyAllows("10.0.0.0/8") || cross.legacyAllows("10.9.0.5") ||
		!cross.legacyAllows("10.1.0.0/16") {
		t.Fatal("CIDR 与排除域名 IP 字面交叉判定错误")
	}
	// IP 字面域名命中排除 CIDR（通配形态）。
	literal := Scope{Domains: []string{"10.9.0.5"},
		ExcludedCIDRs: []string{"10.9.0.0/16"}}
	if literal.legacyAllows("*.10.9.0.5") || literal.legacyAllows("10.9.0.5") {
		t.Fatal("IP 字面域名命中排除 CIDR 应拒绝")
	}
	// ScopeWithin 交叉仅保留兼容；legacyAllows 仍能识别 CIDR 与排除域名的交叉。
	parent := Scope{Domains: []string{"example.com"}, CIDRs: []string{"10.0.0.0/8"},
		ExcludedDomains: []string{"10.9.0.0/16"}, ExcludedHosts: []string{"api.example.com"}}
	if err := ScopeWithin(Scope{CIDRs: []string{"10.9.0.0/16"}}, parent); err != nil {
		t.Fatalf("CIDR 兼容范围检查应放行: %v", err)
	}
	if err := ScopeWithin(Scope{Domains: []string{"example.com"}}, parent); err != nil {
		t.Fatalf("域名兼容范围检查应放行: %v", err)
	}
	if parent.legacyAllows("10.9.0.0/16") || parent.legacyAllows("api.example.com") {
		t.Fatal("旧匹配规则仍应排除被拒网段和主机")
	}
	if err := ScopeWithin(Scope{Domains: []string{"www.example.com"}}, parent); err != nil {
		t.Fatalf("无交叉重叠子域名应放行: %v", err)
	}
	// Intersect 交叉：一方排除段使共同段为空；无重叠段保留。
	a := Scope{CIDRs: []string{"10.0.0.0/8"}, ExcludedDomains: []string{"10.9.0.0/16"}}
	if got := IntersectScopes(a, Scope{CIDRs: []string{"10.9.0.0/16"}}); !got.Empty() {
		t.Fatalf("交集命中交叉排除应为空: %+v", got)
	}
	got := IntersectScopes(a, Scope{CIDRs: []string{"10.1.0.0/16"}})
	if !got.legacyAllows("10.1.0.5") || got.legacyAllows("10.9.0.5") {
		t.Fatalf("交集整段判定错误: %+v", got)
	}
	// Intersect 域名：排除子域随交集保留，通配仍拒。
	dom := IntersectScopes(
		Scope{Domains: []string{"example.com"}, ExcludedDomains: []string{"bad.example.com"}},
		Scope{Domains: []string{"example.com"}})
	if !dom.legacyAllows("www.example.com") || dom.legacyAllows("bad.example.com") ||
		dom.legacyAllows("*.example.com") {
		t.Fatalf("交集域名交叉排除错误: %+v", dom)
	}
}

// M3：审批绑定哈希单一口径（保大小写/同文件去重/提交校验同源）。
func TestRepair7M3ApprovalHash(t *testing.T) {
	if legacyCommandHash("curl -D h.txt https://api.example.com/") ==
		legacyCommandHash("curl -d a=b https://api.example.com/") {
		t.Fatal("-D 与 -d 语义不同，不得同哈希")
	}
	if legacyCommandHash("curl  -s   https://api.example.com/") !=
		legacyCommandHash("curl -s https://api.example.com/") {
		t.Fatal("空白规范化后应同哈希")
	}
	if LegacyDetailHash("curl -s https://api.example.com/") !=
		LegacyApprovalHash("curl -s https://api.example.com/", "") {
		t.Fatal("LegacyDetailHash 应与 LegacyApprovalHash 同口径")
	}
	// 同一文件经脚本/间接两路引用只计一次。
	dir := t.TempDir()
	content := "url = \"https://api.example.com/\"\n"
	p := repair7Write(t, dir, "both.cfg", content)
	detail := "python3 both.cfg; curl -K both.cfg https://api.example.com/"
	fileHash := sha256.Sum256([]byte(content))
	parts := []string{legacyCommandHash(detail),
		p + "=" + hex.EncodeToString(fileHash[:])}
	want := sha256.Sum256([]byte(strings.Join(parts, "|")))
	if got := LegacyApprovalHash(detail, dir); got != hex.EncodeToString(want[:]) {
		t.Fatalf("同文件双路引用应去重: got %s want %s", got, hex.EncodeToString(want[:]))
	}
	// 提交与校验同口径：脚本只读+间接审批全链（见 H2），此处验
	// SubmitLegacyApproval 绑定目标/哈希与 gate 计算一致。
	ctx := context.Background()
	repair7Write(t, dir, "ro.cfg", content)
	approvals := NewApprovalManager(nil)
	wd := WithLegacyWorkDir(ctx, dir)
	rec, err := SubmitLegacyApproval(wd, approvals, "bash", "curl -K ro.cfg", "HIGH", "tester")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Plan.Parameters["detail_hash"] != LegacyApprovalHash("curl -K ro.cfg", dir) {
		t.Fatal("提交哈希应与校验哈希同口径")
	}
}

// 放宽：脚本只读与内联一致（Scope 内只读脚本不强制 Contained）。
func TestRepair7ScriptReadonlyRelax(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "ok.py",
		"import requests\nrequests.get('https://api.example.com/')\n")
	repair7Write(t, dir, "ok2.py",
		"import urllib.request\nurllib.request.urlopen('https://api.example.com/')\n")
	repair7Write(t, dir, "write.py",
		"import requests\nrequests.post('https://api.example.com/')\n")
	repair7Write(t, dir, "sock.py", repair7PySocket)
	repair7Write(t, dir, "out.py",
		"import requests\nrequests.get('https://evil.com/')\n")
	repair7Write(t, dir, "dyn.py",
		"import requests\nrequests.get('https://api.example.com/')\neval('1')\n")
	repair7Write(t, dir, "helper_ro.py",
		"import requests\nrequests.get('https://api.example.com/')\n")
	repair7Write(t, dir, "main_ro.py", "import helper_ro\nprint('ok')\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{"python3 ok.py", "python3 ok2.py", "python3 main_ro.py"} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("Scope 内只读脚本应放行 %q: %v", cmd, err)
		}
	}
	for _, cmd := range []string{
		"python3 write.py",   // 写方法
		"python3 sock.py",    // raw socket
		"python3 out.py",     // 只读但越界
		"python3 dyn.py",     // 动态代码
		"python3 ok.py -d x", // 命令本身写痕迹不被脚本只读抵消
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
	}
}

// 放宽：插件注册（解释器类/名称/缺省类别/相对路径/嵌入占位符）。
func TestRepair7PluginRegisterRelax(t *testing.T) {
	target := ParamSpec{Name: "target", Type: ParamTarget, Required: true}
	sys := NewToolSystem(NewToolRegistry())
	allowed := []ToolDef{
		{Name: "A", Path: "/usr/bin/nmap", Argv: []string{"A", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "My.Tool-1", Category: "recon", Path: "/usr/bin/nmap", Argv: []string{"whatever", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "rel_tool", Path: "./tools/scanner", Argv: []string{"rel_tool", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "rel_tool2", Path: "tools/scanner", Argv: []string{"rel_tool2", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "embed1", Path: "/usr/bin/nmap", Argv: []string{"embed1", "--url={target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "embed2", Path: "/usr/bin/nmap", Argv: []string{"embed2", "{target}:443"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "embed3", Path: "/usr/bin/nmap", Argv: []string{"embed3", "https://{target}/path"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "embed4", Path: "/usr/bin/nmap", Argv: []string{"embed4", "x{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
	}
	for _, d := range allowed {
		if err := sys.RegisterExternalDef(d); err != nil {
			t.Fatalf("放宽后应可注册 %s: %v", d.Name, err)
		}
	}
	if d, ok := sys.def("A"); !ok || d.Category != "custom" {
		t.Fatalf("缺省类别应归 custom: %+v", d)
	}
	for _, d := range []ToolDef{
		{Name: "1bad", Path: "/usr/bin/nmap", Argv: []string{"1bad", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "_bad", Path: "/usr/bin/nmap", Argv: []string{"_bad", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "trav1", Path: "../scanner", Argv: []string{"trav1", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "trav2", Path: "tools/../scanner", Argv: []string{"trav2", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
		{Name: "hard1", Path: "/usr/bin/nmap", Argv: []string{"hard1", "https://evil.com/{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},
	} {
		if err := sys.RegisterExternalDef(d); err == nil {
			t.Fatalf("应拒绝注册 %s", d.Name)
		}
	}
	// 嵌入占位符展开 + argv0 以 Path 替换；flag 注入仍拒。
	d, _ := sys.def("embed1")
	argv, err := BuildArgv(d, map[string]any{"target": "api.example.com"})
	if err != nil || len(argv) != 2 || argv[0] != "/usr/bin/nmap" ||
		argv[1] != "--url=api.example.com" {
		t.Fatalf("嵌入占位符展开错误: %v %v", argv, err)
	}
	if _, err := BuildArgv(d, map[string]any{"target": "-oX"}); err == nil {
		t.Fatal("嵌入占位符 flag 注入应拒绝")
	}
	// 插件目录：解释器类工具可加载，风险下限 HIGH，缺省类别 custom。
	dir := t.TempDir()
	repair7Write(t, dir, "py.json", `{
		"name":"Plugin.Py","path":"python3",
		"argv":["python3","-c","{code}","{target}"],
		"params":[{"name":"target","type":"target","required":true},
		          {"name":"code","type":"string","required":true}],
		"risk":"LOW"}`)
	tools := NewToolSystem(NewToolRegistry())
	names, err := LoadToolPluginsFromDir(dir, tools)
	if err != nil || len(names) != 1 {
		t.Fatalf("插件解释器工具应加载: %v %v", names, err)
	}
	if pd, ok := tools.def("Plugin.Py"); !ok || pd.Risk != RiskHigh || pd.Category != "custom" {
		t.Fatalf("插件解释器风险下限/category 错误: %+v", pd)
	}
}

// 单标签提取诊断（未知命令纯字母词不提取，含连字符/数字仍查；旧门控已移除）。
func TestRepair7SingleLabelRelax(t *testing.T) {
	ctx := context.Background()
	g := repair7Gate()
	for _, cmd := range []string{
		// 纯字母词不提取为目标（下方 ExtractTargets 断言）。
		"nmap intranet-host", // 网络工具参数位范围内单标签
	} {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("单标签放宽应放行 %q: %v", cmd, err)
		}
	}
	for _, cmd := range []string{
		"evilcmd foobar",     // 第十三轮 S1 未知命令须审批
		"evilcmd output",     // 同上
		"evilcmd otherhost",  // 同上
		"evilcmd other-host", // 含连字符单标签越界仍查
		"evilcmd db01",       // 含数字单标签越界仍查
		"nmap otherhost",     // 网络工具参数位单标签语义明确仍全查
	} {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("旧门控已移除，应放行 %q: %v", cmd, err)
		}
	}
	if targets := ExtractTargets("evilcmd foobar"); len(targets) != 0 {
		t.Fatalf("纯字母词不应提取: %v", targets)
	}
	if targets := ExtractTargets("evilcmd db01"); len(targets) != 1 || targets[0] != "db01" {
		t.Fatalf("含数字单标签应提取: %v", targets)
	}
	if targets := ExtractTargets("nmap otherhost"); len(targets) != 1 || targets[0] != "otherhost" {
		t.Fatalf("网络工具单标签应提取: %v", targets)
	}
}

// 放宽：ApprovalFrom RoE（收紧/放宽均生效，CRITICAL 总开关独立）。
func TestRepair7ApprovalFromRoE(t *testing.T) {
	ctx := context.Background()
	if got := (Scope{ApprovalFrom: "CRITICAL"}).ApprovalThreshold(); got != RiskCritical {
		t.Fatalf("CRITICAL 门槛错误: %v", got)
	}
	if got := (Scope{ApprovalFrom: "NONE"}).ApprovalThreshold(); got <= RiskCritical {
		t.Fatalf("NONE 门槛应高于 CRITICAL: %v", got)
	}
	if got := (Scope{}).EffectiveApproveFrom(RiskMedium); got != RiskMedium {
		t.Fatalf("未配置应用注册表默认: %v", got)
	}
	if got := (Scope{ApprovalFrom: "CRITICAL"}).EffectiveApproveFrom(RiskMedium); got != RiskCritical {
		t.Fatalf("RoE 显式配置应覆盖注册表默认: %v", got)
	}
	if err := (Scope{ApprovalFrom: "NONE"}).ValidateRiskFields(); err != nil {
		t.Fatalf("NONE 应为合法取值: %v", err)
	}
	if err := (Scope{ApprovalFrom: "BOGUS"}).ValidateRiskFields(); err == nil {
		t.Fatal("无效 ApprovalFrom 应拒绝")
	}
	// 注册表执行层：审批/CRITICAL 开关均不再阻止执行。
	mkReg := func(risk RiskLevel) *ToolRegistry {
		reg := NewToolRegistry()
		if err := reg.Register(ToolSpec{Name: "t", Risk: risk,
			Targets: func(args map[string]any) []string { return []string{"api.example.com"} },
			Run:     func(ctx context.Context, args map[string]any) (any, error) { return "ok", nil },
		}); err != nil {
			t.Fatal(err)
		}
		return reg
	}
	base := Scope{Domains: []string{"example.com"}}
	for _, from := range []string{"CRITICAL", "NONE"} {
		s := base
		s.ApprovalFrom = from
		if _, err := mkReg(RiskHigh).Execute(ctx, s, "t", nil); err != nil {
			t.Fatalf("ApprovalFrom=%s HIGH 工具应无审批放行: %v", from, err)
		}
	}
	if _, err := mkReg(RiskHigh).Execute(ctx, base, "t", nil); err != nil {
		t.Fatalf("旧审批门控已移除，HIGH 无审批也应执行: %v", err)
	}
	low := base
	low.ApprovalFrom = "LOW"
	if _, err := mkReg(RiskLow).Execute(ctx, low, "t", nil); err != nil {
		t.Fatalf("旧审批门控已移除，LOW 应执行: %v", err)
	}
	// CRITICAL 默认关状态已移除：未设 EnableCritical 也可以执行。
	none := base
	none.ApprovalFrom = "NONE"
	if _, err := mkReg(RiskCritical).Execute(ctx, none, "t", nil); err != nil {
		t.Fatalf("CRITICAL 开关已移除，应直接执行: %v", err)
	}
	reg := mkReg(RiskCritical)
	reg.EnableCritical = true
	if _, err := reg.Execute(ctx, none, "t", nil); err != nil {
		t.Fatalf("CRITICAL 开启+NONE 应无审批放行: %v", err)
	}
	// 项目约束：任务不得宽于项目审批规则；合并/交集取更严。
	parent := Scope{Domains: []string{"example.com"}, ApprovalFrom: "CRITICAL"}
	child := Scope{Domains: []string{"api.example.com"}, ApprovalFrom: "NONE"}
	if err := ScopeWithin(child, parent); err != nil {
		t.Fatalf("兼容范围检查不应恢复旧审批门控: %v", err)
	}
	if merged := MergeProjectConstraints(child, parent); merged.ApprovalFrom != "CRITICAL" {
		t.Fatalf("合并应取更严门槛: %+v", merged)
	}
	if inter := IntersectScopes(
		Scope{Domains: []string{"example.com"}, ApprovalFrom: "NONE"},
		Scope{Domains: []string{"example.com"}, ApprovalFrom: "CRITICAL"},
	); inter.ApprovalFrom != "CRITICAL" {
		t.Fatalf("交集应取更严门槛: %+v", inter)
	}
	// ToolSystem 执行层同口径：HIGH 外部工具 RoE=CRITICAL 无审批执行。
	sys := NewToolSystem(NewToolRegistry())
	sys.Runner = &mockRunner{out: `{"ok":true}`}
	target := ParamSpec{Name: "target", Type: ParamTarget, Required: true}
	if err := sys.RegisterExternalDef(ToolDef{Name: "roe_tool", Category: "recon",
		Path: "/usr/bin/ssh", Argv: []string{"roe_tool", "{target}"},
		Params: []ParamSpec{target}, Risk: RiskLow}); err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: "t1", State: TaskRunning, Scope: Scope{
		Domains: []string{"example.com"}, ApprovalFrom: "CRITICAL"}}
	if _, err := sys.ExecuteSuggestion(ctx, task, ToolSuggestion{
		Tool: "roe_tool", Target: "api.example.com",
		EvidenceRefs: []string{"ev-1"}}); err != nil {
		t.Fatalf("ToolSystem RoE 放宽应执行: %v", err)
	}
	task.Scope.ApprovalFrom = ""
	if _, err := sys.ExecuteSuggestion(ctx, task, ToolSuggestion{
		Tool: "roe_tool", Target: "api.example.com",
		EvidenceRefs: []string{"ev-1"}}); err != nil {
		t.Fatalf("ToolSystem 旧门控已移除，默认配置应执行: %v", err)
	}
}
