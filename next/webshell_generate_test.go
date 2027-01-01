package next

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestWebShellGenerateRuntimeTemplates(t *testing.T) {
	token := "art_Test-Key.2026_0123456789abcdef"
	digestSum := sha256.Sum256([]byte(token))
	digest := hex.EncodeToString(digestSum[:])

	cases := []struct {
		language string
		ext      string
		markers  []string
	}{
		{
			language: "php", ext: ".php",
			markers: []string{"<?php", "declare(strict_types=1);", "HTTP_X_ARTEX_KEY", "hash_equals(", "proc_open", "shell_exec", "passthru", "disable_functions", "ART_MAX_TRANSFER", "unknown_action", "proof_algorithm", "HMAC-SHA256", "hash_hmac('sha256', $challenge, $expected)"},
		},
		{
			language: "jsp", ext: ".jsp",
			markers: []string{"<%@ page", "private static boolean artAuthorize(", "MessageDigest.getInstance(\"SHA-256\")", "new ProcessBuilder(", "redirectErrorStream(true)", "Files.readAllBytes(", "Files.write(", "unknown_action", "%>", "proof_algorithm", "HMAC-SHA256", "Mac.getInstance(\"HmacSHA256\")", "artProof(challenge)"},
		},
		{
			language: "aspx", ext: ".aspx",
			markers: []string{"<%@ Page Language=\"C#\"", "static bool ArtAuthorize(", "SHA256.Create()", "new ProcessStartInfo(", "RedirectStandardOutput = true", "File.ReadAllBytes(", "File.WriteAllBytes(", "unknown_action", "</script>", "proof_algorithm", "HMAC-SHA256", "new HMACSHA256(Encoding.ASCII.GetBytes(AuthDigest))", "ArtProof(challenge)"},
		},
	}

	seenNames := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.language, func(t *testing.T) {
			got, findings, err := webshellGenerateReal(context.Background(), map[string]any{"language": tc.language, "access_token": token})
			if err != nil {
				t.Fatal(err)
			}
			result, ok := got.(map[string]any)
			if !ok {
				t.Fatalf("结果类型错误: %T", got)
			}
			code, _ := result["output"].(string)
			if code == "" {
				t.Fatal("没有生成脚本正文")
			}
			if strings.Contains(code, token) || strings.Contains(code, "{{AUTH_DIGEST}}") {
				t.Fatal("产物不应包含明文令牌或未替换的摘要占位符")
			}
			if !strings.Contains(code, digest) {
				t.Fatal("产物未嵌入调用方令牌的 SHA-256 摘要")
			}
			for _, marker := range tc.markers {
				if !strings.Contains(code, marker) {
					t.Errorf("%s 模板缺少 %q", tc.language, marker)
				}
			}
			artifactSum := sha256.Sum256([]byte(code))
			if result["artifact_sha256"] != hex.EncodeToString(artifactSum[:]) {
				t.Fatal("artifact_sha256 与正文不一致")
			}
			if result["artifact_bytes"] != len([]byte(code)) {
				t.Fatal("artifact_bytes 与正文不一致")
			}
			if result["language"] != tc.language || result["runtime"] == "" || result["max_transfer_bytes"] != webShellMaxTransferBytes {
				t.Fatalf("运行元数据不完整: %#v", result)
			}
			filename, _ := result["filename"].(string)
			if !strings.HasSuffix(filename, tc.ext) || seenNames[filename] {
				t.Fatalf("文件名未按语言区分: %q", filename)
			}
			seenNames[filename] = true
			if len(findings) != 1 {
				t.Fatalf("应返回一条产物审计 finding，实际 %d", len(findings))
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), token) {
				t.Fatal("序列化结果泄露明文令牌")
			}
			notes, _ := result["tailoring_notes"].([]string)
			if len(notes) < 5 {
				t.Fatalf("缺少运行时适配/限制说明: %#v", result["tailoring_notes"])
			}
			joinedNotes := strings.Join(notes, "\n")
			if tc.language == "php" && (!strings.Contains(joinedNotes, "proc_open") || !strings.Contains(joinedNotes, "disable_functions")) {
				t.Fatal("PHP 说明应写清命令函数回退顺序及运行时策略限制")
			}
			if tc.language == "jsp" && !strings.Contains(joinedNotes, "cmd.exe") {
				t.Fatal("JSP 说明应写清跨平台命令适配")
			}
			if tc.language == "aspx" && !strings.Contains(joinedNotes, "标准输出") {
				t.Fatal("ASPX 说明应标明仅捕获标准输出")
			}
		})
	}
}

func TestWebShellGenerateDefaultsAndValidation(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef"
	got, _, err := webshellGenerateReal(context.Background(), map[string]any{"language": "PHP", "access_token": token})
	if err != nil {
		t.Fatal(err)
	}
	if got.(map[string]any)["language"] != "php" {
		t.Fatal("language 应规范化为小写")
	}
	if got.(map[string]any)["language_source"] != "explicit" || got.(map[string]any)["language_confidence"] != "high" {
		t.Fatal("显式语言应标记为高置信 explicit，而不是伪称指纹推断")
	}
	got, _, err = webshellGenerateReal(context.Background(), map[string]any{"access_token": token})
	if err != nil {
		t.Fatal(err)
	}
	if got.(map[string]any)["language"] != "php" {
		t.Fatal("省略 language 时默认应为 php")
	}
	if got.(map[string]any)["language_source"] != "fallback" || got.(map[string]any)["language_confidence"] != "low" {
		t.Fatal("没有运行时线索时必须明确标记为低置信 PHP 回退")
	}

	longToken := strings.Repeat("a", 129)
	cases := []struct {
		name string
		args map[string]any
	}{
		{"令牌过短", map[string]any{"language": "php", "access_token": "short-token"}},
		{"令牌过长", map[string]any{"language": "php", "access_token": longToken}},
		{"令牌非法字符", map[string]any{"language": "jsp", "access_token": "valid-length-but-has-!"}},
		{"令牌含控制字符", map[string]any{"language": "aspx", "access_token": "valid-length-token\nheader"}},
		{"不支持的语言", map[string]any{"language": "bash", "access_token": token}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := webshellGenerateReal(context.Background(), tc.args); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应返回 ErrParamInvalid，实际 %v", err)
			}
		})
	}

	// 工具定义不能把令牌展开到外部 argv。
	found := false
	for _, def := range BuiltinTools() {
		if def.Name != "webshell_generate" {
			continue
		}
		found = true
		for _, arg := range def.Argv {
			if strings.Contains(arg, "access_token") {
				t.Fatal("access_token 不应进入 argv")
			}
		}
	}
	if !found {
		t.Fatal("BuiltinTools 缺少 webshell_generate")
	}
}

func TestWebShellGenerateInfersRuntimeFromObservedHints(t *testing.T) {
	const marker = "art_hint_private_marker_7f3a"
	cases := []struct {
		name       string
		hints      string
		wantLang   string
		wantConf   string
		wantLabels []string
	}{
		{"PHP响应头", "Server: Apache/2.4; X-Powered-By: PHP/8.3.2", "php", "high", []string{"php"}},
		{"PHP框架与Cookie名", "WordPress 6.6; cookie name PHPSESSID", "php", "high", []string{"wordpress", "phpsessid"}},
		{"JSESSIONID不会误判为Java语言", "JavaScript frontend; PHPSESSID", "php", "high", []string{"phpsessid"}},
		{"Java Servlet栈", "Server: Apache-Coyote/1.1; JSESSIONID cookie", "jsp", "high", []string{"apache-coyote", "jsessionid"}},
		{"ASP.NET响应头", "X-AspNet-Version: 4.0.30319; ASP.NET_SessionId", "aspx", "high", []string{"asp.net"}},
		{"仅IIS弱线索", "Server: Microsoft-IIS/10.0", "aspx", "medium", []string{"microsoft-iis"}},
		{"IIS上明确PHP优先PHP", "Microsoft-IIS/10.0; X-Powered-By: PHP/8.2", "php", "high", []string{"php"}},
		{"未知线索低置信回退", "Server: nginx; framework: mystery", "php", "low", []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hints := tc.hints + "; debug_marker=" + marker
			got, findings, err := webshellGenerateReal(context.Background(), map[string]any{"runtime_hints": hints})
			if err != nil {
				t.Fatal(err)
			}
			m := got.(map[string]any)
			wantSource := "runtime_hints"
			if tc.wantConf == "low" {
				wantSource = "fallback"
			}
			if m["language"] != tc.wantLang || m["language_source"] != wantSource || m["language_confidence"] != tc.wantConf {
				t.Fatalf("运行时选择异常: language=%v source=%v confidence=%v", m["language"], m["language_source"], m["language_confidence"])
			}
			if gotLabels := strings.Join(m["language_evidence"].([]string), ","); gotLabels != strings.Join(tc.wantLabels, ",") {
				t.Fatalf("证据标签=%q，期望 %q", gotLabels, strings.Join(tc.wantLabels, ","))
			}
			payload, err := json.Marshal(map[string]any{"result": m, "findings": findings})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(payload), marker) || strings.Contains(string(payload), tc.hints) {
				t.Fatal("生成结果或 findings 不得回显原始 runtime_hints")
			}
			artifactID := m["artifact_id"].(string)
			webShellArtifactVault.Lock()
			artifact, ok := webShellArtifactVault.items[artifactID]
			webShellArtifactVault.Unlock()
			if !ok || artifact.Language != tc.wantLang {
				t.Fatal("所选运行时应绑定到短期 artifact")
			}
		})
	}
}

func TestWebShellGenerateRuntimeSelectionGuards(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef"
	// 显式选择是操作员/规划者对自动推断的覆盖，不应被 hints 中的其他栈劫持。
	got, _, err := webshellGenerateReal(context.Background(), map[string]any{
		"language": "php", "runtime_hints": "X-AspNet-Version: 4.0.30319; JSESSIONID", "access_token": token,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := got.(map[string]any)
	if m["language"] != "php" || m["language_source"] != "explicit" || len(m["language_evidence"].([]string)) != 0 {
		t.Fatalf("显式语言不应被 hints 覆盖: %#v", m)
	}

	webShellArtifactVault.Lock()
	before := len(webShellArtifactVault.items)
	webShellArtifactVault.Unlock()
	for _, tc := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"PHP与Java冲突", map[string]any{"language": "auto", "runtime_hints": "X-Powered-By: PHP/8.2; JSESSIONID"}, "冲突"},
		{"Java与ASP.NET冲突", map[string]any{"runtime_hints": "Tomcat; X-AspNet-Version: 4.0"}, "冲突"},
		{"非UTF8", map[string]any{"language": "auto", "runtime_hints": string([]byte{0xff, 0xfe})}, "UTF-8"},
		{"超长hints", map[string]any{"language": "auto", "runtime_hints": strings.Repeat("x", webShellRuntimeHintsMaxBytes+1)}, "1024"},
		{"显式模式也拒绝超长hints", map[string]any{"language": "php", "runtime_hints": strings.Repeat("x", webShellRuntimeHintsMaxBytes+1)}, "1024"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _, err := webshellGenerateReal(context.Background(), tc.args); !errors.Is(err, ErrParamInvalid) || got != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("应返回 ErrParamInvalid 且说明 %q，实际 got=%v err=%v", tc.want, got, err)
			}
		})
	}
	webShellArtifactVault.Lock()
	after := len(webShellArtifactVault.items)
	webShellArtifactVault.Unlock()
	if after != before {
		t.Fatalf("拒绝的选择不得创建 artifact 或消耗随机凭证: before=%d after=%d", before, after)
	}

	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("webshell_generate")
	if !ok {
		t.Fatal("未注册 webshell_generate")
	}
	if _, err := ValidateArgs(def, map[string]any{"language": "auto", "runtime_hints": "X-Powered-By: PHP/8.2"}); err != nil {
		t.Fatalf("合法自动适配参数应通过 Schema: %v", err)
	}
	if _, err := ValidateArgs(def, map[string]any{"runtime_hints": strings.Repeat("x", webShellRuntimeHintsMaxBytes+1)}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("Schema 应拒绝超长 runtime_hints，实际 %v", err)
	}
}

func TestWebShellGenerateCreatesVaultBoundRandomCredential(t *testing.T) {
	seen := map[string]bool{}
	for _, language := range []string{"php", "jsp", "aspx"} {
		t.Run(language, func(t *testing.T) {
			got, findings, err := webshellGenerateReal(context.Background(), map[string]any{"language": language})
			if err != nil {
				t.Fatal(err)
			}
			result := got.(map[string]any)
			if result["access_token_generated"] != true {
				t.Fatalf("省略令牌应回报由服务端生成: %#v", result["access_token_generated"])
			}
			artifactID, _ := result["artifact_id"].(string)
			if !webShellArtifactIDPattern.MatchString(artifactID) {
				t.Fatalf("artifact_id 格式错误: %q", artifactID)
			}
			artifact, ok := webShellArtifactVault.get(artifactID)
			if !ok {
				t.Fatal("生成结果未在短期产物库中登记")
			}
			if !webShellAccessToken.MatchString(artifact.Token) || len(artifact.Token) != 43 || seen[artifact.Token] {
				t.Fatal("自动生成的访问令牌长度不足、字符非法或发生重复")
			}
			seen[artifact.Token] = true
			raw, err := base64.RawURLEncoding.DecodeString(artifact.Token)
			if err != nil || len(raw) != 32 {
				t.Fatalf("自动令牌不是 256 位随机值: len=%d err=%v", len(raw), err)
			}
			sum := sha256.Sum256([]byte(artifact.Token))
			digest := hex.EncodeToString(sum[:])
			code, _ := result["output"].(string)
			if artifact.Digest != result["artifact_sha256"] || !strings.Contains(code, digest) || strings.Contains(code, artifact.Token) {
				t.Fatal("产物与产物库的摘要或凭证绑定不一致")
			}
			encoded, _ := json.Marshal(result)
			if strings.Contains(string(encoded), artifact.Token) || strings.Contains(string(encoded), `"access_token"`) {
				t.Fatal("生成结果泄露自动令牌或将其写回计划输入")
			}
			if len(findings) != 1 {
				t.Fatalf("应返回一条产物 finding: %v", findings)
			}
		})
	}
}

func TestWebShellToolRegisteredAndSurvivesOutputRedaction(t *testing.T) {
	token := "art_Audit_Check-Key_0123456789"
	sys := NewToolSystem(nil)
	audit := &memAudit{}
	sys.AuditStore = audit
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("webshell_generate")
	if !ok {
		t.Fatal("未注册 webshell_generate")
	}
	if def.Category != "post" || def.Risk != RiskHigh || def.OutputFormat != "json" || def.ExecMode != "adapter" {
		t.Fatalf("工具元数据不符合预期: %#v", def)
	}
	if healthy, _ := sys.Health("webshell_generate"); !healthy {
		t.Fatal("内置生成适配器应 healthy")
	}
	if got, err := ValidateArgs(def, map[string]any{"language": "bash", "access_token": token}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("注册参数校验应拒绝未知 language: %v (%v)", got, err)
	}
	if _, err := ValidateArgs(def, map[string]any{"language": "php", "access_token": "tiny"}); !errors.Is(err, ErrParamInvalid) {
		t.Fatal("注册参数校验应拒绝弱/短令牌")
	}

	args := map[string]any{"language": "php", "access_token": token}
	res, err := sys.execute(context.Background(), nil, "test", def, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("执行失败: %#v", res)
	}
	parsed, ok := res.ParsedOutput.(map[string]any)
	if !ok {
		t.Fatalf("ParsedOutput 类型错误: %T", res.ParsedOutput)
	}
	code, _ := parsed["output"].(string)
	if code == "" || !strings.Contains(code, "<?php") || !strings.Contains(code, "unknown_action") {
		t.Fatal("经过输出脱敏后生成正文损坏")
	}
	if strings.Contains(code, "***") || strings.Contains(code, token) {
		t.Fatal("生成正文被脱敏改写或泄露了明文令牌")
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(res.RawOutput), &raw); err != nil {
		t.Fatalf("RawOutput 应为有效 JSON: %v", err)
	}
	if raw["output"] != code {
		t.Fatal("RawOutput 与 ParsedOutput 的生成正文不一致")
	}
	if res.OutputBytes <= 0 {
		t.Fatal("OutputBytes 应记录实际输出长度")
	}
	if len(audit.recs) != 1 {
		t.Fatalf("应写入一条审计，实际 %d", len(audit.recs))
	}
	rec := audit.recs[0]
	if rec.ToolName != "webshell_generate" || strings.Contains(rec.RawOutput, token) {
		t.Fatal("审计记录异常或泄露明文令牌")
	}
	for _, k := range rec.ArgKeys {
		if strings.Contains(k, token) || (k != "access_token" && k != "language") {
			t.Fatalf("审计 ArgKeys 异常: %v", rec.ArgKeys)
		}
	}
}
