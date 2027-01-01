package next

import (
	"fmt"
	"strings"
)

// probeFollowUp 把主动探针观察到的信号交给下一步验证方法卡。
// 它复用 vulnFollowUp 的输出契约，但不会把信号升级为漏洞结论；
// 已执行过的探针本身不再作为建议工具，避免自动闭环原地重复请求。
func probeFollowUp(skillID, priority, reason, boundary string, tools []string) (vulnFollowUp, bool) {
	if _, ok := GetSecuritySkill(skillID); !ok {
		return vulnFollowUp{}, false
	}
	return vulnFollowUp{
		SkillID: skillID, Priority: priority, Reason: reason,
		SuggestedTools: append([]string(nil), tools...), Boundary: boundary,
	}, true
}

func probeNameSummary(names []string) string {
	const shown = 8
	if len(names) <= shown {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s 等 %d 个参数", strings.Join(names[:shown], ", "), len(names))
}

// buildParamProbeFollowUps 只为“特殊字符原样回显”的参数建议 XSS 上下文复核。
// 仅随机字母数字标记回显、正文长度变化或状态码变化都不足以选择漏洞类型。
func buildParamProbeFollowUps(res *paramProbeResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	names := make([]string, 0, len(res.Observations))
	for _, obs := range res.Observations {
		if obs.RawSpecialCharsReflected {
			names = append(names, obs.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	next, ok := probeFollowUp(
		"xss", "medium",
		fmt.Sprintf("param_probe 观察到参数 %s 的随机标记连同引号、尖括号原样出现在响应正文；这是反射候选，需要检查输出上下文与编码。", probeNameSummary(names)),
		"raw_special_chars_reflected 只说明特殊字符原样出现在正文，可能位于不可执行的 HTML/JS 上下文；param_probe 只是初筛，下一步须用 http_replay 复核上下文并在受控浏览器确认脚本执行，不能据此宣称 XSS 或接管会话。",
		[]string{"http_replay", "manual_only"},
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{next}
}

// buildSqliProbeFollowUps 把新出现的数据库错误特征或稳定布尔差异路由到
// SQL 注入方法卡。建议工具从独立重放开始，不重复已完成的 sqli_probe。
func buildSqliProbeFollowUps(res *sqliProbeResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	names := make([]string, 0, len(res.Observations))
	for _, obs := range res.Observations {
		if obs.ErrorSignal || obs.BooleanSignal {
			names = append(names, obs.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	next, ok := probeFollowUp(
		"sql_injection", "medium",
		fmt.Sprintf("sqli_probe 在参数 %s 观察到新出现的数据库错误特征或稳定的布尔响应差异；这是待复核信号，下一步需要独立重放并做反向条件对照。", probeNameSummary(names)),
		"探针信号不等于 SQL 注入；缓存、WAF、业务分支、动态内容或误报仍可能造成差异。下一步用 http_replay 复核真假与反向条件，再结合实际数据库上下文人工确认；不据此宣称已注入或具备数据提取能力。",
		[]string{"http_replay", "manual_only"},
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{next}
}

// buildCorsProbeFollowUps 仅对受控 Origin 被原样允许的策略组合给出复核建议。
// 通配符无凭据属于公开 CORS 语义；通配符加凭据在现代浏览器中无效；固定
// 第三方 Origin 也不足以证明配置错误。建议从独立 http_replay 开始，不重复探针。
func buildCorsProbeFollowUps(res *corsProbeResult) []vulnFollowUp {
	if res == nil || !res.AllowOriginReflectsControlledOrigin || res.AllowOriginMultiple {
		return nil
	}
	if res.CredentialsAllowed && res.Classification == "reflected_origin_with_credentials" {
		next, ok := probeFollowUp(
			"cors_misconfig", "medium",
			"cors_probe 观察到服务端对受控随机 Origin 原样回显 Access-Control-Allow-Origin，同时声明 Access-Control-Allow-Credentials: true；这是需要复核的跨域凭据策略信号。",
			"探针是匿名请求，未携带 Cookie 或认证头，也未验证响应正文或实际登录态；允许任意 Origin 加凭据的策略信号不等于敏感数据可被跨域读取或会话可被接管。下一步用 http_replay 在受控 Origin 下复核响应头、Vary/缓存与凭据数据边界。",
			[]string{"http_replay", "manual_only"},
		)
		if !ok {
			return nil
		}
		return []vulnFollowUp{next}
	}
	if !res.CredentialsAllowed && res.Classification == "reflected_origin_no_credentials" {
		next, ok := probeFollowUp(
			"cors_misconfig", "low",
			"cors_probe 观察到服务端对受控随机 Origin 回显 Access-Control-Allow-Origin，但未声明 Access-Control-Allow-Credentials: true；这可能是公开读取策略或较宽松的来源反射。",
			"未声明凭据允许时，匿名跨域读取是否构成风险取决于响应是否本来就应公开；探针未验证敏感数据或登录态。若响应依赖 Cookie，浏览器不会因该策略自动携带凭据，不能据此宣称会话泄露。可用 http_replay 复核 Vary、缓存与数据公开边界。",
			[]string{"http_replay", "manual_only"},
		)
		if !ok {
			return nil
		}
		return []vulnFollowUp{next}
	}
	return nil
}

// buildRedirectProbeFollowUps 只为 Location 确实指向本次随机保留域的信号
// 建议开放重定向复核。其他外部地址可能是正常 SSO/登录跳转，同源相对跳转
// 或正文中的链接都不足以选择该漏洞路由；下一步不重复执行探针。
func buildRedirectProbeFollowUps(res *redirectProbeResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	names := make([]string, 0, len(res.Observations))
	for _, obs := range res.Observations {
		if obs.ControlledExternalTarget && obs.Classification == "controlled_external_redirect" {
			names = append(names, obs.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	next, ok := probeFollowUp(
		"open_redirect", "medium",
		fmt.Sprintf("redirect_probe 观察到参数 %s 的匿名 GET 响应 Location 指向本次受控的随机保留域；这是外部跳转待复核信号，需要独立重放并核对业务预期。", probeNameSummary(names)),
		"该信号只说明 3xx Location 指向本次注入的 .invalid 受控目标；探针未跟随跳转，也未验证浏览器导航、登录态或白名单绕过。信号不等于可利用的开放重定向或可窃取凭据，下一步用 http_replay 复核原始 Location、相对路径与同源边界，并由人工确认预期跳转范围。",
		[]string{"http_replay", "manual_only"},
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{next}
}

// buildSstiProbeFollowUps 只为基线和两次独立随机对照均支持的参数表达式族
// 建议模板注入复核。它不把无害乘法结果升级为引擎识别或代码执行结论。
func buildSstiProbeFollowUps(res *sstiProbeResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	names := make([]string, 0, len(res.Observations))
	for _, obs := range res.Observations {
		if obs.Signal && len(obs.TriggeringFamilies) > 0 {
			names = append(names, obs.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	next, ok := probeFollowUp(
		"ssti", "medium",
		fmt.Sprintf("ssti_probe 在参数 %s 的匿名 GET 响应中观察到与受控随机算术表达式相符的结果，且通过了同族两次独立对照；这是模板求值待复核信号，需要独立重放并检查实际模板上下文。", probeNameSummary(names)),
		"该信号只说明响应正文与受控乘法结果相符，未验证具体模板引擎、任意表达式求值、文件读取或命令执行；动态数字、缓存或巧合仍可能误报。信号不等于已确认 SSTI 或 RCE，下一步用 http_replay 复核表达式结果、编码与转义上下文，并由人工结合引擎边界确认。",
		[]string{"http_replay", "manual_only"},
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{next}
}

// buildXssProbeFollowUps 只为已确认先反射纯标记、随后仍按原字节反射完整
// 惰性特殊字符标记的参数建议 XSS 上下文复核。该探针不执行脚本，也不用
// 单纯文本回显、非 HTML 响应或编码后的输出选择 XSS 路由。
func buildXssProbeFollowUps(res *xssProbeResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	names := make([]string, 0, len(res.Observations))
	for _, obs := range res.Observations {
		if obs.MarkerReflected && obs.Signal {
			names = append(names, obs.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	next, ok := probeFollowUp(
		"xss", "medium",
		fmt.Sprintf("xss_probe 观察到参数 %s 的匿名 GET HTML 响应先原样反射随机标记，随后又原样包含带引号和尖括号的完整惰性标记；这是输出编码待复核信号，需要独立重放并检查实际 HTML/JS 上下文。", probeNameSummary(names)),
		"该信号不证明脚本执行、事件处理器可注入或存在可利用的 XSS；探针只发送不可执行的惰性标记，未在浏览器渲染，也未验证 DOM/JS 输出位置。动态模板、缓存或其他参数的反射仍可能造成误报。下一步用 http_replay 复核编码与上下文，并在受控浏览器中排除单纯文本回显后确认。",
		[]string{"http_replay", "manual_only"},
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{next}
}

// buildCommandInjectionProbeFollowUps 只为通过完整独立随机算术回显对照的
// 参数建议命令注入复核。探针只验证无副作用的 echo 输出结构，不将信号
// 升级为任意命令执行，也不自动继续尝试读写、回连或提权。
func buildCommandInjectionProbeFollowUps(res *commandProbeResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	names := make([]string, 0, len(res.Observations))
	for _, obs := range res.Observations {
		if obs.Signal && len(obs.TriggeringFamilies) > 0 {
			names = append(names, obs.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	next, ok := probeFollowUp(
		"command_injection", "high",
		fmt.Sprintf("command_injection_probe 在参数 %s 的匿名 GET 响应中观察到与受控随机算术 echo 表达式相符的结果，且通过了同族两次独立对照；这是 shell 求值待复核信号，需要独立重放并检查实际参数上下文。", probeNameSummary(names)),
		"该信号只说明响应正文与无害算术输出相符，未验证任意控制命令、shell 类型、执行权限、文件访问、网络回连或提权；模板算术求值、动态数字、缓存或巧合仍可能误报。信号不等于已确认命令注入或 RCE，下一步用 http_replay 在隔离上下文复核无副作用表达式与输出编码，并由人工确认边界。",
		[]string{"http_replay", "manual_only"},
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{next}
}

// buildPathTraversalProbeFollowUps 只为响应出现目标操作系统证明结构、
// 同时基线不含这些结构的参数建议路径遍历复核。它不输出文件内容，
// 也不把命中的结构签名升级为任意文件读取或写入。
func buildPathTraversalProbeFollowUps(res *traversalProbeResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	names := make([]string, 0, len(res.Observations))
	for _, obs := range res.Observations {
		if obs.Signal && len(obs.Vectors) > 0 && len(obs.Families) > 0 {
			names = append(names, obs.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	next, ok := probeFollowUp(
		"path_traversal", "high",
		fmt.Sprintf("path_traversal_probe 在参数 %s 的匿名 GET 响应中观察到目标操作系统证明文件的稳定结构，且基线未出现该结构；这是越界读取待复核信号，需要独立重放并检查参数路径规范化。", probeNameSummary(names)),
		"该信号只说明响应包含疑似证明文件的结构特征，未校验完整内容、任意路径读取、写入能力或敏感业务数据泄露；应用正常展示、模拟响应、缓存或错误页仍可能误报。信号不等于已确认任意文件读取或路径遍历利用，下一步用 http_replay 在隔离上下文人工复核边界与对照响应。",
		[]string{"http_replay", "manual_only"},
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{next}
}

// buildCrlfProbeFollowUps 只为带内基线没有、探测响应新出现的受控响应头给出复核建议。
// 正文反射或传输错误不会进入 Findings；明确不将新头信号升级为缓存污染或脚本执行。
func buildCrlfProbeFollowUps(res *crlfProbeResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	names := make([]string, 0, len(res.Findings))
	seen := make(map[string]bool, len(res.Findings))
	for _, hit := range res.Findings {
		if hit.Evidence == crlfProbeEvidence && !seen[hit.Parameter] {
			seen[hit.Parameter] = true
			names = append(names, hit.Parameter)
		}
	}
	if len(names) == 0 {
		return nil
	}
	next, ok := probeFollowUp(
		"http_response_splitting", "medium",
		fmt.Sprintf("crlf_probe 在参数 %s 的匿名 GET 探测响应中观察到受控响应头相对带内基线新出现，可能提示参数值影响响应头解析；需要独立重放并核对换行处理。", probeNameSummary(names)),
		"该信号只说明本次探测响应中出现了基线没有的同名受控头，可能来自应用或中间链路，不证明攻击者可控任意头值、响应拆分、缓存污染、会话固定或脚本执行。下一步用 http_replay 以不同受控标记和隔离上下文人工复核响应头边界及实际影响。",
		[]string{"http_replay", "manual_only"},
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{next}
}
