package next

import "strings"

// vulnFollowUp 把一个扫描发现路由到可读的验证方法卡。它只给出下一步，
// 不会把配置缺失或版本横幅升级成“已验证可利用”。
type vulnFollowUp struct {
	SkillID        string   `json:"skill_id"`
	Priority       string   `json:"priority"`
	Reason         string   `json:"reason"`
	SuggestedTools []string `json:"suggested_tools"`
	Boundary       string   `json:"boundary"`
}

// buildVulnFollowUps 根据已观察到的证据选择方法卡，按技能去重并保留最高优先级。
// 纯函数便于测试，也避免把模型猜测混入确定性分诊。
func buildVulnFollowUps(findings []any, observedVersions []map[string]any) []vulnFollowUp {
	out := make([]vulnFollowUp, 0)
	seen := make(map[string]int)
	rank := map[string]int{"low": 1, "medium": 2, "high": 3}
	add := func(id, priority, reason, boundary string) {
		sk, ok := GetSecuritySkill(id)
		if !ok {
			return
		}
		item := vulnFollowUp{
			SkillID: id, Priority: priority, Reason: reason,
			SuggestedTools: append([]string(nil), sk.Tools...), Boundary: boundary,
		}
		if idx, exists := seen[id]; exists {
			if rank[priority] > rank[out[idx].Priority] {
				out[idx] = item
			}
			return
		}
		seen[id] = len(out)
		out = append(out, item)
	}
	for _, raw := range findings {
		finding, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id, _ := finding["id"].(string)
		switch {
		case id == "exposed-env" || id == "exposed-git/HEAD":
			add("secret_leak", "high",
				"路径正文已确认可读；先核实是否包含有效凭据、历史提交或可用于进一步访问的配置，再决定是否轮换与复验。",
				"暴露文件是线索与证据，不等于其中的凭据当前有效，也不等于已经取得主机权限。")
		case id == "server-banner":
			add("web_fingerprint", "medium",
				"Server 响应头只提供了产品线索；先核验实际组件、精确版本号、构建和补丁级别，再决定是否进入版本匹配。",
				"Server 横幅可以自定义或隐藏，既不是组件版本的证明，也不是漏洞命中。")
		case strings.HasPrefix(id, "missing-header-content-security-policy") || strings.HasPrefix(id, "cookie-flags-"):
			add("xss", "medium",
				"观察到削弱浏览器侧脚本防护的响应特征；可把相关输入点纳入反射、存储或 DOM 上下文的人工验证范围。",
				"param_probe 仅用于 GET 查询参数的初步回显/差异观察，不代替浏览器执行确认；缺少安全头或 Cookie 标志不是 XSS 的证据，不能据此宣称已执行脚本或已接管会话。")
		case id == "plain-http":
			add("auth_surface_mapping", "medium",
				"已确认站点可通过明文 HTTP 返回内容；梳理登录、会话与敏感操作是否会经该入口传输。",
				"明文入口不自动证明存在协议降级或凭据泄露，需要针对实际认证流程复验。")
		}
	}
	versionFound := false
	for _, observed := range observedVersions {
		if version, _ := observed["version"].(string); strings.TrimSpace(version) != "" {
			versionFound = true
			break
		}
	}
	if versionFound {
		add("tech_cve_matching", "medium",
			"响应正文或头部提供了可核验的组件版本线索，可进入版本与适用条件匹配。",
			"仅凭版本线索不能确认漏洞存在或可被利用。")
	} else if len(observedVersions) > 0 {
		add("web_fingerprint", "medium",
			"响应只披露了组件或生成器名称，没有可用的精确版本；先继续识别产品和版本。",
			"产品名称不含版本，不能进入可适用性匹配，更不能据此判断存在漏洞。")
	}
	return out
}
