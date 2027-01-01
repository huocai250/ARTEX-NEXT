package next

import (
	"fmt"
	"strings"
)

// buildWebSurfaceFollowUps 只把静态提取到的输入点与疑似接口整理成下一步验证建议。
// 它不把候选路径当成已存在路由，也不声称已经执行参数爆破、接口调用或漏洞验证。
func buildWebSurfaceFollowUps(res *webSurfaceResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	queryEndpoints, queryParams, formInputs := 0, 0, 0
	apiCandidates := 0
	for _, endpoint := range res.Endpoints {
		if len(endpoint.QueryParams) > 0 {
			queryEndpoints++
			queryParams += len(endpoint.QueryParams)
		}
		formInputs += len(endpoint.FormParams)
		if webSurfaceLooksLikeAPICandidate(endpoint) {
			apiCandidates++
		}
	}
	for _, form := range res.Forms {
		formInputs += len(form.Fields) + len(form.QueryParams)
	}
	actions := make([]vulnFollowUp, 0, 2)
	if queryEndpoints > 0 || formInputs > 0 {
		tools := []string{"http_probe", "http_replay"}
		priority := "low"
		reason := fmt.Sprintf("web_surface 仅从静态页面/脚本提取到 %d 个含命名表单或接口参数的输入候选；需先验证路径与参数确由服务端处理，再选择对应请求方式人工重放。", formInputs)
		if queryEndpoints > 0 {
			tools = []string{"http_probe", "param_probe", "http_replay"}
			priority = "medium"
			reason = fmt.Sprintf("web_surface 仅从静态页面/脚本提取到 %d 个带查询参数的接口候选（共 %d 个参数名）以及 %d 个命名表单/接口参数候选；需先验证路径可达且参数生效，再对已确认的匿名 GET 输入用 param_probe 初筛回显或响应差异，并用 http_replay 独立复核。", queryEndpoints, queryParams, formInputs)
		}
		if action, ok := probeFollowUp(
			"parameter_discovery", priority, reason,
			"这些只是页面、脚本字面量或表单中的静态线索，不代表候选路由存在、参数由服务端使用或存在漏洞。param_probe 仅适用于已确认存在的 GET 查询参数；表单、路径参数和其他方法需人工构造请求并用 http_replay 对照。反射或响应差异本身不是漏洞结论。",
			tools,
		); ok {
			actions = append(actions, action)
		}
	}
	if apiCandidates > 0 {
		if action, ok := probeFollowUp(
			"api_discovery", "low",
			fmt.Sprintf("web_surface 从静态页面/脚本提取到 %d 个疑似 API 或非 GET 的接口候选；可先用 api_surface 只读探测范围内是否公开规范，再按实际文档或人工重放验证脚本中的候选。", apiCandidates),
			"疑似 API 仅依据静态路径或提取到的方法字面量归类，可能包含拼写误差、第三方路径或未部署路由。api_surface 的结果也只能证明规范入口可达，不能证明其中接口已实现、可达、可未授权访问或存在漏洞；不自动猜测隐藏参数或批量调用状态变更接口。",
			[]string{"api_surface", "http_replay"},
		); ok {
			actions = append(actions, action)
		}
	}
	if len(actions) == 0 {
		return nil
	}
	return actions
}

func webSurfaceLooksLikeAPICandidate(endpoint webSurfaceEndpoint) bool {
	lowerPath := strings.ToLower(endpoint.Path)
	if lowerPath == "api" || strings.HasPrefix(lowerPath, "api/") || strings.Contains(lowerPath, "/api/") || strings.HasSuffix(lowerPath, "/api") {
		return true
	}
	for _, method := range endpoint.Methods {
		switch strings.ToUpper(method) {
		case "POST", "PUT", "PATCH", "DELETE":
			return true
		}
	}
	return false
}
