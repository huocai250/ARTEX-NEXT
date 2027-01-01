package next

import (
	"fmt"
	"strings"
)

// buildAPISurfaceFollowUps 把公开规范中声明的操作转换为有边界的后续验证建议。
// 文档可读不等于接口已部署、可调用或存在漏洞；这里只汇总数量，不回显路径或参数。
func buildAPISurfaceFollowUps(res *apiSurfaceResult) []vulnFollowUp {
	if res == nil {
		return nil
	}
	documents, operations, parameterized, getOperations, getQueryOperations := 0, 0, 0, 0, 0
	for _, doc := range res.Documents {
		if len(doc.Endpoints) == 0 {
			continue
		}
		documents++
		for _, endpoint := range doc.Endpoints {
			operations++
			if len(endpoint.Parameters) > 0 {
				parameterized++
			}
			if !strings.EqualFold(endpoint.Method, "GET") {
				continue
			}
			getOperations++
			for _, parameter := range endpoint.Parameters {
				if strings.EqualFold(parameter.In, "query") {
					getQueryOperations++
					break
				}
			}
		}
	}
	if operations == 0 {
		return nil
	}
	tools := []string{"http_replay"}
	if getOperations > 0 {
		tools = append([]string{"http_probe"}, tools...)
	}
	if getQueryOperations > 0 {
		// 只有 GET 查询参数可能适用于 param_probe；路径、头部、Cookie 或其他方法不自动探测。
		tools = []string{"http_probe", "param_probe", "http_replay"}
	}
	reason := fmt.Sprintf("api_surface 在 %d 份公开规范中发现 %d 个声明操作，其中 %d 个带声明参数、%d 个为 GET、%d 个 GET 声明了查询参数；只证明了规范可匿名读取，下一步应与任务相关的少量操作核对实际可达性和鉴权边界，再决定是否验证输入。", documents, operations, parameterized, getOperations, getQueryOperations)
	action, ok := probeFollowUp(
		"api_discovery", "low", reason,
		"规范可读只代表该 JSON 文档被匿名访问成功，不保证列出的路径当前已部署、可达、匿名可用、由同一版本实现或存在漏洞。先经范围校验用 http_probe/http_replay 核对少量与任务相关的操作及鉴权；param_probe 只能用于已确认存在且匿名的 GET 查询输入，其回显或响应差异同样只是待复核信号。不自动调用状态变更操作，也不因文档声明就认定存在越权或可未授权访问。",
		tools,
	)
	if !ok {
		return nil
	}
	return []vulnFollowUp{action}
}
