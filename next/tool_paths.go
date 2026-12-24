// 真实工具二进制接线（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
// 参考项目：ARTEX（工具路径/执行开关经部署配置注入的思路）。
// 与 .env.example 对齐：第九轮 M2 真实执行器默认开
// （ARTEX_NEXT_TOOL_EXEC=off 显式关），
// ARTEX_NEXT_TOOL_<NAME>_PATH 指定各工具二进制路径（空=未安装）。
// 本文件只做配置读取与健康发现，不执行任何工具；执行仍走
// ToolSystem 全部门控（范围/审批/CRITICAL 默认关）。
package next

import (
	"os"
	"strings"
)

// ToolEnvKey 工具名对应的路径环境变量名，如
// port_scan -> ARTEX_NEXT_TOOL_PORT_SCAN_PATH。
// 非字母数字字符统一转下划线。
func ToolEnvKey(name string) string {
	var b strings.Builder
	b.WriteString("ARTEX_NEXT_TOOL_")
	for _, r := range strings.ToUpper(strings.TrimSpace(name)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	b.WriteString("_PATH")
	return b.String()
}

// ApplyToolPathsFromEnv 用环境变量覆盖工具 Path，返回新切片（不改入参）。
// getenv 为空时用 os.Getenv；变量为空/纯空白视为未配置，保留原 Path。
// 覆盖后 BuildArgv 以 Path 为 argv[0]，无需改命令模板。
func ApplyToolPathsFromEnv(defs []ToolDef, getenv func(string) string) []ToolDef {
	if getenv == nil {
		getenv = os.Getenv
	}
	out := make([]ToolDef, len(defs))
	copy(out, defs)
	for i := range out {
		if v := strings.TrimSpace(getenv(ToolEnvKey(out[i].Name))); v != "" {
			out[i].Path = v
		}
	}
	return out
}

// ExecEnabledFromEnv 解析真实工具执行开关（第九轮 M2 默认
// 开）：空/on/true/1/yes 为开，off/false/0/no 显式关。
// 执行仍走 ToolSystem 全门控（范围/审批/CRITICAL 默认关）。
func ExecEnabledFromEnv(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	return envDefaultOn(getenv("ARTEX_NEXT_TOOL_EXEC"))
}

// ToolDiscovery 单个工具的发现/健康状态（提示词第十一章：安装检测、
// 版本、健康检查；第十四章：平台/架构声明、不可用时给替代方案）。
type ToolDiscovery struct {
	Name         string   `json:"name"`
	Category     string   `json:"category,omitempty"`
	Version      string   `json:"version,omitempty"` // 注册声明版本
	Path         string   `json:"path,omitempty"`
	ResolvedPath string   `json:"resolved_path,omitempty"` // LookPath 解析结果
	Platforms    []string `json:"platforms,omitempty"`
	Arch         []string `json:"arch,omitempty"`
	Available    bool     `json:"available"`
	Health       string   `json:"health"`
	// Alternative 不可用时的替代方案：同类别可用兼容工具，
	// 或远程 Worker 节点执行（cluster 分发）。可用时为空。
	Alternative string `json:"alternative,omitempty"`
}

// DiscoverTools 逐个对工具定义做 Health 检查（平台/架构/路径存在性，
// 复用 ToolSystem.Health），返回与入参同序的状态清单。
// 未安装/路径不存在明确报 unavailable，不假装可用；不执行工具。
func DiscoverTools(defs []ToolDef) []ToolDiscovery {
	sys := NewToolSystem(nil)
	out := make([]ToolDiscovery, 0, len(defs))
	for _, d := range defs {
		item := ToolDiscovery{Name: d.Name, Category: d.Category, Version: d.Version,
			Path: d.Path, Platforms: d.Platforms, Arch: d.Arch}
		if err := sys.registerDef(d); err != nil { // 发现检查含内置定义，走内部注册
			item.Health = "定义无效: " + err.Error()
			out = append(out, item)
			continue
		}
		ok, msg := sys.Health(d.Name)
		item.Available, item.Health = ok, msg
		if d.Path != "" {
			if resolved, ok := NativePlatform.ToolPath(d.Path); ok {
				item.ResolvedPath = resolved
			}
		}
		out = append(out, item)
	}
	// 不可用工具给出替代方案（§14）：优先同类别已可用工具，
	// 否则建议远程 Worker 节点执行，不假装本机兼容。
	for i := range out {
		if out[i].Available {
			continue
		}
		out[i].Alternative = "远程 Worker 节点执行（cluster 分发）"
		for _, other := range out {
			if other.Available && other.Category == out[i].Category && other.Name != out[i].Name {
				out[i].Alternative = "兼容工具: " + other.Name
				break
			}
		}
	}
	return out
}

// DiscoverToolsFromEnv 便捷组合：先按 env 覆盖路径，再做健康发现。
// 典型接线：defs = ApplyToolPathsFromEnv(BuiltinTools(), os.Getenv)，
// ExecEnabledFromEnv(os.Getenv) 为 true 时才给 ToolSystem 接 ExecRunner。
func DiscoverToolsFromEnv(defs []ToolDef, getenv func(string) string) []ToolDiscovery {
	return DiscoverTools(ApplyToolPathsFromEnv(defs, getenv))
}
