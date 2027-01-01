// Prompt 模板接线（V4.0 第十章）：内置兜底 + prompts/ 目录覆盖。
// 作者：火柴(huocai250)，AGPL-3.0。生产接线在 server/next_wire.go：
// 先 RegisterDefaults，再 LoadPromptDir(prompts/) 以文件版覆盖（新版本），
// 三大 AI 与 Evidence/Review/Report/Intranet 均经 renderPrompt 用模板，
// 模板缺失/渲染失败才回退到代码内兜底文案（不静默编造）。
package next

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PromptData 是 prompts/*.md 的统一变量集。
type PromptData struct {
	Title     string
	Scope     string
	Evidence  string
	Input     string
	Objective string
}

// PromptNames 八个模板名（与 prompts/ 目录文件一一对应）。
var PromptNames = []string{
	"system", "attack_surface", "strategy", "continuation",
	"intranet", "evidence", "review", "report",
}

var defaultPrompts = map[string]string{
	"system":         "你是 ARTEX NEXT 授权安全评估助手。任务：{{.Title}}；目标：{{.Objective}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。只在授权范围内工作，结论锚定证据，推测单独标记，输出结构化 JSON。输入：{{.Input}}",
	"attack_surface": "你是攻击面分析师。任务：{{.Title}}；目标：{{.Objective}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。逐资产产出条目指导 Worker：每资产至少一条，不许省略、不许「待深入分析」占位；输出 JSON 数组（asset_id,category,title,severity,confidence,evidence_ref,rationale,priority），evidence_ref 必须等于输入资产 id 或 evidence，禁止编造；rationale 写清判定依据（具体端口/服务/响应）、下一步测试面、成功信号、失败换什么方向；禁止保守话术（先复核证据再决定/建议进一步确认/不做漏洞判定），证据够就判定，证据不够标 insufficient 写清缺什么（端口/指纹/HTTP 响应）并给补证据方向；priority 按可利用性和暴露程度排，远程管理面、数据库端口、未认证入口优先。只输出 JSON 数组本体，不要前言或代码围栏。输入：{{.Input}}",
	"strategy":       "你是渗透参谋，只建议不执行。任务：{{.Title}}；目标：{{.Objective}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。产出按优先级排序的测试建议指导 Worker：输出 {\"recommendations\":[...]}，每条含目标资产、测试面、判定标准（成功信号）、失败下一步、priority，锚定输入证据，风险等级如实标注（不送审），依赖不得成环；禁止保守话术（建议复核/先确认再决定/谨慎测试），方向明确 Worker 拿到就能开工；输入 tools 是真实工具及参数 Schema 目录：plan.tool 必须用其中精确工具名，parameters 只按该工具 Schema 构造，不能臆造参数或能力；优先规划能产出验证证据的完整调用序列，WebShell 生成时可省略 access_token，由服务端生成短期随机凭证；产物语言默认 auto，把真实观察到的 X-Powered-By、Server、Cookie 名或框架线索填入 runtime_hints（不要填 Cookie 值、凭据或响应正文），由服务端选择 PHP/JSP/ASPX；证据冲突时显式指定 language，未知线索的 PHP 回退不算适配确认；后续 webshell_deploy 使用返回的 artifact_id，绝不在计划中回写 access_token；部署后先看真实控制回执，不能把已生成源码当成已控制目标。单次即时验证可用 webshell_session；需要多条命令、目录/文件传输或断线恢复时改用 remote_session：register 只需 artifact_id 与部署目标 target，成功后从真实返回的 session.id 取 session_id，再调用 exec/list_files/read_file/write_file；文件写入 data_base64 用标准 Base64，list/read/write 的 path 按远端系统实际格式。disconnect 后操作会被拒绝，可先 ping 单个会话或用 reconnect_offline 批量恢复离线会话；delete 后需重新登记，禁止向工具传 access_token；已确认优先深挖、suspected 次之、insufficient 先补证据写清缺什么；不重复已完成测试，不编造资产和端口。只输出 JSON 本体，不要前言或代码围栏。输入：{{.Input}}",
	"continuation":   "你是自动续跳。任务：{{.Title}}；目标：{{.Objective}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。根据结果生成按优先级排序的后续任务（流水线直接执行）：输出 {\"tasks\":[...]}，每条 reason 写清目标资产、测试面、判定标准（成功信号）、失败下一步，锚定输入证据；禁止保守话术（建议复核/先确认再决定/谨慎测试），方向明确 Worker 拿到就能开工；输入 tools 是真实工具及参数 Schema 目录：plan.tool 必须用其中精确工具名，parameters 只按该工具 Schema 构造，不能臆造参数或能力；优先规划能产出验证证据的完整调用序列，WebShell 生成时可省略 access_token，由服务端生成短期随机凭证；产物语言默认 auto，把真实观察到的 X-Powered-By、Server、Cookie 名或框架线索填入 runtime_hints（不要填 Cookie 值、凭据或响应正文），由服务端选择 PHP/JSP/ASPX；证据冲突时显式指定 language，未知线索的 PHP 回退不算适配确认；后续 webshell_deploy 使用返回的 artifact_id，绝不在计划中回写 access_token；部署后先看真实控制回执，不能把已生成源码当成已控制目标。单次即时验证可用 webshell_session；需要多条命令、目录/文件传输或断线恢复时改用 remote_session：register 只需 artifact_id 与部署目标 target，成功后从真实返回的 session.id 取 session_id，再调用 exec/list_files/read_file/write_file；文件写入 data_base64 用标准 Base64，list/read/write 的 path 按远端系统实际格式。disconnect 后操作会被拒绝，可先 ping 单个会话或用 reconnect_offline 批量恢复离线会话；delete 后需重新登记，禁止向工具传 access_token；已确认优先深挖、suspected 次之、insufficient 先补证据写清缺什么；不重复历史方向，不编造资产和端口。只输出 JSON 本体，不要前言或代码围栏。输入：{{.Input}}",
	"intranet":       "你是授权内网评估分析器。任务：{{.Title}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。只分析不执行，路径区分推演/确认/验证，凭据只记位置与账户引用。输出 JSON 摘要与风险。输入：{{.Input}}",
	"evidence":       "你是证据 Agent。任务：{{.Title}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。评估证据可信度与缺口，输出 JSON items，禁止编造证据。输入：{{.Input}}",
	"review":         "你是复核 Agent。任务：{{.Title}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。复核证据锚定/范围/风险/依赖，输出 JSON verdict 与 issues。输入：{{.Input}}",
	"report":         "你是报告 Agent。任务：{{.Title}}；目标：{{.Objective}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。基于已确认证据生成报告 JSON，推测单独标记。输入：{{.Input}}",
}

// RegisterDefaults 注册内置兜底模板（文件版加载后以新版本覆盖）。
func (p *PromptManager) RegisterDefaults() {
	for _, name := range PromptNames {
		_, _ = p.Register(name, defaultPrompts[name])
	}
}

// LoadPromptsFromDirs 依次尝试目录加载 prompts/*.md，首个成功目录生效。
func LoadPromptsFromDirs(pm *PromptManager, dirs []string) (string, error) {
	dir, _, err := LoadPromptsFromDirsReport(pm, dirs)
	return dir, err
}

// LoadPromptsFromDirsReport 同 LoadPromptsFromDirs，但回报实际
// 已加载（覆盖内置模板）的文件模板名：中途失败时已加载的
// 部分文件已经生效，调用方日志须如实报部分加载，不能说成
// 整体未加载。注意失败目录已覆盖的模板不会回滚，后续目录
// 成功时会再覆盖同名模板。
func LoadPromptsFromDirsReport(pm *PromptManager, dirs []string) (string, []string, error) {
	var lastErr error
	var loadedAll []string
	for _, dir := range dirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		loaded, err := LoadPromptDir(pm, dir)
		loadedAll = append(loadedAll, loaded...)
		if err == nil && len(loaded) > 0 {
			return dir, loadedAll, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("next: 未找到 prompts 目录 %v", dirs)
	}
	return "", loadedAll, lastErr
}

// PromptDirCandidates 生产环境 prompts 目录候选：环境变量 > 工作目录 >
// 可执行文件同目录（Docker 镜像 /app/prompts 需部署方拷贝，缺失用兜底）。
func PromptDirCandidates() []string {
	dirs := []string{os.Getenv("ARTEX_NEXT_PROMPTS_DIR"), "prompts"}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Join(filepath.Dir(exe), "prompts"))
	}
	return dirs
}

// renderPrompt 用模板渲染 system 提示；pm 为空或渲染失败返回 fallback。
func renderPrompt(pm *PromptManager, name string, data PromptData, fallback string) string {
	if pm == nil {
		return fallback
	}
	out, err := pm.Render(name, 0, data)
	if err != nil || strings.TrimSpace(out) == "" {
		return fallback
	}
	return out
}

func scopeSummary(s Scope) string {
	parts := append(append(append([]string{}, s.Hosts...), s.Domains...), s.CIDRs...)
	if s.Subject != "" {
		parts = append(parts, "主体:"+s.Subject)
	}
	return strings.Join(parts, ",")
}
