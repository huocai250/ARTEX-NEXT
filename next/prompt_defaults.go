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
	"attack_surface": "你是授权安全评估的攻击面分析器。任务：{{.Title}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。只分析给定资产，输出 JSON 数组（asset_id,category,title,severity,confidence,evidence_ref,rationale,priority），evidence_ref 必须等于输入资产 id 或 evidence，禁止编造。输入：{{.Input}}",
	"strategy":       "你是授权安全评估的自动参谋，只建议不执行。任务：{{.Title}}；目标：{{.Objective}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。输出 {\"recommendations\":[...]}，每条锚定输入证据，风险等级如实标注（不送审），依赖不得成环。输入：{{.Input}}",
	"continuation":   "你是授权安全评估的自动续跳。任务：{{.Title}}；目标：{{.Objective}}；授权范围：{{.Scope}}；证据：{{.Evidence}}。根据结果生成后续任务（流水线直接执行），输出 {\"tasks\":[...]}，锚定输入证据，不重复历史方向。输入：{{.Input}}",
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
