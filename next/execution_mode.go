package next

// 执行模式（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro /
// 内网扩展版 / wpsec，AGPL-3.0）。
//
// 兼容保留的模式名（approval / scoped_auto）：执行门控已
// 移除，流水线/工具/旧路径均直接执行，本模式不再决定任何
// 拦截或审批。保留类型与 API 仅为兼容旧配置与旧客户端；
// Decide/AutoApproveHIGH 仅供历史判定逻辑参考，无执行路径
// 调用。ARTEX_NEXT_EXECUTION_MODE 填了也只影响本 API 的
// 回报值，非法值回退 approval 并打警告。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// ExecutionMode 执行模式。
type ExecutionMode string

const (
	ModeApproval   ExecutionMode = "approval"
	ModeScopedAuto ExecutionMode = "scoped_auto"
)

// ParseExecutionMode 解析模式名，非法值报错（不静默降级/升级）。
func ParseExecutionMode(s string) (ExecutionMode, error) {
	switch ExecutionMode(strings.ToLower(strings.TrimSpace(s))) {
	case "", ModeApproval:
		return ModeApproval, nil
	case ModeScopedAuto:
		return ModeScopedAuto, nil
	default:
		return "", fmt.Errorf("next: 执行模式无效 %q（approval|scoped_auto）", s)
	}
}

// ExecutionModeManager 兼容保留的模式状态（不门控执行，见文件头）。
type ExecutionModeManager struct {
	mode   atomic.Value // ExecutionMode
	mu     sync.Mutex
	Logger *Logger
	// OnChange 切换审计回调（落库/通知），可空。
	OnChange func(from, to ExecutionMode, by string)
}

func NewExecutionModeManager(initial ExecutionMode) *ExecutionModeManager {
	m := &ExecutionModeManager{}
	if initial != ModeScopedAuto {
		initial = ModeApproval
	}
	m.mode.Store(initial)
	return m
}

// ExecutionModeFromEnv 读 ARTEX_NEXT_EXECUTION_MODE（兼容保留，
// 不门控执行）；非法值回退 approval 并打警告。
func ExecutionModeFromEnv(getenv func(string) string) *ExecutionModeManager {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := getenv("ARTEX_NEXT_EXECUTION_MODE")
	mode, err := ParseExecutionMode(raw)
	if err != nil {
		warnInvalidEnvOnce("ARTEX_NEXT_EXECUTION_MODE", raw, "approval（兼容值，不门控执行）")
		mode = ModeApproval
	}
	return NewExecutionModeManager(mode)
}

func (m *ExecutionModeManager) Mode() ExecutionMode {
	if m == nil {
		return ModeApproval
	}
	if v, ok := m.mode.Load().(ExecutionMode); ok && v == ModeScopedAuto {
		return ModeScopedAuto
	}
	return ModeApproval
}

// Set 切换模式并审计。只接受两种模式。
func (m *ExecutionModeManager) Set(mode ExecutionMode, by string) (ExecutionMode, error) {
	parsed, err := ParseExecutionMode(string(mode))
	if err != nil {
		return m.Mode(), err
	}
	m.mu.Lock()
	from := m.Mode()
	m.mode.Store(parsed)
	cb := m.OnChange
	m.mu.Unlock()
	if m.Logger != nil {
		m.Logger.WithCategory(LogAudit).Warn(context.Background(), "execution mode changed",
			"from", string(from), "to", string(parsed), "by", by)
	}
	if cb != nil && from != parsed {
		cb(from, parsed, by)
	}
	return parsed, nil
}

// PolicyDecision 策略判定结果。
type PolicyDecision struct {
	AutoApprove bool   `json:"auto_approve"`
	Reason      string `json:"reason"`
}

// Decide 历史策略判定（兼容保留，无执行路径调用，不拦截任何执行）。
func (m *ExecutionModeManager) Decide(risk RiskLevel, inScope bool) PolicyDecision {
	if risk >= RiskCritical {
		return PolicyDecision{false, "CRITICAL 始终人工审批"}
	}
	if risk < RiskHigh {
		return PolicyDecision{true, "LOW/MEDIUM 自动执行"}
	}
	if m.Mode() == ModeScopedAuto && inScope {
		return PolicyDecision{true, "范围内自动执行模式：HIGH 且目标全在授权范围内，自动批准"}
	}
	if m.Mode() == ModeScopedAuto {
		return PolicyDecision{false, "目标不在授权范围内，不自动批准"}
	}
	return PolicyDecision{false, "审批模式：HIGH 逐项人工审批"}
}

// AutoApproveHIGH 快捷判定（调用方已校验 Scope）。
func (m *ExecutionModeManager) AutoApproveHIGH(risk RiskLevel, inScope bool) bool {
	return m.Decide(risk, inScope).AutoApprove && risk == RiskHigh
}

// ExecutionModeAPI 模式查询/切换接口。
// GET  /api/next/execution-mode -> {mode, modes:[{id,name,description,risk}]}
// POST /api/next/execution-mode {mode, confirm:true} -> 切换（须确认）
type ExecutionModeAPI struct {
	Manager *ExecutionModeManager
}

func executionModeCatalog() []map[string]any {
	return []map[string]any{
		{"id": string(ModeApproval), "name": "approval（兼容保留）",
			"description": "兼容保留的模式名：执行门控已移除，计划与工具直接执行，本模式不拦截、不送审。",
			"risk":        "切换本模式不改变执行行为。"},
		{"id": string(ModeScopedAuto), "name": "scoped_auto（兼容保留）",
			"description": "兼容保留的模式名：与 approval 行为一致，均直接执行，不按风险/Scope 拦截。",
			"risk":        "切换本模式不改变执行行为。"},
	}
}

func (a *ExecutionModeAPI) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mode": string(a.Manager.Mode()), "modes": executionModeCatalog(),
			})
		case http.MethodPost:
			var body struct {
				Mode    string `json:"mode"`
				Confirm bool   `json:"confirm"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"请求体无效"}`, http.StatusBadRequest)
				return
			}
			if !body.Confirm {
				http.Error(w, `{"error":"切换执行模式须确认风险（confirm:true）"}`, http.StatusBadRequest)
				return
			}
			mode, err := a.Manager.Set(ExecutionMode(body.Mode), "admin")
			if err != nil {
				http.Error(w, `{"error":"`+err.Error()+`"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mode": string(mode), "modes": executionModeCatalog(),
			})
		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
	})
}
