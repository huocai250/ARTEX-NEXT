package next

// Two operator-facing execution modes. Both modes always run enabled tools;
// the mode is a policy label, never a per-action confirmation gate.
import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

type ExecutionMode string

const (
	// ModeFast is the default: deliver the objective automatically.
	ModeFast ExecutionMode = "fast"
	// ModeUltimate is full-power automatic operation.
	ModeUltimate ExecutionMode = "ultimate"

	// Deprecated source aliases for extensions compiled against the old mode
	// vocabulary. Parsing either alias returns the corresponding canonical mode.
	ModeApproval   = ModeFast
	ModeScopedAuto = ModeUltimate
)

func ParseExecutionMode(s string) (ExecutionMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "fast", "approval", "partial_auto":
		return ModeFast, nil
	case "ultimate", "scoped_auto", "full_auto", "full":
		return ModeUltimate, nil
	default:
		return "", fmt.Errorf("next: 执行模式无效 %q（fast|ultimate）", s)
	}
}

type ExecutionModeManager struct {
	mode   atomic.Value // ExecutionMode
	budget atomic.Value // BudgetMode
	mu     sync.Mutex
	Logger *Logger
	// OnChange records a mode switch. It is never an execution interceptor.
	OnChange func(from, to ExecutionMode, by string)
	bmu      sync.RWMutex
	usage    map[string]*BudgetUsage
	// reservations 记录每张在途预扣单的归属。重置会丢弃旧单；旧单迟到的
	// Release/Settle 不能扣减重置后新请求的预扣，否则会放行超预算调用。
	reservations map[string]map[uint64]int64
	nextID       uint64
	// state is attached once during startup; policy writes commit to it before
	// becoming visible. persistMu orders durable usage writes with resets.
	state     ExecutionStateStore
	persistMu sync.Mutex
}

func NewExecutionModeManager(initial ExecutionMode) *ExecutionModeManager {
	m := &ExecutionModeManager{usage: map[string]*BudgetUsage{}}
	parsed, err := ParseExecutionMode(string(initial))
	if err != nil {
		parsed = ModeFast
	}
	m.mode.Store(parsed)
	if parsed == ModeUltimate {
		m.budget.Store(BudgetMax)
	} else {
		m.budget.Store(ParseBudgetMode(os.Getenv("ARTEX_NEXT_BUDGET_MODE")))
	}
	return m
}

func ExecutionModeFromEnv(getenv func(string) string) *ExecutionModeManager {
	if getenv == nil {
		getenv = os.Getenv
	}
	mode, err := ParseExecutionMode(getenv("ARTEX_NEXT_EXECUTION_MODE"))
	if err != nil {
		mode = ModeFast
	}
	return NewExecutionModeManager(mode)
}

func (m *ExecutionModeManager) Mode() ExecutionMode {
	if m == nil {
		return ModeFast
	}
	if v, ok := m.mode.Load().(ExecutionMode); ok && v == ModeUltimate {
		return ModeUltimate
	}
	return ModeFast
}

func (m *ExecutionModeManager) SetMode(mode ExecutionMode, by string) (ExecutionMode, error) {
	parsed, err := ParseExecutionMode(string(mode))
	if err != nil {
		if m == nil {
			return ModeFast, err
		}
		return m.Mode(), err
	}
	if m == nil {
		return ModeFast, fmt.Errorf("next: execution mode manager is nil")
	}
	final, _, err := m.UpdatePolicy(parsed, nil, by)
	return final, err
}

// Set is retained as a source-compatible alias for integrations using the old
// controller. Old mode names are normalised by ParseExecutionMode.
func (m *ExecutionModeManager) Set(mode ExecutionMode, by string) (ExecutionMode, error) {
	return m.SetMode(mode, by)
}

type PolicyDecision struct {
	AutoApprove bool   `json:"auto_approve"`
	Reason      string `json:"reason"`
}

// Decide documents the former policy vocabulary; no runtime gate calls it.
func (m *ExecutionModeManager) Decide(_ RiskLevel, _ bool) PolicyDecision {
	return PolicyDecision{AutoApprove: true, Reason: "自动执行，无需人工确认"}
}

func (m *ExecutionModeManager) AutoApproveHIGH(_ RiskLevel, _ bool) bool { return true }

type ExecutionModeAPI struct{ Manager *ExecutionModeManager }

func writeExecutionJSONError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func executionModeCatalog() []map[string]any {
	return []map[string]any{
		{"id": string(ModeFast), "name": "普通模式", "description": "日常挖洞与常规渗透：直接自动执行已启用能力，配合三档任务预算交付可复现结果。", "risk": "所有已启用工具自动运行，不逐项确认；由所选预算控制调用成本。"},
		{"id": string(ModeUltimate), "name": "无限制模式", "description": "以取得目标服务器权限为最终目标：持续规划并尽量走完验证、利用与后利用链路。", "risk": "所有已启用工具自动运行，不设任务 Token、单次输出或费用上限；模型自身输出限制仍生效。"},
	}
}

func (a *ExecutionModeAPI) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": a.Manager.Mode(), "modes": executionModeCatalog(), "budget": a.Manager.BudgetSnapshot()})
		case http.MethodPost:
			var body struct {
				Mode    string `json:"mode"`
				Budget  string `json:"budget"`
				Confirm bool   `json:"confirm"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
				writeExecutionJSONError(w, http.StatusBadRequest, "请求体无效")
				return
			}
			if !body.Confirm {
				writeExecutionJSONError(w, http.StatusBadRequest, "切换执行模式须确认（confirm:true）")
				return
			}
			requestedMode, err := ParseExecutionMode(body.Mode)
			if err != nil {
				writeExecutionJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			var requestedBudget *BudgetMode
			if strings.TrimSpace(body.Budget) != "" {
				budget, parseErr := ParseBudgetModeStrict(body.Budget)
				err = parseErr
				if err != nil {
					writeExecutionJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
				if requestedMode == ModeUltimate && budget != BudgetMax {
					writeExecutionJSONError(w, http.StatusBadRequest, "无限制模式不设任务预算；请先切换为普通模式")
					return
				}
				requestedBudget = &budget
			}
			// Validate both fields first, then persist and publish one atomic
			// policy update instead of exposing an intermediate mode/budget pair.
			mode, _, err := a.Manager.UpdatePolicy(requestedMode, requestedBudget, "admin")
			if err != nil {
				writeExecutionJSONError(w, http.StatusInternalServerError, "执行策略保存失败："+err.Error())
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": mode, "modes": executionModeCatalog(), "budget": a.Manager.BudgetSnapshot()})
		default:
			writeExecutionJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
}

// BudgetResetHandler clears real usage counters. It deliberately lives at a
// separate route so a mode update can never accidentally erase accounting.
func (a *ExecutionModeAPI) BudgetResetHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.Method != http.MethodPost {
			writeExecutionJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var body struct {
			TaskID string `json:"task_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
			writeExecutionJSONError(w, http.StatusBadRequest, "请求体无效")
			return
		}
		if err := a.Manager.ResetBudgetUsage(strings.TrimSpace(body.TaskID)); err != nil {
			writeExecutionJSONError(w, http.StatusInternalServerError, "预算用量重置失败："+err.Error())
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "task_id": strings.TrimSpace(body.TaskID), "budget": a.Manager.BudgetSnapshot()})
	})
}
