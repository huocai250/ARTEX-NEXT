package next

// Task-scoped admission control for real model calls. A permit reserves the
// estimated prompt plus the allowed completion BEFORE dispatch. Successful
// calls settle to provider-reported usage, so the next call sees real spend.
// This is deliberately separate from the advisory BudgetGuard (which only
// accumulated historical usage and never stopped a call).

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

type BudgetMode string

const (
	BudgetSaver    BudgetMode = "saver"
	BudgetBalanced BudgetMode = "balanced"
	BudgetMax      BudgetMode = "max"
)

// BudgetLimits describes one task's ceiling. Zero numeric limits mean unlimited.
type BudgetLimits struct {
	MaxTokensPerTask int64   `json:"max_tokens_per_task,omitempty"`
	MaxOutputTokens  int     `json:"max_output_tokens,omitempty"`
	MaxCostPerTask   float64 `json:"max_cost_per_task,omitempty"`
	Currency         string  `json:"currency"`
}

type BudgetProfileInfo struct {
	ID          BudgetMode   `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Limits      BudgetLimits `json:"limits"`
}

type BudgetUsage struct {
	TaskID           string  `json:"task_id"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	ReservedTokens   int64   `json:"reserved_tokens"`
	UsedTokens       int64   `json:"used_tokens"`
	Cost             float64 `json:"cost"`
	PricedCalls      int     `json:"priced_calls"`
	UnpricedCalls    int     `json:"unpriced_calls"`
	CompletedCalls   int     `json:"completed_calls"`
	RejectedCalls    int     `json:"rejected_calls"`
	LastRejectReason string  `json:"last_reject_reason,omitempty"`
}

type BudgetSnapshot struct {
	Mode     BudgetMode          `json:"mode"`
	Currency string              `json:"currency"`
	Profiles []BudgetProfileInfo `json:"profiles"`
	Usage    []BudgetUsage       `json:"usage"`
}

func ParseBudgetMode(s string) BudgetMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "saver", "eco", "save":
		return BudgetSaver
	case "max", "unlimited", "full":
		return BudgetMax
	default:
		return BudgetBalanced
	}
}

func envPositiveInt64(name string, fallback int64) int64 {
	if n, err := strconv.ParseInt(strings.TrimSpace(os.Getenv(name)), 10, 64); err == nil && n > 0 {
		return n
	}
	return fallback
}

func envNonNegativeInt(name string, fallback int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name))); err == nil && n >= 0 {
		return n
	}
	return fallback
}

func envNonNegativeFloat(name string, fallback float64) float64 {
	if n, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv(name)), 64); err == nil && n >= 0 && !math.IsNaN(n) && !math.IsInf(n, 0) {
		return n
	}
	return fallback
}

func budgetProfiles() []BudgetProfileInfo {
	currency := strings.TrimSpace(os.Getenv("ARTEX_NEXT_BUDGET_CURRENCY"))
	if currency == "" {
		currency = strings.TrimSpace(os.Getenv("ARTEX_COST_CURRENCY"))
	}
	if currency == "" {
		currency = "USD"
	}
	saver := BudgetLimits{
		MaxTokensPerTask: envPositiveInt64("ARTEX_NEXT_BUDGET_SAVER_TOKENS", 120_000),
		MaxOutputTokens:  envNonNegativeInt("ARTEX_NEXT_BUDGET_SAVER_OUTPUT", 2048),
		MaxCostPerTask:   envNonNegativeFloat("ARTEX_NEXT_BUDGET_SAVER_COST", 0.20),
		Currency:         currency,
	}
	balanced := BudgetLimits{
		MaxTokensPerTask: envPositiveInt64("ARTEX_NEXT_BUDGET_BALANCED_TOKENS", 800_000),
		MaxOutputTokens:  envNonNegativeInt("ARTEX_NEXT_BUDGET_BALANCED_OUTPUT", 8192),
		MaxCostPerTask:   envNonNegativeFloat("ARTEX_NEXT_BUDGET_BALANCED_COST", 2.00),
		Currency:         currency,
	}
	// max: zero means explicitly unlimited; model/profile output settings apply.
	max := BudgetLimits{Currency: currency}
	return []BudgetProfileInfo{
		{ID: BudgetSaver, Name: "省着跑", Description: "短输出、低任务上限，优先节省 Token；达到上限后停止新的模型调用。", Limits: saver},
		{ID: BudgetBalanced, Name: "正常跑", Description: "日常均衡：限制单次输出和单任务总用量，兼顾质量与成本。", Limits: balanced},
		{ID: BudgetMax, Name: "往死里跑（拉满）", Description: "不设任务 Token、单次输出或费用上限；模型自身输出上限仍然生效。", Limits: max},
	}
}

func ParseBudgetModeStrict(s string) (BudgetMode, error) {
	switch BudgetMode(strings.ToLower(strings.TrimSpace(s))) {
	case BudgetSaver:
		return BudgetSaver, nil
	case BudgetBalanced, "":
		return BudgetBalanced, nil
	case BudgetMax:
		return BudgetMax, nil
	default:
		return "", fmt.Errorf("next: 预算档位无效 %q（saver|balanced|max）", s)
	}
}

func (m *ExecutionModeManager) BudgetMode() BudgetMode {
	if m == nil {
		return BudgetBalanced
	}
	if v, ok := m.budget.Load().(BudgetMode); ok && v != "" {
		return v
	}
	return BudgetBalanced
}

func (m *ExecutionModeManager) SetBudget(mode BudgetMode, by string) (BudgetMode, error) {
	parsed, err := ParseBudgetModeStrict(string(mode))
	if m == nil {
		return BudgetBalanced, fmt.Errorf("next: execution mode manager is nil")
	}
	if err != nil {
		return m.BudgetMode(), err
	}
	_, final, err := m.UpdatePolicy(m.Mode(), &parsed, by)
	if err != nil {
		return m.BudgetMode(), err
	}
	return final, nil
}

func (m *ExecutionModeManager) BudgetLimits() BudgetLimits {
	if m == nil {
		return BudgetLimits{}
	}
	mode := m.BudgetMode()
	for _, p := range budgetProfiles() {
		if p.ID == mode {
			return p.Limits
		}
	}
	return BudgetLimits{}
}

func (m *ExecutionModeManager) BudgetSnapshot() BudgetSnapshot {
	if m == nil {
		return BudgetSnapshot{}
	}
	snap := BudgetSnapshot{Mode: m.BudgetMode(), Currency: m.BudgetLimits().Currency, Profiles: budgetProfiles()}
	m.bmu.RLock()
	keys := make([]string, 0, len(m.usage))
	for k := range m.usage {
		keys = append(keys, k)
	}
	for _, k := range keys {
		u := *m.usage[k]
		u.UsedTokens = u.InputTokens + u.OutputTokens
		snap.Usage = append(snap.Usage, u)
	}
	m.bmu.RUnlock()
	// Stable ordering makes polling UIs and API tests deterministic.
	for i := 0; i < len(snap.Usage); i++ {
		for j := i + 1; j < len(snap.Usage); j++ {
			if snap.Usage[j].TaskID < snap.Usage[i].TaskID {
				snap.Usage[i], snap.Usage[j] = snap.Usage[j], snap.Usage[i]
			}
		}
	}
	return snap
}

// ResetBudgetUsage clears counters. An empty taskID resets all tasks. In-flight
// permits are tracked by id and will release/settle into fresh counters safely.
func (m *ExecutionModeManager) ResetBudgetUsage(taskID string) error {
	if m == nil {
		return nil
	}
	// A reset is a fence between old and new durable snapshots: an in-flight
	// settlement either commits before this delete or writes fresh counters
	// after it. Without the ordering, a delayed snapshot could resurrect spend.
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.mu.Lock()
	store := m.state
	m.mu.Unlock()
	if store != nil {
		if err := store.DeleteBudgetUsage(context.Background(), taskID); err != nil {
			return fmt.Errorf("next: clear durable budget usage: %w", err)
		}
	}
	m.bmu.Lock()
	defer m.bmu.Unlock()
	if taskID == "" {
		m.usage = map[string]*BudgetUsage{}
		m.reservations = map[string]map[uint64]int64{}
		return nil
	}
	delete(m.usage, taskID)
	delete(m.reservations, taskID)
	return nil
}

// BudgetExceededError is checked by callers with errors.As. It is not a quota
// error for a provider: switching the budget/mode (or resetting usage) allows
// the task to continue with the same provider.
type BudgetExceededError struct {
	TaskID     string
	Reason     string
	Mode       BudgetMode
	UsedTokens int64
	MaxTokens  int64
	Cost       float64
	MaxCost    float64
}

func (e *BudgetExceededError) Error() string {
	return fmt.Sprintf("任务预算已用尽（%s）：%s；可切换预算档位或重置任务用量", e.Mode, e.Reason)
}

func (m *ExecutionModeManager) reject(mode BudgetMode, key string, reason string, limits BudgetLimits, u *BudgetUsage) error {
	u.RejectedCalls++
	u.LastRejectReason = reason
	return &BudgetExceededError{TaskID: key, Reason: reason, Mode: mode, UsedTokens: u.InputTokens + u.OutputTokens, MaxTokens: limits.MaxTokensPerTask, Cost: u.Cost, MaxCost: limits.MaxCostPerTask}
}

// durableBudgetSnapshot strips transient reservations and in-flight permits.
func durableBudgetSnapshot(u *BudgetUsage) BudgetUsage {
	snapshot := *u
	snapshot.ReservedTokens = 0
	snapshot.UsedTokens = snapshot.InputTokens + snapshot.OutputTokens
	return snapshot
}

type BudgetPermit struct {
	policy    *ExecutionModeManager
	taskID    string
	id        uint64
	MaxOutput int
	estInput  int64
	reserved  int64
	settled   bool
}

// BeginTaskCall admits a call or returns *BudgetExceededError. Calls without a
// taskID are not admitted (connection tests and unscoped housekeeping calls).
func (m *ExecutionModeManager) BeginTaskCall(taskID string, estimatedInput, requestedMaxOutput int) (*BudgetPermit, error) {
	if m == nil || strings.TrimSpace(taskID) == "" {
		return &BudgetPermit{}, nil
	}
	if estimatedInput < 0 {
		estimatedInput = 0
	}
	if requestedMaxOutput < 0 {
		requestedMaxOutput = 0
	}
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	limits := m.BudgetLimits()
	capOut := limits.MaxOutputTokens
	if capOut > 0 && (requestedMaxOutput == 0 || requestedMaxOutput > capOut) {
		requestedMaxOutput = capOut
	}
	m.bmu.Lock()
	if m.usage == nil {
		m.usage = map[string]*BudgetUsage{}
	}
	u := m.usage[taskID]
	if u == nil {
		u = &BudgetUsage{TaskID: taskID}
		m.usage[taskID] = u
	}
	reserved := int64(estimatedInput) + int64(requestedMaxOutput)
	if limits.MaxTokensPerTask > 0 && u.InputTokens+u.OutputTokens+u.ReservedTokens+reserved > limits.MaxTokensPerTask {
		err := m.reject(m.BudgetMode(), taskID, fmt.Sprintf("预计需要 %d Token，剩余可分配 %d Token", reserved, max64(0, limits.MaxTokensPerTask-u.InputTokens-u.OutputTokens-u.ReservedTokens)), limits, u)
		snapshot := durableBudgetSnapshot(u)
		m.bmu.Unlock()
		m.persistUsage(snapshot)
		return nil, err
	}
	if limits.MaxCostPerTask > 0 && u.Cost >= limits.MaxCostPerTask {
		err := m.reject(m.BudgetMode(), taskID, fmt.Sprintf("已记账费用 %.4f %s，达到上限 %.4f %s", u.Cost, limits.Currency, limits.MaxCostPerTask, limits.Currency), limits, u)
		snapshot := durableBudgetSnapshot(u)
		m.bmu.Unlock()
		m.persistUsage(snapshot)
		return nil, err
	}
	m.nextID++
	permitID := m.nextID
	u.ReservedTokens += reserved
	if m.reservations == nil {
		m.reservations = map[string]map[uint64]int64{}
	}
	if m.reservations[taskID] == nil {
		m.reservations[taskID] = map[uint64]int64{}
	}
	m.reservations[taskID][permitID] = reserved
	m.bmu.Unlock()
	return &BudgetPermit{policy: m, taskID: taskID, id: permitID, MaxOutput: requestedMaxOutput, estInput: int64(estimatedInput), reserved: reserved}, nil
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// Settle replaces the reservation with measured usage. Missing provider usage
// falls back to the conservative pre-call estimate rather than recording zero.
type BudgetSettlement struct {
	InputTokens  int64
	OutputTokens int64
	Cost         float64
	Priced       bool
	EstOutput    int64
}

func (p *BudgetPermit) Settle(s BudgetSettlement) {
	if p == nil || p.policy == nil {
		return
	}
	m := p.policy
	m.persistMu.Lock()
	defer m.persistMu.Unlock()
	m.bmu.Lock()
	if p.settled {
		m.bmu.Unlock()
		return
	}
	p.settled = true
	u := m.usage[p.taskID]
	if u == nil {
		// The task may have been reset while the call was in flight.
		u = &BudgetUsage{TaskID: p.taskID}
		m.usage[p.taskID] = u
	}
	// 只有重置后仍属于当前代次的预扣单才能释放预留。旧单迟到的结算只记账，
	// 不能影响同任务新单的 ReservedTokens。
	if reservations := m.reservations[p.taskID]; reservations != nil {
		if reserved, ok := reservations[p.id]; ok {
			u.ReservedTokens -= reserved
			if u.ReservedTokens < 0 {
				u.ReservedTokens = 0
			}
			delete(reservations, p.id)
			if len(reservations) == 0 {
				delete(m.reservations, p.taskID)
			}
		}
	}
	if s.InputTokens <= 0 {
		s.InputTokens = p.estInput
	}
	if s.OutputTokens <= 0 {
		s.OutputTokens = s.EstOutput
		if s.OutputTokens <= 0 {
			s.OutputTokens = int64(p.MaxOutput)
		}
	}
	u.InputTokens += s.InputTokens
	u.OutputTokens += s.OutputTokens
	u.CompletedCalls++
	if s.Cost > 0 || s.Priced {
		u.Cost += s.Cost
		u.PricedCalls++
	} else {
		u.UnpricedCalls++
	}
	snapshot := durableBudgetSnapshot(u)
	m.bmu.Unlock()
	// The reservation is already settled in memory; the full durable snapshot
	// is idempotent and does not block other admissions on database latency.
	m.persistUsage(snapshot)
}

func (p *BudgetPermit) Release() {
	if p == nil || p.policy == nil {
		return
	}
	m := p.policy
	m.bmu.Lock()
	if p.settled {
		m.bmu.Unlock()
		return
	}
	p.settled = true
	if u := m.usage[p.taskID]; u != nil {
		if reservations := m.reservations[p.taskID]; reservations != nil {
			if reserved, ok := reservations[p.id]; ok {
				u.ReservedTokens -= reserved
				if u.ReservedTokens < 0 {
					u.ReservedTokens = 0
				}
				delete(reservations, p.id)
				if len(reservations) == 0 {
					delete(m.reservations, p.taskID)
				}
			}
		}
	}
	m.bmu.Unlock()
}

// EstimateNextRequestTokens gives a conservative preflight estimate. It is
// only a reservation; settled spend always uses provider-reported usage.
func EstimateNextRequestTokens(req Request) int {
	raw, _ := json.Marshal(req)
	n := len(raw)/3 + len(req.Tools)*24 + 32
	if n < 1 {
		n = 1
	}
	return n
}
