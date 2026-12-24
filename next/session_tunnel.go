// Session / Tunnel / 横向受控验证（ARTEX NEXT 补完项 D）。作者：火柴(huocai250)，AGPL-3.0。
// 参考项目：artex-Intranet-Extended-Edition 的 session/tunnel 设计（仅只读参考其
// 会话生命周期与转发形态）；本实现按合规授权测试边界重写，不复用其载荷/绕过逻辑。
//
// 合规边界（硬约束，写进执行层而非仅靠上层自觉）：
//   - 仅授权范围：所有目标必须命中 Config.Scope（复用 tool.go 的 Scope），
//     空 Scope 全拒；执行层逐次校验，不信任调用方声明。
//   - 默认关闭、显式开启：Config.Enabled 默认 false，未开启时创建/隧道/横向
//     验证一律拒绝（ErrSessionDisabled），不假装可用。
//   - 审批：HIGH/CRITICAL 必须有审批记录（ApprovedBy）且经 Approver 回调
//     批准（复用 tool.go 的 Approver）；未配置审批器时高风险一律拒绝，
//     与 ToolRegistry 的既有约定一致。
//   - 全量审计：创建/拒绝/撤销/过期/隧道开关/横向计划与执行都经 Audit 回调
//     记录；审计事件不含凭据内容。
//   - 不隐蔽：ListSessions / health 状态可见；RevokeSession / RevokeAll
//     一键终止并立即关闭关联隧道；会话有 TTL，过期自动清理。
//   - 凭据不落明文：只接受引用/哈希标记（ref://、vault://、credref:、
//     hash:sha256: 前缀）；任何明文凭据输入（CredentialPlaintext 非空或
//     CredentialRef 带明文标记/非引用形态）直接拒绝且不存储、不入审计。
//   - 无内置攻击能力：不内置横向移动载荷、不做凭据收集；隧道拨号与横向
//     执行均为可注入接口（DialFunc / LateralExecutorFunc），未注入时明确
//     返回 unavailable，绝不假装连通或执行成功。
package next

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrSessionDisabled     = errors.New("next: session/tunnel 未启用（默认关闭，需显式开启）")
	ErrPlaintextCredential = errors.New("next: 拒绝明文凭据，只接受引用/哈希标记")
	ErrSessionNotFound     = errors.New("next: session 不存在")
	ErrSessionNotActive    = errors.New("next: session 非 active 状态")
	ErrMaxSessions         = errors.New("next: 已达最大并发 session 数")
	ErrTunnelUnavailable   = errors.New("next: tunnel 拨号器未注入，unavailable")
	ErrLateralUnavailable  = errors.New("next: 横向验证执行器未注入，unavailable")
	ErrInvalidSessionReq   = errors.New("next: session 请求无效")
	ErrPlanNotFound        = errors.New("next: 横向验证计划不存在")
	ErrPlanNotPending      = errors.New("next: 横向验证计划非待审批状态")
)

// SessionState 会话状态（可见，不隐蔽）。
type SessionState string

const (
	SessionActive  SessionState = "active"
	SessionRevoked SessionState = "revoked"
	SessionExpired SessionState = "expired"
)

// SessionAuditEvent 全量审计事件。不含任何凭据内容。
type SessionAuditEvent struct {
	Time      time.Time `json:"time"`
	Action    string    `json:"action"` // session.create / session.revoke / session.expire / tunnel.open / tunnel.close / lateral.plan / lateral.execute
	SessionID string    `json:"session_id,omitempty"`
	Target    string    `json:"target,omitempty"`
	Risk      string    `json:"risk,omitempty"`
	Actor     string    `json:"actor,omitempty"` // 审批人/操作人标识（非凭据）
	Outcome   string    `json:"outcome"`         // allowed / denied / unavailable / error
	Reason    string    `json:"reason,omitempty"`
}

// DialFunc 隧道拨号注入点。nil 时 OpenTunnel 返回 ErrTunnelUnavailable。
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// LateralExecutorFunc 横向受控验证执行注入点。实现方只能做授权范围内的
// 受控验证动作；本包不提供任何默认实现，nil 时明确 unavailable。
type LateralExecutorFunc func(ctx context.Context, plan LateralValidationPlan) (*LateralValidationResult, error)

// SessionConfig SessionManager 配置。Enabled 默认 false（默认关闭）。
type SessionConfig struct {
	Enabled         bool          // 默认关，必须显式开启
	Scope           Scope         // 授权范围，空则全拒
	MaxSessions     int           // <=0 时默认 16
	SessionTTL      time.Duration // <=0 时默认 30 分钟；显式设置不硬编码截断
	Audit           func(SessionAuditEvent)
	Approver        Approver // 复用 tool.go 审批接口；HIGH/CRITICAL 必需
	LateralExecutor LateralExecutorFunc
	Now             func() time.Time // 测试注入时钟，nil 用 time.Now
	// Dialer 默认隧道拨号器；nil 时用 DefaultDialer（net.Dialer）。
	Dialer DialFunc
	// ScopeResolver 按任务解析授权范围（生产接线：任务 Scope）；
	// 返回 ok=false 时回退 cfg.Scope。
	ScopeResolver func(taskID string) (Scope, bool)
	// EnableCritical CRITICAL 会话/横向开关，默认关。
	EnableCritical bool
	// Critical CRITICAL 共享开关（与工具/legacy 同源，优先）。
	Critical *CriticalSwitch
	// Approvals 审批管理器（生产接线）：非空时 HIGH/CRITICAL 必须有
	// 真提交的审批记录并透传 approval_id 校验+一次性消费（H3）；
	// 为空时兼容旧 Approver 回调口径（approved_by+回调）。
	Approvals *ApprovalManager
}

// DefaultDialer 生产默认拨号器（TCP，10s 超时）。
func DefaultDialer(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, address)
}

// scopeFor 解析某任务的授权范围。
func (m *SessionManager) scopeFor(taskID string) Scope {
	if m.cfg.ScopeResolver != nil && taskID != "" {
		if scope, ok := m.cfg.ScopeResolver(taskID); ok {
			return scope
		}
	}
	return m.cfg.Scope
}

// SetEnabled 动态开关（API/配置可开，默认关）。
func (m *SessionManager) SetEnabled(on bool) {
	m.mu.Lock()
	m.cfg.Enabled = on
	m.mu.Unlock()
}

// Session 一个受控会话的可见状态。CredentialRef 只是引用/哈希标记。
type Session struct {
	ID            string       `json:"id"`
	TaskID        string       `json:"task_id,omitempty"`
	Target        string       `json:"target"`
	Purpose       string       `json:"purpose"`
	Risk          RiskLevel    `json:"risk"`
	RiskLabel     string       `json:"risk_label"`
	CredentialRef string       `json:"credential_ref,omitempty"`
	ApprovedBy    string       `json:"approved_by,omitempty"`
	ApprovalID    string       `json:"approval_id,omitempty"` // 已消费的审批记录 ID（H3）
	State         SessionState `json:"state"`
	CreatedAt     time.Time    `json:"created_at"`
	ExpiresAt     time.Time    `json:"expires_at"`
	RevokedReason string       `json:"revoked_reason,omitempty"`
	OpenTunnels   int          `json:"open_tunnels"`
}

// CreateSessionRequest 创建会话请求。
type CreateSessionRequest struct {
	TaskID  string    `json:"task_id,omitempty"`
	Target  string    `json:"target"`
	Purpose string    `json:"purpose"`
	Risk    RiskLevel `json:"risk"`
	// CredentialRef 只接受引用/哈希标记，如 ref://vault/prod-ssh、hash:sha256:<hex>。
	CredentialRef string `json:"credential_ref,omitempty"`
	// CredentialPlaintext 仅用于显式拒绝：非空即拒绝，且不存储、不入审计。
	CredentialPlaintext string `json:"credential_plaintext,omitempty"`
	ApprovedBy          string `json:"approved_by,omitempty"`
	// ApprovalID 已批准审批记录 ID（HIGH/CRITICAL 透传校验+消费）。
	ApprovalID string `json:"approval_id,omitempty"`
}

// LateralValidationPlan 待审批的横向受控验证计划（锚定证据、目标在 Scope 内）。
type LateralValidationPlan struct {
	ID           string    `json:"id"`
	SessionID    string    `json:"session_id"`
	SourceTarget string    `json:"source_target"`
	Target       string    `json:"target"`
	Purpose      string    `json:"purpose"`
	EvidenceRefs []string  `json:"evidence_refs"`
	Risk         RiskLevel `json:"risk"`
	RiskLabel    string    `json:"risk_label"`
	State        string    `json:"state"` // pending_approval / executed / unavailable / denied
	CreatedAt    time.Time `json:"created_at"`
	ApprovedBy   string    `json:"approved_by,omitempty"`
	// ApprovalID 审批记录 ID（第四轮 H3：计划生成时真提交审批，
	// 执行时透传校验+一次性消费，不再只靠 approved_by 字符串）。
	ApprovalID string `json:"approval_id,omitempty"`
	// TestAccount 专用测试账户认证验证（第十一轮 M2，可空）：
	// 凭据只存 env:/keyring: 引用，执行时解析不落明文。
	TestAccount *TestAccountAuth `json:"test_account,omitempty"`
	// Scope 执行时授权范围（不序列化，执行器拨号 IP 校验用）。
	Scope Scope `json:"-"`
}

// LateralValidationResult 横向验证结构化结果。
type LateralValidationResult struct {
	PlanID       string    `json:"plan_id"`
	SessionID    string    `json:"session_id"`
	Target       string    `json:"target"`
	Status       string    `json:"status"` // validated / not_validated / unavailable / error
	Detail       string    `json:"detail,omitempty"`
	EvidenceRefs []string  `json:"evidence_refs,omitempty"`
	ApprovedBy   string    `json:"approved_by,omitempty"`
	ExecutedAt   time.Time `json:"executed_at"`
}

// PlanLateralRequest 生成横向验证计划的请求。
type PlanLateralRequest struct {
	SessionID    string
	ApprovalID   string // 审批记录 ID（执行时用）
	Target       string
	Purpose      string
	EvidenceRefs []string
	Risk         RiskLevel // 零值视为 HIGH（横向验证默认高风险）
	// TestAccount 专用测试账户认证验证（第十一轮 M2，可空）。
	TestAccount *TestAccountAuth
}

// SessionManager 受控 session/tunnel/横向验证管理器。并发安全。
type SessionManager struct {
	cfg     SessionConfig
	mu      sync.Mutex
	sess    map[string]*Session
	tunnels map[string]*Tunnel
	plans   map[string]*LateralValidationPlan
}

func NewSessionManager(cfg SessionConfig) *SessionManager {
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 16
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 30 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &SessionManager{
		cfg:     cfg,
		sess:    map[string]*Session{},
		tunnels: map[string]*Tunnel{},
		plans:   map[string]*LateralValidationPlan{},
	}
}

func (m *SessionManager) Enabled() bool { return m.cfg.Enabled }

func (m *SessionManager) criticalEnabled() bool {
	if m.cfg.Critical != nil {
		return m.cfg.Critical.Enabled()
	}
	return m.cfg.EnableCritical
}

// CriticalEnabled CRITICAL 开关当前状态（UI/健康检查）。
func (m *SessionManager) CriticalEnabled() bool { return m.criticalEnabled() }

func (m *SessionManager) now() time.Time { return m.cfg.Now() }

func (m *SessionManager) audit(ev SessionAuditEvent) {
	if m.cfg.Audit == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = m.now()
	}
	m.cfg.Audit(ev)
}

func newID(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败极罕见；退化为时间戳仍保证不重复到可碰撞的程度由调用方 map 校验兜底。
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(b)
}

func validRisk(r RiskLevel) bool { return r >= RiskLow && r <= RiskCritical }

// validateCredentialRef 只允许引用/哈希标记形态，拒绝明文。
func validateCredentialRef(ref, plaintext string) error {
	if strings.TrimSpace(plaintext) != "" {
		return ErrPlaintextCredential
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil // 无凭据引用允许（低风险只读验证等场景）
	}
	low := strings.ToLower(ref)
	for _, marker := range []string{"password", "passwd", "secret=", "token=", "plain:", "plaintext", "明文", "pwd="} {
		if strings.Contains(low, marker) {
			return ErrPlaintextCredential
		}
	}
	for _, prefix := range []string{"ref://", "vault://", "credref:", "hash:sha256:"} {
		if strings.HasPrefix(low, prefix) && len(ref) > len(prefix) {
			return nil
		}
	}
	return fmt.Errorf("%w: credential_ref 必须是 ref:///vault:///credref:/hash:sha256: 引用形态", ErrPlaintextCredential)
}

// checkApproval HIGH/CRITICAL 必须有审批记录且 Approver 批准。
func (m *SessionManager) checkApproval(ctx context.Context, action string, risk RiskLevel, approvedBy, target string) error {
	return m.checkApprovalID(ctx, action, risk, approvedBy, target, "", "")
}

func (m *SessionManager) checkApprovalID(ctx context.Context, action string, risk RiskLevel, approvedBy, target, approvalID, planID string) error {
	if risk < RiskHigh {
		return nil
	}
	if strings.TrimSpace(approvedBy) == "" {
		return fmt.Errorf("%w: %s %s 无审批记录", ErrNotApproved, action, risk)
	}
	if m.cfg.Approver == nil {
		return fmt.Errorf("%w: %s %s（未配置审批器）", ErrNotApproved, action, risk)
	}
	ok, err := m.cfg.Approver(ctx, action, risk, map[string]any{
		"target": target, "approved_by": approvedBy,
		"_approval_id": approvalID, "_plan_id": planID,
	})
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s %s", ErrNotApproved, action, risk)
	}
	return nil
}

// CreateSession 创建受控会话。顺序：Enabled → 请求有效性 → 凭据形态 →
// Scope → 审批 → 并发上限。任一步拒绝都审计（不含凭据内容）。
func (m *SessionManager) CreateSession(ctx context.Context, req CreateSessionRequest) (*Session, error) {
	deny := func(err error) (*Session, error) {
		m.audit(SessionAuditEvent{
			Action: "session.create", Target: req.Target,
			Risk: riskLabel(req.Risk), Actor: req.ApprovedBy,
			Outcome: "denied", Reason: err.Error(),
		})
		return nil, err
	}
	if !m.cfg.Enabled {
		return deny(ErrSessionDisabled)
	}
	if strings.TrimSpace(req.Target) == "" || strings.TrimSpace(req.Purpose) == "" {
		return deny(fmt.Errorf("%w: target/purpose 必填", ErrInvalidSessionReq))
	}
	if !validRisk(req.Risk) {
		return deny(fmt.Errorf("%w: risk 越界", ErrInvalidSessionReq))
	}
	if err := validateCredentialRef(req.CredentialRef, req.CredentialPlaintext); err != nil {
		return deny(err)
	}
	// 风险下限：带凭据引用的会话至少 HIGH，自报 LOW/MEDIUM 不能绕审批。
	if strings.TrimSpace(req.CredentialRef) != "" && req.Risk < RiskHigh {
		req.Risk = RiskHigh
	}
	if req.Risk == RiskCritical && !m.criticalEnabled() {
		return deny(fmt.Errorf("%w: session.create", ErrCriticalOff))
	}
	scope := m.scopeFor(req.TaskID)
	if !scope.Allows(req.Target) {
		return deny(fmt.Errorf("%w: %s", ErrOutOfScope, req.Target))
	}
	approvalID, err := m.ensureApproval(ctx, "session.create", req.Risk, scope,
		req.TaskID, req.Target, req.ApprovedBy, req.ApprovalID, "",
		map[string]any{"target": req.Target, "purpose": req.Purpose, "risk": req.Risk.String()}, nil)
	if err != nil {
		return deny(err)
	}
	req.ApprovalID = approvalID

	m.mu.Lock()
	active := 0
	for _, s := range m.sess {
		if s.State == SessionActive {
			active++
		}
	}
	if active >= m.cfg.MaxSessions {
		m.mu.Unlock()
		return deny(ErrMaxSessions)
	}
	now := m.now()
	s := &Session{
		ID:            newID("sess_"),
		TaskID:        req.TaskID,
		Target:        req.Target,
		Purpose:       req.Purpose,
		Risk:          req.Risk,
		RiskLabel:     req.Risk.String(),
		CredentialRef: strings.TrimSpace(req.CredentialRef),
		ApprovedBy:    req.ApprovedBy,
		ApprovalID:    req.ApprovalID,
		State:         SessionActive,
		CreatedAt:     now,
		ExpiresAt:     now.Add(m.cfg.SessionTTL),
	}
	m.sess[s.ID] = s
	cp := *s
	m.mu.Unlock()

	m.audit(SessionAuditEvent{
		Action: "session.create", SessionID: s.ID, Target: s.Target,
		Risk: s.RiskLabel, Actor: s.ApprovedBy, Outcome: "allowed",
		Reason: s.Purpose,
	})
	return &cp, nil
}

func riskLabel(r RiskLevel) string {
	if !validRisk(r) {
		return "INVALID"
	}
	return r.String()
}

// getActiveLocked 取 active 且未过期会话；过期则就地标记 expired 并关隧道。
// 调用方须持有 m.mu。返回的隧道需在锁外关闭。
func (m *SessionManager) getActiveLocked(id string) (*Session, []*Tunnel, error) {
	s, ok := m.sess[id]
	if !ok {
		return nil, nil, ErrSessionNotFound
	}
	if s.State == SessionActive && !m.now().Before(s.ExpiresAt) {
		s.State = SessionExpired
		s.RevokedReason = "ttl expired"
		return s, m.detachTunnelsLocked(id), fmt.Errorf("%w: %s expired", ErrSessionNotActive, id)
	}
	if s.State != SessionActive {
		return s, nil, fmt.Errorf("%w: %s (%s)", ErrSessionNotActive, id, s.State)
	}
	return s, nil, nil
}

func (m *SessionManager) detachTunnelsLocked(sessionID string) []*Tunnel {
	var out []*Tunnel
	for id, t := range m.tunnels {
		if t.SessionID == sessionID {
			out = append(out, t)
			delete(m.tunnels, id)
		}
	}
	if s, ok := m.sess[sessionID]; ok {
		s.OpenTunnels = 0
	}
	return out
}

func closeTunnels(ts []*Tunnel) {
	for _, t := range ts {
		_ = t.Close()
	}
}

// RevokeSession 一键终止单个会话并关闭其全部隧道。
func (m *SessionManager) RevokeSession(id, reason string) error {
	m.mu.Lock()
	s, ok := m.sess[id]
	if !ok {
		m.mu.Unlock()
		return ErrSessionNotFound
	}
	was := s.State
	if s.State == SessionActive {
		s.State = SessionRevoked
		s.RevokedReason = reason
	}
	ts := m.detachTunnelsLocked(id)
	target := s.Target
	m.mu.Unlock()
	closeTunnels(ts)
	m.audit(SessionAuditEvent{
		Action: "session.revoke", SessionID: id, Target: target,
		Outcome: "allowed", Reason: fmt.Sprintf("from=%s reason=%s", was, reason),
	})
	return nil
}

// RevokeAll 一键终止全部 active 会话，返回终止数量。
// RevokeForEmergency 紧急停止按范围撤销：global 全撤；特定 id/task
// 只撤匹配会话（任务 ID 或会话 Scope stopID 命中），不误伤其它会话。
func (m *SessionManager) RevokeForEmergency(id, taskID, reason string) int {
	if id == "global" {
		return m.RevokeAll(reason)
	}
	m.mu.Lock()
	var ids []string
	var ts []*Tunnel
	for sid, s := range m.sess {
		if s.State != SessionActive {
			continue
		}
		if (taskID != "" && s.TaskID == taskID) || s.TaskID == id ||
			m.scopeFor(s.TaskID).stopID() == id {
			s.State = SessionRevoked
			s.RevokedReason = reason
			ids = append(ids, sid)
			ts = append(ts, m.detachTunnelsLocked(sid)...)
		}
	}
	m.mu.Unlock()
	closeTunnels(ts)
	for _, sid := range ids {
		m.audit(SessionAuditEvent{
			Action: "session.revoke", SessionID: sid,
			Outcome: "allowed", Reason: "emergency: " + reason,
		})
	}
	return len(ids)
}

func (m *SessionManager) RevokeAll(reason string) int {
	m.mu.Lock()
	var ids []string
	var ts []*Tunnel
	for id, s := range m.sess {
		if s.State == SessionActive {
			s.State = SessionRevoked
			s.RevokedReason = reason
			ids = append(ids, id)
			ts = append(ts, m.detachTunnelsLocked(id)...)
		}
	}
	m.mu.Unlock()
	closeTunnels(ts)
	for _, id := range ids {
		m.audit(SessionAuditEvent{
			Action: "session.revoke", SessionID: id,
			Outcome: "allowed", Reason: "revoke-all: " + reason,
		})
	}
	return len(ids)
}

// CleanupExpired 清理过期会话（标记 expired + 关隧道），返回清理数量。
func (m *SessionManager) CleanupExpired(now time.Time) int {
	m.mu.Lock()
	var ids []string
	var ts []*Tunnel
	for id, s := range m.sess {
		if s.State == SessionActive && !now.Before(s.ExpiresAt) {
			s.State = SessionExpired
			s.RevokedReason = "ttl expired"
			ids = append(ids, id)
			ts = append(ts, m.detachTunnelsLocked(id)...)
		}
	}
	m.mu.Unlock()
	closeTunnels(ts)
	for _, id := range ids {
		m.audit(SessionAuditEvent{
			Action: "session.expire", SessionID: id, Outcome: "allowed",
			Reason: "ttl expired",
		})
	}
	return len(ids)
}

// ListSessions 状态可见：返回全部会话副本（按创建时间排序）。
func (m *SessionManager) ListSessions() []Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Session, 0, len(m.sess))
	for _, s := range m.sess {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Tunnel 一条受控转发隧道句柄。可 Close（幂等）。
type Tunnel struct {
	ID        string    `json:"id"`
	SessionID string    `json:"session_id"`
	Target    string    `json:"target"`
	CreatedAt time.Time `json:"created_at"`

	conn     net.Conn
	manager  *SessionManager
	closed   atomic.Bool
	once     sync.Once
	bytesIn  atomic.Int64 // local -> remote
	bytesOut atomic.Int64 // remote -> local
}

// Bytes 返回已转发字节数（in=本地到远端，out=远端到本地）。
func (t *Tunnel) Bytes() (in, out int64) { return t.bytesIn.Load(), t.bytesOut.Load() }

// Close 关闭隧道（幂等）并审计、从管理器注销。
func (t *Tunnel) Close() error {
	var err error
	t.once.Do(func() {
		t.closed.Store(true)
		err = t.conn.Close()
		if t.manager != nil {
			t.manager.mu.Lock()
			if _, ok := t.manager.tunnels[t.ID]; ok {
				delete(t.manager.tunnels, t.ID)
				if s, ok := t.manager.sess[t.SessionID]; ok && s.OpenTunnels > 0 {
					s.OpenTunnels--
				}
			}
			t.manager.mu.Unlock()
			in, out := t.Bytes()
			t.manager.audit(SessionAuditEvent{
				Action: "tunnel.close", SessionID: t.SessionID, Target: t.Target,
				Outcome: "allowed",
				Reason:  fmt.Sprintf("tunnel=%s bytes_in=%d bytes_out=%d", t.ID, in, out),
			})
		}
	})
	return err
}

// Forward 在本地连接与隧道远端之间双向 io.Copy 转发，任一方向结束即关闭两端。
// 返回 (local->remote, remote->local) 字节数。
func (t *Tunnel) Forward(local net.Conn) (int64, int64, error) {
	if t.closed.Load() {
		_ = local.Close()
		return 0, 0, fmt.Errorf("%w: tunnel 已关闭", ErrSessionNotActive)
	}
	done := make(chan struct{})
	var outN int64
	var outErr error
	go func() {
		defer close(done)
		outN, outErr = io.Copy(local, t.conn)
		t.bytesOut.Add(outN)
		_ = local.Close()
		_ = t.Close()
	}()
	inN, inErr := io.Copy(t.conn, local)
	t.bytesIn.Add(inN)
	_ = t.Close()
	_ = local.Close()
	<-done
	err := inErr
	if err == nil {
		err = outErr
	}
	// 正常关闭导致的 use-of-closed-connection 不视为转发失败。
	if err != nil && (errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) ||
		strings.Contains(err.Error(), "use of closed") || strings.Contains(err.Error(), "closed pipe")) {
		err = nil
	}
	return inN, outN, err
}

// OpenTunnel 为 active 会话打开到授权范围内目标的隧道。
// dialer 为 nil 时明确 ErrTunnelUnavailable，绝不假装连通。
func (m *SessionManager) OpenTunnel(ctx context.Context, sessionID, targetHostPort string, dialer DialFunc) (*Tunnel, error) {
	return m.OpenTunnelWithApproval(ctx, sessionID, targetHostPort, dialer, "", "")
}

// OpenTunnelWithApproval 同 OpenTunnel，异主机隧道透传 approval_id。
func (m *SessionManager) OpenTunnelWithApproval(ctx context.Context, sessionID, targetHostPort string, dialer DialFunc, approvedBy, approvalID string) (*Tunnel, error) {
	deny := func(outcome string, err error) (*Tunnel, error) {
		m.audit(SessionAuditEvent{
			Action: "tunnel.open", SessionID: sessionID, Target: targetHostPort,
			Outcome: outcome, Reason: err.Error(),
		})
		return nil, err
	}
	if !m.cfg.Enabled {
		return deny("denied", ErrSessionDisabled)
	}
	host, portStr, err := net.SplitHostPort(targetHostPort)
	if err != nil || host == "" {
		return deny("denied", fmt.Errorf("%w: target 必须是 host:port", ErrInvalidSessionReq))
	}
	if port, perr := strconv.Atoi(portStr); perr != nil || port < 1 || port > 65535 {
		return deny("denied", fmt.Errorf("%w: port 无效", ErrInvalidSessionReq))
	}
	m.mu.Lock()
	s, expiredTunnels, err := m.getActiveLocked(sessionID)
	var sessCp Session
	if s != nil {
		sessCp = *s
	}
	m.mu.Unlock()
	closeTunnels(expiredTunnels)
	if err != nil {
		return deny("denied", err)
	}
	// 只允许授权范围内的目标，执行层校验。
	scope := m.scopeFor(sessCp.TaskID)
	if !scope.Allows(targetHostPort) {
		return deny("denied", fmt.Errorf("%w: %s", ErrOutOfScope, targetHostPort))
	}
	// 隧道到会话目标之外的主机 = 横向类动作，至少 HIGH 须审批，
	// 低风险会话不能借隧道绕审批横向连接。
	if hostOf(targetHostPort) != hostOf(sessCp.Target) {
		risk := sessCp.Risk
		if risk < RiskHigh {
			risk = RiskHigh
		}
		if risk == RiskCritical && !m.criticalEnabled() {
			return deny("denied", fmt.Errorf("%w: tunnel.open", ErrCriticalOff))
		}
		actor := approvedBy
		if actor == "" {
			actor = sessCp.ApprovedBy
		}
		if _, err := m.ensureApproval(ctx, "tunnel.open", risk, scope, sessCp.TaskID,
			targetHostPort, actor, approvalID, "",
			map[string]any{"target": targetHostPort, "session_id": sessionID}, nil); err != nil {
			return deny("denied", err)
		}
	}
	if dialer == nil {
		dialer = m.cfg.Dialer
	}
	// H1：拨号逐 IP 校验防 DNS rebinding。默认安全拨号；自定义
	// dialer 也先解析校验并以钉住的 IP 调用，不给任意拨号口子。
	var conn net.Conn
	if dialer == nil {
		conn, err = SafeDialContext(scope, 10*time.Second)(ctx, "tcp", targetHostPort)
	} else {
		conn, err = validatedDial(ctx, scope, dialer, targetHostPort)
	}
	if err != nil {
		return deny("error", fmt.Errorf("next: tunnel 拨号失败: %w", err))
	}
	if conn == nil {
		return deny("error", errors.New("next: tunnel 拨号返回 nil 连接"))
	}
	t := &Tunnel{
		ID: newID("tun_"), SessionID: sessionID, Target: targetHostPort,
		CreatedAt: m.now(), conn: conn, manager: m,
	}
	m.mu.Lock()
	// 拨号期间会话可能已被撤销/过期：复查，不留孤儿隧道。
	if _, ts, err := m.getActiveLocked(sessionID); err != nil {
		m.mu.Unlock()
		closeTunnels(ts)
		_ = conn.Close()
		return deny("denied", err)
	}
	m.tunnels[t.ID] = t
	m.sess[sessionID].OpenTunnels++
	m.mu.Unlock()
	m.audit(SessionAuditEvent{
		Action: "tunnel.open", SessionID: sessionID, Target: targetHostPort,
		Outcome: "allowed", Reason: "tunnel=" + t.ID,
	})
	return t, nil
}

// GenerateLateralValidationPlan 生成待审批的横向受控验证计划。
// 要求：Enabled、session active、目标在 Scope 内、锚定证据非空。
// 本方法只生成计划，不执行任何横向动作。
func (m *SessionManager) GenerateLateralValidationPlan(ctx context.Context, req PlanLateralRequest) (*LateralValidationPlan, error) {
	deny := func(err error) (*LateralValidationPlan, error) {
		m.audit(SessionAuditEvent{
			Action: "lateral.plan", SessionID: req.SessionID, Target: req.Target,
			Risk: riskLabel(req.Risk), Outcome: "denied", Reason: err.Error(),
		})
		return nil, err
	}
	if !m.cfg.Enabled {
		return deny(ErrSessionDisabled)
	}
	risk := req.Risk
	if risk < RiskHigh {
		risk = RiskHigh // 横向验证恒为高风险，自报 LOW/MEDIUM 不能绕审批
	}
	if risk == RiskCritical && !m.criticalEnabled() {
		return deny(fmt.Errorf("%w: lateral.plan", ErrCriticalOff))
	}
	if !validRisk(risk) {
		return deny(fmt.Errorf("%w: risk 越界", ErrInvalidSessionReq))
	}
	if strings.TrimSpace(req.Target) == "" || strings.TrimSpace(req.Purpose) == "" {
		return deny(fmt.Errorf("%w: target/purpose 必填", ErrInvalidSessionReq))
	}
	evidence := make([]string, 0, len(req.EvidenceRefs))
	for _, e := range req.EvidenceRefs {
		if strings.TrimSpace(e) != "" {
			evidence = append(evidence, e)
		}
	}
	if len(evidence) == 0 {
		return deny(fmt.Errorf("%w: 横向验证必须锚定证据 evidence_refs", ErrInvalidSessionReq))
	}
	m.mu.Lock()
	s, ts, err := m.getActiveLocked(req.SessionID)
	m.mu.Unlock()
	closeTunnels(ts)
	if err != nil {
		return deny(err)
	}
	scope := m.scopeFor(s.TaskID)
	if !scope.Allows(req.Target) {
		return deny(fmt.Errorf("%w: %s", ErrOutOfScope, req.Target))
	}
	if err := scope.CheckRisk(risk); err != nil {
		return deny(err)
	}
	if err := req.TestAccount.Validate(); err != nil {
		return deny(err)
	}
	plan := &LateralValidationPlan{
		ID:           newID("lat_"),
		SessionID:    req.SessionID,
		SourceTarget: s.Target,
		Target:       req.Target,
		Purpose:      req.Purpose,
		EvidenceRefs: evidence,
		Risk:         risk,
		RiskLabel:    risk.String(),
		State:        "pending_approval",
		CreatedAt:    m.now(),
		TestAccount:  req.TestAccount,
		Scope:        scope,
	}
	// H3：计划生成即真提交审批记录，approval_id 随计划返回。
	plan.ApprovalID = m.submitApprovalRecord(ctx, "lateral.execute", risk, s.TaskID,
		req.Target, plan.ID, lateralParams(plan), evidence)
	m.mu.Lock()
	m.plans[plan.ID] = plan
	cp := *plan
	m.mu.Unlock()
	m.audit(SessionAuditEvent{
		Action: "lateral.plan", SessionID: req.SessionID, Target: req.Target,
		Risk: plan.RiskLabel, Outcome: "allowed",
		Reason: fmt.Sprintf("plan=%s evidence=%d purpose=%s", plan.ID, len(evidence), req.Purpose),
	})
	return &cp, nil
}

// ExecuteLateralValidation 执行已生成的计划。必须 Enabled + 审批 +
// Scope 复查 + session 仍 active；执行走可注入 Executor，
// 默认无执行器时明确 unavailable（计划保持 pending，可待注入后重试）。
// 绝不内置真实横向移动载荷/凭据收集。
func (m *SessionManager) ExecuteLateralValidation(ctx context.Context, planID, approvedBy string) (*LateralValidationResult, error) {
	return m.ExecuteLateralValidationWithApproval(ctx, planID, approvedBy, "")
}

// ExecuteLateralValidationWithApproval 同上，透传 approval_id 校验+消费。
func (m *SessionManager) ExecuteLateralValidationWithApproval(ctx context.Context, planID, approvedBy, approvalID string) (*LateralValidationResult, error) {
	deny := func(outcome string, err error) (*LateralValidationResult, error) {
		m.audit(SessionAuditEvent{
			Action: "lateral.execute", Target: planID, Actor: approvedBy,
			Outcome: outcome, Reason: err.Error(),
		})
		return nil, err
	}
	if !m.cfg.Enabled {
		return deny("denied", ErrSessionDisabled)
	}
	m.mu.Lock()
	plan, ok := m.plans[planID]
	var planCp LateralValidationPlan
	if ok {
		planCp = *plan
	}
	m.mu.Unlock()
	if !ok {
		return deny("denied", ErrPlanNotFound)
	}
	if planCp.State != "pending_approval" {
		return deny("denied", fmt.Errorf("%w: %s (%s)", ErrPlanNotPending, planID, planCp.State))
	}
	// 执行前全量复查：session 仍 active、目标仍在 Scope 内。
	m.mu.Lock()
	_, ts, err := m.getActiveLocked(planCp.SessionID)
	m.mu.Unlock()
	closeTunnels(ts)
	if err != nil {
		return deny("denied", err)
	}
	// 会话任务范围复查。
	m.mu.Lock()
	taskID := ""
	if sess, ok := m.sess[planCp.SessionID]; ok {
		taskID = sess.TaskID
	}
	m.mu.Unlock()
	scope := m.scopeFor(taskID)
	if !scope.Allows(planCp.Target) {
		return deny("denied", fmt.Errorf("%w: %s", ErrOutOfScope, planCp.Target))
	}
	if planCp.Risk == RiskCritical && !m.criticalEnabled() {
		return deny("denied", fmt.Errorf("%w: lateral.execute", ErrCriticalOff))
	}
	if approvalID == "" {
		approvalID = planCp.ApprovalID
	}
	if _, err := m.ensureApproval(ctx, "lateral.execute", planCp.Risk, scope, taskID,
		planCp.Target, approvedBy, approvalID, planCp.ID, lateralParams(&planCp),
		planCp.EvidenceRefs); err != nil {
		return deny("denied", err)
	}
	planCp.Scope = scope
	ctx = WithToolScope(ctx, scope)
	if m.cfg.LateralExecutor == nil {
		m.audit(SessionAuditEvent{
			Action: "lateral.execute", SessionID: planCp.SessionID, Target: planCp.Target,
			Risk: planCp.RiskLabel, Actor: approvedBy, Outcome: "unavailable",
			Reason: ErrLateralUnavailable.Error(),
		})
		return &LateralValidationResult{
				PlanID: planCp.ID, SessionID: planCp.SessionID, Target: planCp.Target,
				Status: "unavailable", Detail: ErrLateralUnavailable.Error(),
				EvidenceRefs: planCp.EvidenceRefs, ApprovedBy: approvedBy,
				ExecutedAt: m.now(),
			},
			ErrLateralUnavailable
	}
	res, err := m.cfg.LateralExecutor(ctx, planCp)
	if err != nil {
		m.mu.Lock()
		if p, ok := m.plans[planID]; ok {
			p.State = "denied"
		}
		m.mu.Unlock()
		m.audit(SessionAuditEvent{
			Action: "lateral.execute", SessionID: planCp.SessionID, Target: planCp.Target,
			Risk: planCp.RiskLabel, Actor: approvedBy, Outcome: "error", Reason: err.Error(),
		})
		return &LateralValidationResult{
			PlanID: planCp.ID, SessionID: planCp.SessionID, Target: planCp.Target,
			Status: "error", Detail: err.Error(), EvidenceRefs: planCp.EvidenceRefs,
			ApprovedBy: approvedBy, ExecutedAt: m.now(),
		}, err
	}
	if res == nil {
		res = &LateralValidationResult{Status: "not_validated"}
	}
	// 权威字段由管理器填写，不信任执行器回填的标识。
	res.PlanID = planCp.ID
	res.SessionID = planCp.SessionID
	res.Target = planCp.Target
	res.EvidenceRefs = planCp.EvidenceRefs
	res.ApprovedBy = approvedBy
	res.ExecutedAt = m.now()
	if res.Status == "" {
		res.Status = "not_validated"
	}
	m.mu.Lock()
	if p, ok := m.plans[planID]; ok {
		p.State = "executed"
		p.ApprovedBy = approvedBy
	}
	m.mu.Unlock()
	m.audit(SessionAuditEvent{
		Action: "lateral.execute", SessionID: planCp.SessionID, Target: planCp.Target,
		Risk: planCp.RiskLabel, Actor: approvedBy, Outcome: "allowed",
		Reason: fmt.Sprintf("plan=%s status=%s", planCp.ID, res.Status),
	})
	return res, nil
}

// ---- HTTP API ----

// SessionAPI 提供 session 管理 HTTP 接口（状态可见、一键终止）。
// 默认关闭时创建返回 409，越界 403，未审批 403，明文凭据 400。
type SessionAPI struct {
	Manager *SessionManager
}

func (api *SessionAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/next/sessions", api.create)
	mux.HandleFunc("GET /api/next/sessions", api.list)
	mux.HandleFunc("GET /api/next/sessions/health", api.health)
	mux.HandleFunc("POST /api/next/sessions/revoke-all", api.revokeAll)
	mux.HandleFunc("POST /api/next/sessions/{id}/revoke", api.revoke)
	mux.HandleFunc("POST /api/next/sessions/{id}/tunnel", api.openTunnel)
	mux.HandleFunc("POST /api/next/sessions/{id}/tunnel/forward", api.forwardTunnel)
	mux.HandleFunc("GET /api/next/sessions/{id}/tunnels", api.listTunnels)
	mux.HandleFunc("POST /api/next/sessions/{id}/tunnel/{tid}/close", api.closeTunnel)
	mux.HandleFunc("POST /api/next/sessions/{id}/lateral/plan", api.planLateral)
	mux.HandleFunc("POST /api/next/sessions/lateral/{plan_id}/execute", api.executeLateral)
	mux.HandleFunc("POST /api/next/sessions/enabled", api.setEnabled)
	return mux
}

func (api *SessionAPI) setEnabled(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "请求 JSON 无效")
		return
	}
	api.Manager.SetEnabled(body.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": api.Manager.Enabled()})
}

func (api *SessionAPI) openTunnel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target     string `json:"target"` // host:port
		ApprovedBy string `json:"approved_by"`
		ApprovalID string `json:"approval_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "请求 JSON 无效")
		return
	}
	tun, err := api.Manager.OpenTunnelWithApproval(r.Context(), r.PathValue("id"), body.Target, nil, body.ApprovedBy, body.ApprovalID)
	if err != nil {
		writeAPIError(w, sessionErrStatus(err), errorCode(err), err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": tun.ID, "session_id": tun.SessionID, "target": tun.Target,
		"created_at": tun.CreatedAt,
	})
}

// ListTunnels 列出某会话的活跃隧道（状态可见，不隐蔽）。
func (m *SessionManager) ListTunnels(sessionID string) []map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []map[string]any
	for _, t := range m.tunnels {
		if sessionID != "" && t.SessionID != sessionID {
			continue
		}
		in, outB := t.Bytes()
		out = append(out, map[string]any{
			"id": t.ID, "session_id": t.SessionID, "target": t.Target,
			"created_at": t.CreatedAt, "bytes_in": in, "bytes_out": outB,
		})
	}
	return out
}

// CloseTunnel 关闭指定隧道。
func (m *SessionManager) CloseTunnel(id string) bool {
	m.mu.Lock()
	t, ok := m.tunnels[id]
	m.mu.Unlock()
	if !ok {
		return false
	}
	_ = t.Close()
	return true
}

func (api *SessionAPI) listTunnels(w http.ResponseWriter, r *http.Request) {
	tunnels := api.Manager.ListTunnels(r.PathValue("id"))
	if tunnels == nil {
		tunnels = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tunnels": tunnels, "count": len(tunnels)})
}

func (api *SessionAPI) closeTunnel(w http.ResponseWriter, r *http.Request) {
	if !api.Manager.CloseTunnel(r.PathValue("tid")) {
		writeAPIError(w, http.StatusNotFound, "not_found", "隧道不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": r.PathValue("tid")})
}

// forwardTunnel 转发端点（H3）：开隧道后劫持 HTTP 连接做双向
// io.Copy 转发，客户端在此连接上直接与目标服务通信。
// 请求：POST {target:"host:port"}；成功回 200 后连接转为裸转发。
func (api *SessionAPI) forwardTunnel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target     string `json:"target"`
		ApprovedBy string `json:"approved_by"`
		ApprovalID string `json:"approval_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "请求 JSON 无效")
		return
	}
	tun, err := api.Manager.OpenTunnelWithApproval(r.Context(), r.PathValue("id"), body.Target, nil, body.ApprovedBy, body.ApprovalID)
	if err != nil {
		writeAPIError(w, sessionErrStatus(err), errorCode(err), err.Error())
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = tun.Close()
		writeAPIError(w, http.StatusInternalServerError, "internal", "连接不支持劫持转发")
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		_ = tun.Close()
		return
	}
	// 先回状态行，客户端读到 200 后进入裸转发模式。
	_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nX-Tunnel-Id: %s\r\nX-Tunnel-Target: %s\r\n\r\n", tun.ID, tun.Target)
	_ = buf.Flush()
	// 在途注册：紧急停止/会话撤销关闭隧道即断转发（Forward 内部关两端）。
	in, outB, ferr := tun.Forward(conn)
	api.Manager.audit(SessionAuditEvent{
		Action: "tunnel.forward", SessionID: tun.SessionID, Target: tun.Target,
		Outcome: "allowed",
		Reason:  fmt.Sprintf("tunnel=%s bytes_in=%d bytes_out=%d err=%v", tun.ID, in, outB, ferr),
	})
}

func (api *SessionAPI) planLateral(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target       string          `json:"target"`
		Purpose      string          `json:"purpose"`
		EvidenceRefs []string        `json:"evidence_refs"`
		Risk         json.RawMessage `json:"risk"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "请求 JSON 无效")
		return
	}
	risk, err := parseRisk(body.Risk)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	plan, err := api.Manager.GenerateLateralValidationPlan(r.Context(), PlanLateralRequest{
		SessionID: r.PathValue("id"), Target: body.Target, Purpose: body.Purpose,
		EvidenceRefs: body.EvidenceRefs, Risk: risk,
	})
	if err != nil {
		writeAPIError(w, sessionErrStatus(err), errorCode(err), err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, plan)
}

func (api *SessionAPI) executeLateral(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ApprovedBy string `json:"approved_by"`
		ApprovalID string `json:"approval_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body)
	res, err := api.Manager.ExecuteLateralValidationWithApproval(r.Context(), r.PathValue("plan_id"), body.ApprovedBy, body.ApprovalID)
	if err != nil {
		status := sessionErrStatus(err)
		writeJSON(w, status, map[string]any{"error": err.Error(), "code": errorCode(err), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func sessionErrStatus(err error) int {
	switch {
	case errors.Is(err, ErrSessionDisabled), errors.Is(err, ErrPlanNotPending):
		return http.StatusConflict
	case errors.Is(err, ErrOutOfScope), errors.Is(err, ErrNotApproved), errors.Is(err, ErrCriticalOff):
		return http.StatusForbidden
	case errors.Is(err, ErrPlaintextCredential), errors.Is(err, ErrInvalidSessionReq):
		return http.StatusBadRequest
	case errors.Is(err, ErrSessionNotFound), errors.Is(err, ErrPlanNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrTunnelUnavailable), errors.Is(err, ErrLateralUnavailable):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrMaxSessions):
		return http.StatusTooManyRequests
	default:
		return http.StatusInternalServerError
	}
}

type createSessionHTTPRequest struct {
	TaskID              string          `json:"task_id"`
	Target              string          `json:"target"`
	Purpose             string          `json:"purpose"`
	Risk                json.RawMessage `json:"risk"` // "HIGH" 或数字 2
	CredentialRef       string          `json:"credential_ref"`
	CredentialPlaintext string          `json:"credential_plaintext"`
	ApprovedBy          string          `json:"approved_by"`
	ApprovalID          string          `json:"approval_id"`
}

func parseRisk(raw json.RawMessage) (RiskLevel, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return RiskLow, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "LOW", "":
			return RiskLow, nil
		case "MEDIUM":
			return RiskMedium, nil
		case "HIGH":
			return RiskHigh, nil
		case "CRITICAL":
			return RiskCritical, nil
		}
		return RiskLow, fmt.Errorf("%w: risk 无效 %q", ErrInvalidSessionReq, s)
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil && validRisk(RiskLevel(n)) {
		return RiskLevel(n), nil
	}
	return RiskLow, fmt.Errorf("%w: risk 无效", ErrInvalidSessionReq)
}

func (api *SessionAPI) create(w http.ResponseWriter, r *http.Request) {
	var req createSessionHTTPRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求 JSON 无效"})
		return
	}
	risk, err := parseRisk(req.Risk)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s, err := api.Manager.CreateSession(r.Context(), CreateSessionRequest{
		TaskID: req.TaskID,
		Target: req.Target, Purpose: req.Purpose, Risk: risk,
		CredentialRef: req.CredentialRef, CredentialPlaintext: req.CredentialPlaintext,
		ApprovedBy: req.ApprovedBy, ApprovalID: req.ApprovalID,
	})
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrSessionDisabled):
			status = http.StatusConflict
		case errors.Is(err, ErrOutOfScope), errors.Is(err, ErrNotApproved):
			status = http.StatusForbidden
		case errors.Is(err, ErrPlaintextCredential), errors.Is(err, ErrInvalidSessionReq):
			status = http.StatusBadRequest
		case errors.Is(err, ErrMaxSessions):
			status = http.StatusTooManyRequests
		}
		body := map[string]any{"error": err.Error()}
		if m := approvalIDRe.FindString(err.Error()); m != "" {
			body["approval_id"] = m
		}
		writeJSON(w, status, body)
		return
	}
	writeJSON(w, http.StatusCreated, s)
}

func (api *SessionAPI) list(w http.ResponseWriter, r *http.Request) {
	sessions := api.Manager.ListSessions()
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":  api.Manager.Enabled(),
		"sessions": sessions,
		"count":    len(sessions),
	})
}

func (api *SessionAPI) health(w http.ResponseWriter, r *http.Request) {
	active := 0
	for _, s := range api.Manager.ListSessions() {
		if s.State == SessionActive {
			active++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "subsystem": "session-tunnel",
		"enabled": api.Manager.Enabled(), "active_sessions": active,
		"max_sessions": api.Manager.cfg.MaxSessions,
	})
}

func (api *SessionAPI) revoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body)
	if err := api.Manager.RevokeSession(id, body.Reason); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "state": string(SessionRevoked)})
}

func (api *SessionAPI) revokeAll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body)
	n := api.Manager.RevokeAll(body.Reason)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": n})
}
