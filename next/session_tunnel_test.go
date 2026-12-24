// Session/Tunnel/横向受控验证测试。作者：火柴(huocai250)，AGPL-3.0。
// 全部 mock（net.Pipe / 注入执行器），不发真实网络请求、不含任何载荷。
package next

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type sessionAuditLog struct {
	mu  sync.Mutex
	evs []SessionAuditEvent
}

func (a *sessionAuditLog) add(ev SessionAuditEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.evs = append(a.evs, ev)
}

func (a *sessionAuditLog) find(action, outcome string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.evs {
		if e.Action == action && e.Outcome == outcome {
			return true
		}
	}
	return false
}

func approveAll(ctx context.Context, tool string, risk RiskLevel, args map[string]any) (bool, error) {
	return true, nil
}

func enabledManager(audit *sessionAuditLog) *SessionManager {
	cfg := SessionConfig{
		Enabled:  true,
		Scope:    Scope{Domains: []string{"example.com"}, CIDRs: []string{"10.0.0.0/8"}},
		Approver: approveAll,
	}
	if audit != nil {
		cfg.Audit = audit.add
	}
	return NewSessionManager(cfg)
}

func TestSessionDisabledByDefault(t *testing.T) {
	audit := &sessionAuditLog{}
	m := NewSessionManager(SessionConfig{
		Scope: Scope{Domains: []string{"example.com"}}, Audit: audit.add,
	})
	if m.Enabled() {
		t.Fatal("默认必须关闭")
	}
	_, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "验证", Risk: RiskLow,
	})
	if !errors.Is(err, ErrSessionDisabled) {
		t.Fatalf("默认关应拒绝: %v", err)
	}
	if !audit.find("session.create", "denied") {
		t.Fatal("拒绝也必须审计")
	}
	if _, err := m.OpenTunnel(context.Background(), "x", "host.example.com:22", nil); !errors.Is(err, ErrSessionDisabled) {
		t.Fatalf("默认关 tunnel 应拒绝: %v", err)
	}
	if _, err := m.GenerateLateralValidationPlan(context.Background(), PlanLateralRequest{
		SessionID: "x", Target: "b.example.com", Purpose: "p", EvidenceRefs: []string{"ev-1"},
	}); !errors.Is(err, ErrSessionDisabled) {
		t.Fatalf("默认关横向计划应拒绝: %v", err)
	}
}

func TestSessionOutOfScopeAndEmptyScope(t *testing.T) {
	m := enabledManager(nil)
	_, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "evil.other.com", Purpose: "验证", Risk: RiskLow,
	})
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("越界应拒绝: %v", err)
	}
	empty := NewSessionManager(SessionConfig{Enabled: true})
	if _, err := empty.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "验证",
	}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("空 Scope 全拒: %v", err)
	}
}

func TestSessionHighRiskNeedsApproval(t *testing.T) {
	m := enabledManager(nil)
	// 无审批记录
	if _, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "验证", Risk: RiskHigh,
	}); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("HIGH 无审批记录应拒绝: %v", err)
	}
	// 有记录但审批器拒绝
	m2 := NewSessionManager(SessionConfig{
		Enabled: true, EnableCritical: true, Scope: Scope{Domains: []string{"example.com"}},
		Approver: func(ctx context.Context, tool string, risk RiskLevel, args map[string]any) (bool, error) {
			return false, nil
		},
	})
	if _, err := m2.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "验证", Risk: RiskCritical, ApprovedBy: "alice",
	}); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("审批器拒绝应拒绝: %v", err)
	}
	// 未配置审批器时高风险一律拒绝（与 ToolRegistry 约定一致）
	m3 := NewSessionManager(SessionConfig{
		Enabled: true, Scope: Scope{Domains: []string{"example.com"}},
	})
	if _, err := m3.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "验证", Risk: RiskHigh, ApprovedBy: "alice",
	}); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("无审批器 HIGH 应拒绝: %v", err)
	}
}

func TestSessionPlaintextCredentialRejected(t *testing.T) {
	audit := &sessionAuditLog{}
	m := enabledManager(audit)
	for _, req := range []CreateSessionRequest{
		{Target: "host.example.com", Purpose: "p", CredentialPlaintext: "hunter2"},
		{Target: "host.example.com", Purpose: "p", CredentialRef: "password=hunter2"},
		{Target: "host.example.com", Purpose: "p", CredentialRef: "hunter2"},
	} {
		if _, err := m.CreateSession(context.Background(), req); !errors.Is(err, ErrPlaintextCredential) {
			t.Fatalf("明文凭据应拒绝 %+v: %v", req, err)
		}
	}
	// 引用/哈希标记允许（带凭据引用恒 HIGH，须审批记录+审批器通过）
	m.cfg.Approver = approveAll
	s, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "p", CredentialRef: "ref://vault/prod-ssh",
		ApprovedBy: "alice",
	})
	if err != nil || s.CredentialRef != "ref://vault/prod-ssh" {
		t.Fatalf("引用形态应允许: %v %+v", err, s)
	}
	// 审计中绝不出现明文
	audit.mu.Lock()
	defer audit.mu.Unlock()
	for _, e := range audit.evs {
		if strings.Contains(e.Reason+e.Target+e.Actor, "hunter2") {
			t.Fatalf("审计泄漏明文凭据: %+v", e)
		}
	}
}

func TestSessionCreateAuditRevokeExpire(t *testing.T) {
	audit := &sessionAuditLog{}
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	m := NewSessionManager(SessionConfig{
		Enabled: true, Scope: Scope{Domains: []string{"example.com"}},
		Approver: approveAll, Audit: audit.add, SessionTTL: time.Hour,
		Now: func() time.Time { return now },
	})
	s, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "授权验证", Risk: RiskHigh, ApprovedBy: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.State != SessionActive || !s.ExpiresAt.Equal(now.Add(time.Hour)) || s.ID == "" {
		t.Fatalf("会话状态/过期错误: %+v", s)
	}
	if !audit.find("session.create", "allowed") {
		t.Fatal("创建必须审计")
	}
	if got := m.ListSessions(); len(got) != 1 || got[0].ID != s.ID {
		t.Fatalf("ListSessions 状态可见失败: %+v", got)
	}
	// 过期清理
	if n := m.CleanupExpired(now.Add(2 * time.Hour)); n != 1 {
		t.Fatalf("过期清理应为 1, got %d", n)
	}
	if got := m.ListSessions(); got[0].State != SessionExpired {
		t.Fatalf("应标记 expired: %+v", got[0])
	}
	if !audit.find("session.expire", "allowed") {
		t.Fatal("过期必须审计")
	}
	// 撤销 + RevokeAll
	s2, _ := m.CreateSession(context.Background(), CreateSessionRequest{Target: "a.example.com", Purpose: "p"})
	s3, _ := m.CreateSession(context.Background(), CreateSessionRequest{Target: "b.example.com", Purpose: "p"})
	if err := m.RevokeSession(s2.ID, "人工终止"); err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeSession("nope", "x"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("撤销不存在会话: %v", err)
	}
	if n := m.RevokeAll("一键终止"); n != 1 {
		t.Fatalf("RevokeAll 应终止剩余 1 个, got %d (s3=%s)", n, s3.ID)
	}
	for _, got := range m.ListSessions() {
		if got.State == SessionActive {
			t.Fatalf("不应有 active 残留: %+v", got)
		}
	}
}

func TestSessionMaxSessions(t *testing.T) {
	m := NewSessionManager(SessionConfig{
		Enabled: true, Scope: Scope{Domains: []string{"example.com"}}, MaxSessions: 1,
	})
	if _, err := m.CreateSession(context.Background(), CreateSessionRequest{Target: "a.example.com", Purpose: "p"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateSession(context.Background(), CreateSessionRequest{Target: "b.example.com", Purpose: "p"}); !errors.Is(err, ErrMaxSessions) {
		t.Fatalf("超上限应拒绝: %v", err)
	}
}

func TestTunnelForwardNetPipe(t *testing.T) {
	audit := &sessionAuditLog{}
	m := enabledManager(audit)
	s, err := m.CreateSession(context.Background(), CreateSessionRequest{Target: "host.example.com", Purpose: "p"})
	if err != nil {
		t.Fatal(err)
	}
	// H1：隧道拨号先解析校验并钉住 IP；桩 DNS 返回 Scope 内私网 IP。
	origLookup := lookupIPs
	lookupIPs = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.0.0.5")}, nil
	}
	defer func() { lookupIPs = origLookup }()
	remoteClient, remoteServer := net.Pipe()
	dialer := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "10.0.0.5:22" {
			t.Errorf("拨号参数错误: %s %s", network, address)
		}
		return remoteClient, nil
	}
	tun, err := m.OpenTunnel(context.Background(), s.ID, "host.example.com:22", dialer)
	if err != nil {
		t.Fatal(err)
	}
	localClient, localServer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		_, _, err := tun.Forward(localServer)
		done <- err
	}()
	// local -> remote
	go func() { _, _ = localClient.Write([]byte("ping")) }()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(remoteServer, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("local->remote 转发失败: %v %q", err, buf)
	}
	// remote -> local
	go func() { _, _ = remoteServer.Write([]byte("pong")) }()
	if _, err := io.ReadFull(localClient, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("remote->local 转发失败: %v %q", err, buf)
	}
	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tun.Close(); err != nil { // 幂等
		t.Fatalf("Close 应幂等: %v", err)
	}
	_ = localClient.Close()
	_ = remoteServer.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Forward 应干净结束: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Forward 未结束")
	}
	if in, out := tun.Bytes(); in != 4 || out != 4 {
		t.Fatalf("字节计数错误 in=%d out=%d", in, out)
	}
	if !audit.find("tunnel.open", "allowed") || !audit.find("tunnel.close", "allowed") {
		t.Fatal("隧道开关必须审计")
	}
	if got := m.ListSessions(); got[0].OpenTunnels != 0 {
		t.Fatalf("关闭后 OpenTunnels 应为 0: %+v", got[0])
	}
}

func TestTunnelOutOfScopeAndUnavailable(t *testing.T) {
	m := enabledManager(nil)
	s, _ := m.CreateSession(context.Background(), CreateSessionRequest{Target: "host.example.com", Purpose: "p"})
	called := false
	dialer := func(ctx context.Context, network, address string) (net.Conn, error) {
		called = true
		c1, _ := net.Pipe()
		return c1, nil
	}
	if _, err := m.OpenTunnel(context.Background(), s.ID, "evil.other.com:22", dialer); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("tunnel 越界应拒绝: %v", err)
	}
	if called {
		t.Fatal("越界时不得拨号")
	}
	// dialer nil 走默认 Dialer（生产接线）；注入失败拨号器应明确报错不假装连通
	failDialer := func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	if _, err := m.OpenTunnel(context.Background(), s.ID, "host.example.com:22", failDialer); err == nil {
		t.Fatal("拨号失败应报错")
	}
	// 撤销后不可开隧道
	_ = m.RevokeSession(s.ID, "done")
	if _, err := m.OpenTunnel(context.Background(), s.ID, "host.example.com:22", dialer); !errors.Is(err, ErrSessionNotActive) {
		t.Fatalf("撤销后开隧道应拒绝: %v", err)
	}
}

func TestLateralPlanAndExecuteMock(t *testing.T) {
	audit := &sessionAuditLog{}
	var gotPlan LateralValidationPlan
	m := NewSessionManager(SessionConfig{
		Enabled: true, Scope: Scope{Domains: []string{"example.com"}},
		Approver: approveAll, Audit: audit.add,
		LateralExecutor: func(ctx context.Context, plan LateralValidationPlan) (*LateralValidationResult, error) {
			gotPlan = plan
			return &LateralValidationResult{Status: "validated", Detail: "mock 受控验证通过"}, nil
		},
	})
	s, _ := m.CreateSession(context.Background(), CreateSessionRequest{Target: "a.example.com", Purpose: "p"})
	// 无证据锚定拒绝
	if _, err := m.GenerateLateralValidationPlan(context.Background(), PlanLateralRequest{
		SessionID: s.ID, Target: "b.example.com", Purpose: "验证可达性",
	}); !errors.Is(err, ErrInvalidSessionReq) {
		t.Fatalf("无证据应拒绝: %v", err)
	}
	// 越界拒绝
	if _, err := m.GenerateLateralValidationPlan(context.Background(), PlanLateralRequest{
		SessionID: s.ID, Target: "evil.other.com", Purpose: "p", EvidenceRefs: []string{"ev-1"},
	}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("横向越界应拒绝: %v", err)
	}
	plan, err := m.GenerateLateralValidationPlan(context.Background(), PlanLateralRequest{
		SessionID: s.ID, Target: "b.example.com", Purpose: "验证分段隔离",
		EvidenceRefs: []string{"ev-1", "ev-2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.State != "pending_approval" || plan.Risk != RiskHigh || plan.SourceTarget != "a.example.com" {
		t.Fatalf("计划状态错误: %+v", plan)
	}
	// 未审批执行拒绝（默认 HIGH）
	if _, err := m.ExecuteLateralValidation(context.Background(), plan.ID, ""); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("未审批执行应拒绝: %v", err)
	}
	res, err := m.ExecuteLateralValidation(context.Background(), plan.ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "validated" || res.PlanID != plan.ID || res.Target != "b.example.com" ||
		res.ApprovedBy != "alice" || len(res.EvidenceRefs) != 2 || res.ExecutedAt.IsZero() {
		t.Fatalf("结果结构化错误: %+v", res)
	}
	if gotPlan.ID != plan.ID {
		t.Fatal("执行器应收到计划")
	}
	// 重复执行拒绝
	if _, err := m.ExecuteLateralValidation(context.Background(), plan.ID, "alice"); !errors.Is(err, ErrPlanNotPending) {
		t.Fatalf("重复执行应拒绝: %v", err)
	}
	if !audit.find("lateral.plan", "allowed") || !audit.find("lateral.execute", "allowed") {
		t.Fatal("横向计划/执行必须审计")
	}
}

func TestLateralNoExecutorUnavailable(t *testing.T) {
	m := enabledManager(nil) // 无 LateralExecutor
	s, _ := m.CreateSession(context.Background(), CreateSessionRequest{Target: "a.example.com", Purpose: "p"})
	plan, err := m.GenerateLateralValidationPlan(context.Background(), PlanLateralRequest{
		SessionID: s.ID, Target: "b.example.com", Purpose: "p", EvidenceRefs: []string{"ev-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.ExecuteLateralValidation(context.Background(), plan.ID, "alice")
	if !errors.Is(err, ErrLateralUnavailable) {
		t.Fatalf("无执行器应 unavailable: %v", err)
	}
	if res == nil || res.Status != "unavailable" {
		t.Fatalf("unavailable 结果应结构化: %+v", res)
	}
}

func TestSessionAPI(t *testing.T) {
	// 默认关：创建 409，health enabled=false
	off := &SessionAPI{Manager: NewSessionManager(SessionConfig{Scope: Scope{Domains: []string{"example.com"}}})}
	srv := httptest.NewServer(off.Handler())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/next/sessions", "application/json",
		strings.NewReader(`{"target":"a.example.com","purpose":"p","risk":"LOW"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("默认关创建应 409, got %d", resp.StatusCode)
	}
	resp, err = http.Get(srv.URL + "/api/next/sessions/health")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	resp.Body.Close()
	if health["enabled"] != false {
		t.Fatalf("health 应含 enabled=false: %v", health)
	}

	// 开启后：越界 403、未审批 HIGH 403、明文 400、正常 201、列表、撤销
	api := &SessionAPI{Manager: enabledManager(nil)}
	srv2 := httptest.NewServer(api.Handler())
	defer srv2.Close()
	post := func(body string) (int, map[string]any) {
		r, err := http.Post(srv2.URL+"/api/next/sessions", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r.StatusCode, out
	}
	if code, _ := post(`{"target":"evil.other.com","purpose":"p"}`); code != http.StatusForbidden {
		t.Fatalf("越界应 403, got %d", code)
	}
	if code, _ := post(`{"target":"a.example.com","purpose":"p","risk":"HIGH"}`); code != http.StatusForbidden {
		t.Fatalf("未审批 HIGH 应 403, got %d", code)
	}
	if code, _ := post(`{"target":"a.example.com","purpose":"p","credential_plaintext":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("明文凭据应 400, got %d", code)
	}
	code, created := post(`{"target":"a.example.com","purpose":"p","risk":"HIGH","approved_by":"alice","credential_ref":"vault://kv/ssh"}`)
	if code != http.StatusCreated || created["state"] != "active" || created["id"] == "" {
		t.Fatalf("正常创建应 201 active: %d %v", code, created)
	}
	id, _ := created["id"].(string)
	resp, err = http.Get(srv2.URL + "/api/next/sessions")
	if err != nil {
		t.Fatal(err)
	}
	var list map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if list["enabled"] != true || list["count"] != float64(1) {
		t.Fatalf("列表错误: %v", list)
	}
	resp, err = http.Post(srv2.URL+"/api/next/sessions/"+id+"/revoke", "application/json",
		strings.NewReader(`{"reason":"done"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("撤销应 200, got %d", resp.StatusCode)
	}
	resp, err = http.Post(srv2.URL+"/api/next/sessions/nope/revoke", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("撤销不存在应 404, got %d", resp.StatusCode)
	}
}
