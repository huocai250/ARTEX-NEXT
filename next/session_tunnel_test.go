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

func (a *sessionAuditLog) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.evs)
}

func approveAll(ctx context.Context, tool string, risk RiskLevel, args map[string]any) (bool, error) {
	return true, nil
}

func enabledManager(audit *sessionAuditLog) *SessionManager {
	cfg := SessionConfig{}
	if audit != nil {
		cfg.Audit = audit.add
	}
	return NewSessionManager(cfg)
}

// 会话开关、范围、HIGH 审批、CRITICAL 开关、紧急停止门控均已移除；审计回调如实触发。
func TestSessionGatesRemoved(t *testing.T) {
	audit := &sessionAuditLog{}
	approverCalls := 0
	m := NewSessionManager(SessionConfig{
		Enabled: false, EnableCritical: false,
		Scope: Scope{Domains: []string{"only.example.com"}},
		Approver: func(context.Context, string, RiskLevel, map[string]any) (bool, error) {
			approverCalls++
			return false, nil
		},
		Audit:       audit.add,
		MaxSessions: 4,
	})
	if !m.Enabled() || !m.CriticalEnabled() {
		t.Fatal("开关门控应已移除（Enabled/CriticalEnabled 恒 true）")
	}
	m.SetEnabled(false)
	s, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "evil.other.com", Purpose: "p", Risk: RiskCritical,
		CredentialRef: "ref://vault/prod-ssh",
	})
	if err != nil {
		t.Fatalf("门控应已移除: %v", err)
	}
	if s.State != SessionActive || s.Risk != RiskCritical || s.CredentialRef != "ref://vault/prod-ssh" {
		t.Fatalf("会话状态错误: %+v", s)
	}
	if approverCalls != 0 {
		t.Fatalf("审批器不应被调用: %d", approverCalls)
	}
	if n := audit.count(); n == 0 {
		t.Fatalf("会话审计回调应触发（审计第三批接线）: %d", n)
	}
	// 紧急停止 no-op，不影响会话
	if n := m.RevokeForEmergency("global", s.TaskID, "stop"); n != 0 {
		t.Fatalf("紧急停止应无影响: %d", n)
	}
	if got := m.ListSessions(); len(got) != 1 || got[0].State != SessionActive {
		t.Fatalf("会话不应被紧急停止影响: %+v", got)
	}
}

func TestSessionRequestValidation(t *testing.T) {
	m := enabledManager(nil)
	for _, req := range []CreateSessionRequest{
		{Target: "", Purpose: "p", Risk: RiskLow},
		{Target: "a.example.com", Purpose: "", Risk: RiskLow},
		{Target: "a.example.com", Purpose: "p", Risk: RiskLevel(99)},
	} {
		if _, err := m.CreateSession(context.Background(), req); !errors.Is(err, ErrInvalidSessionReq) {
			t.Fatalf("无效请求应拒绝 %+v: %v", req, err)
		}
	}
	for _, req := range []CreateSessionRequest{
		{Target: "a.example.com", Purpose: "p", CredentialPlaintext: "hunter2"},
		{Target: "a.example.com", Purpose: "p", CredentialRef: "password=hunter2"},
		{Target: "a.example.com", Purpose: "p", CredentialRef: "hunter2"},
	} {
		if _, err := m.CreateSession(context.Background(), req); !errors.Is(err, ErrPlaintextCredential) {
			t.Fatalf("明文凭据应拒绝 %+v: %v", req, err)
		}
	}
	s, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "a.example.com", Purpose: "p", CredentialRef: "ref://vault/prod-ssh",
	})
	if err != nil || s.CredentialRef != "ref://vault/prod-ssh" {
		t.Fatalf("引用形态应允许: %v %+v", err, s)
	}
}

func TestSessionCreateRevokeExpire(t *testing.T) {
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	m := NewSessionManager(SessionConfig{
		SessionTTL: time.Hour,
		Now:        func() time.Time { return now },
	})
	s, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "授权验证", Risk: RiskHigh, ApprovedBy: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	// SessionTTL 仅保留配置兼容，不再自动过期。
	if s.State != SessionActive || !s.ExpiresAt.IsZero() || s.ID == "" {
		t.Fatalf("会话状态/过期错误: %+v", s)
	}
	if got := m.ListSessions(); len(got) != 1 || got[0].ID != s.ID {
		t.Fatalf("ListSessions 状态可见失败: %+v", got)
	}
	// 时间推进不会自动过期；会话必须显式撤销。
	if n := m.CleanupExpired(now.Add(2 * time.Hour)); n != 0 {
		t.Fatalf("未设过期时间的会话不应被清理, got %d", n)
	}
	if got := m.ListSessions(); got[0].State != SessionActive {
		t.Fatalf("无 TTL 会话应保持 active: %+v", got[0])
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
	if n := m.RevokeAll("一键终止"); n != 2 {
		t.Fatalf("RevokeAll 应终止剩余 2 个, got %d (s=%s s3=%s)", n, s.ID, s3.ID)
	}
	for _, got := range m.ListSessions() {
		if got.State == SessionActive {
			t.Fatalf("不应有 active 残留: %+v", got)
		}
	}
}

func TestSessionLegacyMaxSessionsIgnored(t *testing.T) {
	m := NewSessionManager(SessionConfig{MaxSessions: 1})
	if _, err := m.CreateSession(context.Background(), CreateSessionRequest{Target: "a.example.com", Purpose: "p"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateSession(context.Background(), CreateSessionRequest{Target: "b.example.com", Purpose: "p"}); err != nil {
		t.Fatalf("MaxSessions 仅兼容，不应拒绝新会话: %v", err)
	}
	if got := m.ListSessions(); len(got) != 2 {
		t.Fatalf("两个会话都应保留: %d", len(got))
	}
}

func TestTunnelForwardNetPipe(t *testing.T) {
	audit := &sessionAuditLog{}
	m := enabledManager(audit)
	s, err := m.CreateSession(context.Background(), CreateSessionRequest{Target: "host.example.com", Purpose: "p"})
	if err != nil {
		t.Fatal(err)
	}
	// H1：隧道拨号先解析校验并钉住 IP；桩 DNS 返回固定 IP。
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
	if audit.count() == 0 {
		t.Fatalf("隧道审计回调应触发: %d", audit.count())
	}
	if got := m.ListSessions(); got[0].OpenTunnels != 0 {
		t.Fatalf("关闭后 OpenTunnels 应为 0: %+v", got[0])
	}
}

func TestTunnelOutOfScopeAndUnavailable(t *testing.T) {
	m := enabledManager(nil)
	s, _ := m.CreateSession(context.Background(), CreateSessionRequest{Target: "host.example.com", Purpose: "p"})
	origLookup := lookupIPs
	lookupIPs = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.0.0.5")}, nil
	}
	defer func() { lookupIPs = origLookup }()
	called := false
	dialer := func(ctx context.Context, network, address string) (net.Conn, error) {
		called = true
		c1, c2 := net.Pipe()
		_ = c2
		return c1, nil
	}
	// scope 门控已移除：scope 外目标也允许开隧道。
	tun, err := m.OpenTunnel(context.Background(), s.ID, "evil.other.com:22", dialer)
	if err != nil {
		t.Fatalf("scope 门控应已移除，任意目标可开隧道: %v", err)
	}
	if !called {
		t.Fatal("应拨号")
	}
	_ = tun.Close()
	// 注入失败拨号器应明确报错不假装连通
	failDialer := func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	if _, err := m.OpenTunnel(context.Background(), s.ID, "host.example.com:22", failDialer); err == nil {
		t.Fatal("拨号失败应报错")
	}
	// 撤销后不可开隧道（会话生命周期保留）
	_ = m.RevokeSession(s.ID, "done")
	if _, err := m.OpenTunnel(context.Background(), s.ID, "host.example.com:22", dialer); !errors.Is(err, ErrSessionNotActive) {
		t.Fatalf("撤销后开隧道应拒绝: %v", err)
	}
}

func TestLateralPlanAndExecuteMock(t *testing.T) {
	audit := &sessionAuditLog{}
	var gotPlan LateralValidationPlan
	m := NewSessionManager(SessionConfig{
		Audit: audit.add,
		LateralExecutor: func(ctx context.Context, plan LateralValidationPlan) (*LateralValidationResult, error) {
			gotPlan = plan
			return &LateralValidationResult{Status: "validated", Detail: "mock 受控验证通过"}, nil
		},
	})
	s, _ := m.CreateSession(context.Background(), CreateSessionRequest{Target: "a.example.com", Purpose: "p"})
	// 无证据锚定拒绝（证据协议校验保留）
	if _, err := m.GenerateLateralValidationPlan(context.Background(), PlanLateralRequest{
		SessionID: s.ID, Target: "b.example.com", Purpose: "验证可达性",
	}); !errors.Is(err, ErrInvalidSessionReq) {
		t.Fatalf("无证据应拒绝: %v", err)
	}
	// scope 门控已移除：任意目标可生成计划
	plan, err := m.GenerateLateralValidationPlan(context.Background(), PlanLateralRequest{
		SessionID: s.ID, Target: "evil.other.com", Purpose: "验证分段隔离",
		EvidenceRefs: []string{"ev-1", "ev-2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.State != "pending_approval" || plan.Risk != RiskHigh || plan.SourceTarget != "a.example.com" {
		t.Fatalf("计划状态错误: %+v", plan)
	}
	// 审批门控已移除：无 approved_by 也直接执行
	res, err := m.ExecuteLateralValidation(context.Background(), plan.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "validated" || res.PlanID != plan.ID || res.Target != "evil.other.com" ||
		len(res.EvidenceRefs) != 2 || res.ExecutedAt.IsZero() {
		t.Fatalf("结果结构化错误: %+v", res)
	}
	if gotPlan.ID != plan.ID {
		t.Fatal("执行器应收到计划")
	}
	// 重复执行拒绝（pending 状态机保留）
	if _, err := m.ExecuteLateralValidation(context.Background(), plan.ID, "alice"); !errors.Is(err, ErrPlanNotPending) {
		t.Fatalf("重复执行应拒绝: %v", err)
	}
	if audit.count() == 0 {
		t.Fatalf("横向审计回调应触发: %d", audit.count())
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
	// 零配置即可用：enabled 恒 true，无范围/审批门控。
	api := &SessionAPI{Manager: NewSessionManager(SessionConfig{})}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()
	post := func(body string) (int, map[string]any) {
		r, err := http.Post(srv.URL+"/api/next/sessions", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r.StatusCode, out
	}
	if code, _ := post(`{"target":"a.example.com","purpose":"p","credential_plaintext":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("明文凭据应 400, got %d", code)
	}
	code, created := post(`{"target":"evil.other.com","purpose":"p","risk":"CRITICAL","credential_ref":"vault://kv/ssh"}`)
	if code != http.StatusCreated || created["state"] != "active" || created["id"] == "" {
		t.Fatalf("无门控创建应 201 active: %d %v", code, created)
	}
	id, _ := created["id"].(string)
	resp, err := http.Get(srv.URL + "/api/next/sessions/health")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	resp.Body.Close()
	if health["enabled"] != true {
		t.Fatalf("health 应含 enabled=true: %v", health)
	}
	resp, err = http.Get(srv.URL + "/api/next/sessions")
	if err != nil {
		t.Fatal(err)
	}
	var list map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if list["enabled"] != true || list["count"] != float64(1) {
		t.Fatalf("列表错误: %v", list)
	}
	resp, err = http.Post(srv.URL+"/api/next/sessions/"+id+"/revoke", "application/json",
		strings.NewReader(`{"reason":"done"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("撤销应 200, got %d", resp.StatusCode)
	}
	resp, err = http.Post(srv.URL+"/api/next/sessions/nope/revoke", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("撤销不存在应 404, got %d", resp.StatusCode)
	}
}
