package next

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// 远控平台的第一层是真实传输之上的会话目录，不是模拟在线状态。
// 会话元数据可按配置原子落盘，传输凭据只经系统密钥库保存，不进入普通文件；
// 列表、操作结果、历史和错误均不带凭据。默认 NewRemoteManager 仍为纯内存。
// 登记既可显式提交令牌，也可用短期 artifact_id 兑换会话凭据。持久化恢复后
// 会话一律先置离线，必须经真实 ping 才能继续执行动作。
const (
	remoteMaxSessions     = 256
	remoteMaxNameBytes    = 100
	remoteMaxTaskIDBytes  = 128
	remoteDefaultTimeout  = 30
	remoteMaxTimeout      = 300
	remotePingTimeout     = 15
	remoteMaxOperations   = 50
	remoteMaxErrorBytes   = 512
	remoteOperatorOffline = "disconnected by operator"
)

var (
	ErrRemoteNotFound  = errors.New("remote session not found")
	ErrRemoteCapacity  = errors.New("remote session registry is full")
	ErrRemoteOffline   = errors.New("remote session offline")
	ErrRemoteForbidden = errors.New("remote session is owned by another task")
)

// RemoteOperation 只记录调度元数据，不记录命令、路径、文件内容或输出。
type RemoteOperation struct {
	ID         string    `json:"id"`
	Action     string    `json:"action"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS int64     `json:"duration_ms"`
	OK         bool      `json:"ok"`
	ExitCode   *int64    `json:"exit_code,omitempty"`
	Entries    int       `json:"entries,omitempty"`
	Bytes      int64     `json:"bytes,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// RemoteSession 是可安全展示的会话视图，故意没有 token 字段。
type RemoteSession struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Target           string            `json:"target"`
	TaskID           string            `json:"task_id,omitempty"`
	Online           bool              `json:"online"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
	LastSeenAt       *time.Time        `json:"last_seen_at,omitempty"`
	LatencyMS        int64             `json:"latency_ms,omitempty"`
	OS               string            `json:"os,omitempty"`
	Runtime          string            `json:"runtime,omitempty"`
	User             string            `json:"user,omitempty"`
	CWD              string            `json:"cwd,omitempty"`
	LastError        string            `json:"last_error,omitempty"`
	RecentOperations []RemoteOperation `json:"recent_operations,omitempty"`
}

// PlannerRemoteSession is the credential-free, task-scoped inventory shown to
// automatic planners. Unlike truncated chat history it survives long loops and
// service restarts, so a newly recovered session can be used without repeating
// registration or guessing its ID.
type PlannerRemoteSession struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Target  string `json:"target"`
	Online  bool   `json:"online"`
	OS      string `json:"os,omitempty"`
	Runtime string `json:"runtime,omitempty"`
	User    string `json:"user,omitempty"`
	CWD     string `json:"cwd,omitempty"`
}

// PlannerSessions returns only sessions owned by taskID. Tokens, operations,
// errors and other tasks' sessions never enter a planner prompt.
func (m *RemoteManager) PlannerSessions(taskID string) []PlannerRemoteSession {
	if m == nil || strings.TrimSpace(taskID) == "" {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]PlannerRemoteSession, 0)
	for _, record := range m.sessions {
		s := record.session
		if s.TaskID != taskID {
			continue
		}
		out = append(out, PlannerRemoteSession{
			ID: s.ID, Name: s.Name, Target: s.Target, Online: s.Online,
			OS: s.OS, Runtime: s.Runtime, User: s.User, CWD: s.CWD,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return out[i].ID < out[j].ID
	})
	return out
}

type RemoteRegistration struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	// Token 是人工登记时直接提供的目标令牌。自动链路通常改用 ArtifactID，
	// 让模型在不知道原始令牌的情况下，用短期生成产物换取本进程内的控制会话。
	Token      string `json:"access_token,omitempty"`
	ArtifactID string `json:"artifact_id,omitempty"`
	TaskID     string `json:"task_id"`
}

// RemoteAction 是已经过动作白名单的参数载体。Data 为 upload 的标准 Base64。
type RemoteAction struct {
	Action     string `json:"action"`
	Command    string `json:"command,omitempty"`
	Path       string `json:"path,omitempty"`
	Data       string `json:"data_base64,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

type remoteRecord struct {
	session RemoteSession
	token   string
	log     []RemoteOperation // 最新在前
}

type RemoteManager struct {
	mu             sync.RWMutex
	sessions       map[string]*remoteRecord
	storePath      string
	vault          RemoteCredentialVault
	lastPersistErr error
}

func NewRemoteManager() *RemoteManager {
	return &RemoteManager{sessions: make(map[string]*remoteRecord)}
}

func randomRemoteID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func validateRemoteLabel(field, value string, max int, required bool) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" && required {
		return "", fmt.Errorf("%w: %s 不能为空", ErrParamInvalid, field)
	}
	if len(value) > max || !utf8.ValidString(value) {
		return "", fmt.Errorf("%w: %s 不能超过 %d 字节且须为合法 UTF-8", ErrParamInvalid, field, max)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: %s 不能包含控制字符", ErrParamInvalid, field)
		}
	}
	return value, nil
}

func validateRemoteEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: target 须为不含用户信息、查询串或片段的 http(s) 端点", ErrParamInvalid)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%w: target 仅支持 http 或 https 端点", ErrParamInvalid)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

func remoteErrorText(token string, err error) string {
	if err == nil {
		return ""
	}
	text := strings.ToValidUTF8(webShellScrub(token, err.Error()), "")
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, text)
	text = strings.TrimSpace(text)
	if len(text) > remoteMaxErrorBytes {
		text = strings.ToValidUTF8(text[:remoteMaxErrorBytes], "")
	}
	return text
}

func remoteContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return WithToolScope(ctx, Scope{})
}

func remoteResultString(result any, key string) string {
	m, ok := result.(map[string]any)
	if !ok {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func (m *RemoteManager) addOperationLocked(rec *remoteRecord, operation RemoteOperation) {
	rec.log = append([]RemoteOperation{operation}, rec.log...)
	if len(rec.log) > remoteMaxOperations {
		rec.log = rec.log[:remoteMaxOperations]
	}
}

func cloneRemoteSession(rec *remoteRecord) RemoteSession {
	view := rec.session
	if view.LastSeenAt != nil {
		seen := *view.LastSeenAt
		view.LastSeenAt = &seen
	}
	view.RecentOperations = append([]RemoteOperation(nil), rec.log...)
	for i := range view.RecentOperations {
		if view.RecentOperations[i].ExitCode != nil {
			code := *view.RecentOperations[i].ExitCode
			view.RecentOperations[i].ExitCode = &code
		}
	}
	return view
}

func (m *RemoteManager) transport(id string) (target, token string, online, ok bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.sessions[id]
	if !ok {
		return "", "", false, false
	}
	return rec.session.Target, rec.token, rec.session.Online, true
}

func (m *RemoteManager) recordOutcome(id, action string, result any, latencyMS int64, when time.Time, opErr error, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sessions[id]
	if !ok {
		return ErrRemoteNotFound
	}
	rec.session.UpdatedAt = when
	rec.session.LatencyMS = latencyMS
	rec.session.LastError = remoteErrorText(token, opErr)
	operation := RemoteOperation{
		Action: action, StartedAt: when.Add(-time.Duration(latencyMS) * time.Millisecond),
		DurationMS: latencyMS, OK: opErr == nil,
	}
	if id, err := randomRemoteID(); err == nil {
		operation.ID = id
	}
	if opErr != nil {
		rec.session.Online = false
		operation.Error = rec.session.LastError
		m.addOperationLocked(rec, operation)
		_ = m.persistLocked()
		return opErr
	}
	rec.session.Online = true
	seen := when
	rec.session.LastSeenAt = &seen
	if action == "ping" {
		for _, key := range []string{"os", "runtime", "user", "cwd"} {
			if value := remoteResultString(result, key); value != "" {
				switch key {
				case "os":
					rec.session.OS = value
				case "runtime":
					rec.session.Runtime = value
				case "user":
					rec.session.User = value
				case "cwd":
					rec.session.CWD = value
				}
			}
		}
	}
	if resultMap, ok := result.(map[string]any); ok {
		switch action {
		case "exec":
			switch code := resultMap["exit_code"].(type) {
			case int:
				n := int64(code)
				operation.ExitCode = &n
			case int64:
				operation.ExitCode = &code
			case float64:
				n := int64(code)
				operation.ExitCode = &n
			}
		case "list":
			switch n := resultMap["entry_count"].(type) {
			case int:
				operation.Entries = n
			case int64:
				operation.Entries = int(n)
			case float64:
				operation.Entries = int(n)
			}
		case "read":
			switch n := resultMap["bytes"].(type) {
			case int:
				operation.Bytes = int64(n)
			case int64:
				operation.Bytes = n
			case float64:
				operation.Bytes = int64(n)
			}
		case "write":
			switch n := resultMap["bytes_written"].(type) {
			case int:
				operation.Bytes = int64(n)
			case int64:
				operation.Bytes = n
			case float64:
				operation.Bytes = int64(n)
			}
		}
	}
	m.addOperationLocked(rec, operation)
	return m.persistLocked()
}

func (m *RemoteManager) ping(id, target, token string, ctx context.Context) (time.Time, int64, any, error) {
	ctx = remoteContext(ctx)
	start := time.Now()
	result, _, err := webshellSessionReal(ctx, map[string]any{
		"target": target, "access_token": token, "action": "ping", "timeout_sec": remotePingTimeout,
	})
	return start, time.Since(start).Milliseconds(), result, err
}

// Register 解析调用方提供的凭据，再执行真实认证 ping；只有成功后才留下
// 在线会话。artifact_id 只在登记时解析，不会作为远控传输凭据继续传递。
func (m *RemoteManager) Register(ctx context.Context, input RemoteRegistration) (RemoteSession, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	name, err := validateRemoteLabel("name", input.Name, remoteMaxNameBytes, false)
	if err != nil {
		return RemoteSession{}, err
	}
	taskID, err := validateRemoteLabel("task_id", input.TaskID, remoteMaxTaskIDBytes, false)
	if err != nil {
		return RemoteSession{}, err
	}
	target, err := validateRemoteEndpoint(input.Target)
	if err != nil {
		return RemoteSession{}, err
	}
	token := strings.TrimSpace(input.Token)
	artifactID := strings.TrimSpace(input.ArtifactID)
	if token != "" && artifactID != "" {
		return RemoteSession{}, fmt.Errorf("%w: access_token 与 artifact_id 只能提供一个", ErrParamInvalid)
	}
	if token == "" && artifactID == "" {
		return RemoteSession{}, fmt.Errorf("%w: access_token 或 artifact_id 必须提供一个", ErrParamInvalid)
	}
	if artifactID != "" {
		artifact, ok := webShellArtifactVault.get(artifactID)
		if !ok {
			return RemoteSession{}, fmt.Errorf("%w: artifact_id 不存在或已过期", ErrParamInvalid)
		}
		token = strings.TrimSpace(artifact.Token)
	}
	if !webShellAccessToken.MatchString(token) {
		if artifactID != "" {
			return RemoteSession{}, fmt.Errorf("%w: artifact_id 绑定的部署凭据无效", ErrParamInvalid)
		}
		return RemoteSession{}, fmt.Errorf("%w: access_token 格式无效", ErrParamInvalid)
	}
	u, _ := url.Parse(target)
	if name == "" {
		name = u.Hostname()
		if name == "" {
			name = "webshell"
		}
	}
	m.mu.RLock()
	full := len(m.sessions) >= remoteMaxSessions
	m.mu.RUnlock()
	if full {
		return RemoteSession{}, ErrRemoteCapacity
	}
	id, err := randomRemoteID()
	if err != nil {
		return RemoteSession{}, fmt.Errorf("remote session: 无法生成标识: %w", err)
	}
	now := time.Now().UTC()
	m.mu.Lock()
	if len(m.sessions) >= remoteMaxSessions {
		m.mu.Unlock()
		return RemoteSession{}, ErrRemoteCapacity
	}
	rec := &remoteRecord{
		session: RemoteSession{ID: id, Name: name, Target: target, TaskID: taskID, CreatedAt: now, UpdatedAt: now},
		token:   token,
	}
	m.sessions[id] = rec
	if m.vault != nil {
		if err := m.vault.Set(ctx, remoteCredentialAccount(id), token); err != nil {
			delete(m.sessions, id)
			m.mu.Unlock()
			return RemoteSession{}, fmt.Errorf("remote session: 保存系统密钥库凭据失败: %w", err)
		}
	}
	m.mu.Unlock()

	start, latency, result, pingErr := m.ping(id, target, token, ctx)
	if updateErr := m.recordOutcome(id, "ping", result, latency, start.Add(time.Duration(latency)*time.Millisecond), pingErr, token); updateErr != nil {
		if pingErr == nil {
			pingErr = updateErr
		}
	}
	if pingErr != nil {
		return RemoteSession{}, errors.Join(pingErr, m.rollbackRegistration(id))
	}
	view, ok := m.Get(id)
	if !ok {
		return RemoteSession{}, ErrRemoteNotFound
	}
	return view, nil
}

// rollbackRegistration 清除一次未完成登记留下的内存、系统密钥库和元数据。
// 即使请求上下文已取消，也要用独立的短超时完成清理。
func (m *RemoteManager) rollbackRegistration(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	var cleanupErr error
	if m.vault != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := m.vault.Delete(ctx, remoteCredentialAccount(id))
		cancel()
		if err != nil && !errors.Is(err, ErrSecretNotFound) {
			cleanupErr = fmt.Errorf("remote session: 清理密钥库凭据失败: %w", err)
		}
	}
	if err := m.persistLocked(); err != nil {
		cleanupErr = errors.Join(cleanupErr, err)
	}
	return cleanupErr
}

func (m *RemoteManager) List() []RemoteSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	items := make([]RemoteSession, 0, len(m.sessions))
	for _, rec := range m.sessions {
		items = append(items, cloneRemoteSession(rec))
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].ID < items[j].ID
		}
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
	return items
}

func (m *RemoteManager) Get(id string) (RemoteSession, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.sessions[id]
	if !ok {
		return RemoteSession{}, false
	}
	return cloneRemoteSession(rec), true
}

func (m *RemoteManager) Ping(ctx context.Context, id string) (RemoteSession, error) {
	target, token, _, ok := m.transport(id)
	if !ok {
		return RemoteSession{}, ErrRemoteNotFound
	}
	start, latency, result, err := m.ping(id, target, token, ctx)
	updateErr := m.recordOutcome(id, "ping", result, latency, start.Add(time.Duration(latency)*time.Millisecond), err, token)
	if err != nil {
		return RemoteSession{}, err
	}
	if updateErr != nil {
		return RemoteSession{}, updateErr
	}
	view, exists := m.Get(id)
	if !exists {
		return RemoteSession{}, ErrRemoteNotFound
	}
	return view, nil
}

// PingVerified performs an authenticated ping with a fresh client nonce and
// returns only a result that carries a verified HMAC control receipt. It is
// used by the model-facing tool so an ordinary authenticated ping cannot be
// mistaken for proof of control by the closed loop.
func (m *RemoteManager) PingVerified(ctx context.Context, id string) (map[string]any, RemoteSession, error) {
	target, token, _, ok := m.transport(id)
	if !ok {
		return nil, RemoteSession{}, ErrRemoteNotFound
	}
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		return nil, RemoteSession{}, fmt.Errorf("remote session: 无法生成控制验证随机数")
	}
	start := time.Now()
	raw, _, err := webshellSessionReal(remoteContext(ctx), map[string]any{
		"target": target, "access_token": token, "action": "ping",
		"challenge":   base64.RawURLEncoding.EncodeToString(nonce),
		"timeout_sec": remotePingTimeout,
	})
	latency := time.Since(start).Milliseconds()
	updateErr := m.recordOutcome(id, "ping", raw, latency, start.Add(time.Duration(latency)*time.Millisecond), err, token)
	if err != nil {
		return nil, RemoteSession{}, err
	}
	if updateErr != nil {
		return nil, RemoteSession{}, updateErr
	}
	view, exists := m.Get(id)
	if !exists {
		return nil, RemoteSession{}, ErrRemoteNotFound
	}
	result, ok := raw.(map[string]any)
	if !ok {
		return nil, RemoteSession{}, fmt.Errorf("remote session: 控制验证结果格式无效")
	}
	verified, _ := result["control_verified"].(bool)
	refs, _ := result["evidence_refs"].([]any)
	if !verified || len(refs) == 0 {
		return nil, RemoteSession{}, fmt.Errorf("remote session: 缺少通过验证的控制回执")
	}
	return result, view, nil
}

// RemoteReconnectResult 是一次批量恢复中单个离线会话的真实探测结果。
// Error 已脱敏，不包含传输令牌。
type RemoteReconnectResult struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Online bool   `json:"online"`
	Error  string `json:"error,omitempty"`
}

// RemoteReconnectReport 汇总一次对全部离线会话的并发真实探测。
// Attempted 只统计调用开始时处于离线的会话；已在线会话不会收到额外请求。
type RemoteReconnectReport struct {
	Attempted int                     `json:"attempted"`
	Online    int                     `json:"online"`
	Results   []RemoteReconnectResult `json:"results"`
}

// ReconnectOffline 对当前所有离线会话并发执行真实认证 ping。只有远端响应成功
// 才会重新置为在线；单个失败或上下文取消不会阻止其他会话尝试，也不会伪报在线。
// 已在线会话被跳过，避免批量操作干扰正在工作的控制通道。手动调用也会重试
// 操作员之前明确标记离线的会话。
func (m *RemoteManager) ReconnectOffline(ctx context.Context) RemoteReconnectReport {
	return m.reconnectOffline(ctx, false, "")
}

// ReconnectOfflineForTask is the task-bound model-tool variant. It may retry
// this task's operator-disconnected or transiently offline sessions, but it
// never probes or returns results for another task's registry entries.
func (m *RemoteManager) ReconnectOfflineForTask(ctx context.Context, taskID string) RemoteReconnectReport {
	if strings.TrimSpace(taskID) == "" {
		return RemoteReconnectReport{Results: []RemoteReconnectResult{}}
	}
	return m.reconnectOffline(ctx, false, taskID)
}

// ReconnectRestored 用于服务启动后的自动恢复：跳过操作员明确标记离线的会话，
// 不覆盖其意图；其余因进程重启而离线的会话仍须经真实认证 ping 才可恢复在线。
func (m *RemoteManager) ReconnectRestored(ctx context.Context) RemoteReconnectReport {
	return m.reconnectOffline(ctx, true, "")
}

// ReconnectRestoredForTask recovers only sessions owned by one task. The
// closed loop uses it before planning so a task resumed after a service
// restart can regain its persisted control channels without touching other
// tasks or overriding an operator's explicit disconnect.
func (m *RemoteManager) ReconnectRestoredForTask(ctx context.Context, taskID string) RemoteReconnectReport {
	if strings.TrimSpace(taskID) == "" {
		return RemoteReconnectReport{Results: []RemoteReconnectResult{}}
	}
	return m.reconnectOffline(ctx, true, taskID)
}

func (m *RemoteManager) reconnectOffline(ctx context.Context, skipOperatorDisconnected bool, taskID string) RemoteReconnectReport {
	if ctx == nil {
		ctx = context.Background()
	}
	type candidate struct{ id, name string }
	m.mu.RLock()
	targets := make([]candidate, 0, len(m.sessions))
	for id, rec := range m.sessions {
		if rec.session.Online {
			continue
		}
		if skipOperatorDisconnected && rec.session.LastError == remoteOperatorOffline {
			continue
		}
		if taskID != "" && rec.session.TaskID != taskID {
			continue
		}
		targets = append(targets, candidate{id: id, name: rec.session.Name})
	}
	m.mu.RUnlock()
	sort.Slice(targets, func(i, j int) bool { return targets[i].id < targets[j].id })
	report := RemoteReconnectReport{
		Attempted: len(targets),
		Results:   make([]RemoteReconnectResult, len(targets)),
	}
	if len(targets) == 0 {
		return report
	}
	const maxConcurrentPings = 4
	sem := make(chan struct{}, maxConcurrentPings)
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(index int, id, name string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				report.Results[index] = RemoteReconnectResult{ID: id, Name: name, Error: ctx.Err().Error()}
				return
			}
			_, token, _, ok := m.transport(id)
			if !ok {
				report.Results[index] = RemoteReconnectResult{ID: id, Name: name, Error: ErrRemoteNotFound.Error()}
				return
			}
			session, err := m.Ping(ctx, id)
			result := RemoteReconnectResult{ID: id, Name: name, Online: err == nil && session.Online}
			if err != nil {
				result.Error = remoteErrorText(token, err)
			}
			report.Results[index] = result
		}(i, target.id, target.name)
	}
	wg.Wait()
	for _, result := range report.Results {
		if result.Online {
			report.Online++
		}
	}
	return report
}

func (m *RemoteManager) Disconnect(id string) bool {
	ok, err := m.DisconnectChecked(id)
	return ok && err == nil
}

// DisconnectChecked 与 Disconnect 相同，但持久化失败时回滚内存状态并返回错误。
func (m *RemoteManager) DisconnectChecked(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sessions[id]
	if !ok {
		return false, nil
	}
	previous := rec.session
	rec.session.Online = false
	rec.session.LastError = remoteOperatorOffline
	rec.session.UpdatedAt = time.Now().UTC()
	if err := m.persistLocked(); err != nil {
		rec.session = previous
		return false, err
	}
	return true, nil
}

// Delete 同时丢弃凭据引用与会话历史；不会把“删除本地记录”伪报为远端下线。
func (m *RemoteManager) Delete(id string) bool {
	ok, err := m.DeleteChecked(context.Background(), id)
	return ok && err == nil
}

// DeleteChecked 在移除会话前清除系统密钥库中的对应凭据，并原子更新元数据。
// 密钥库或落盘失败时保留内存记录，返回错误供 API/调用方重试。
func (m *RemoteManager) DeleteChecked(ctx context.Context, id string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[id]; !ok {
		return false, nil
	}
	if m.vault != nil {
		if err := m.vault.Delete(ctx, remoteCredentialAccount(id)); err != nil && !errors.Is(err, ErrSecretNotFound) {
			return false, fmt.Errorf("remote session: 清除密钥库凭据失败: %w", err)
		}
	}
	rec := m.sessions[id]
	delete(m.sessions, id)
	if err := m.persistLocked(); err != nil {
		m.sessions[id] = rec
		return false, err
	}
	return true, nil
}

func remoteActionName(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "exec", "command":
		return "exec"
	case "list", "files":
		return "list"
	case "download", "read":
		return "read"
	case "upload", "write":
		return "write"
	default:
		return ""
	}
}

// Run 执行真实命令或文件操作。动作经过白名单重映射，不向传输层透传未知参数。
func (m *RemoteManager) Run(ctx context.Context, id string, input RemoteAction) (map[string]any, RemoteSession, error) {
	target, token, online, ok := m.transport(id)
	if !ok {
		return nil, RemoteSession{}, ErrRemoteNotFound
	}
	action := remoteActionName(input.Action)
	if action == "" {
		return nil, RemoteSession{}, fmt.Errorf("%w: action 只支持 exec、command、list、files、read、download、write、upload", ErrParamInvalid)
	}
	if !online {
		return nil, RemoteSession{}, fmt.Errorf("%w: 会话已断开，请先 ping 重新探测或重新登记", ErrRemoteOffline)
	}
	timeout := input.TimeoutSec
	if timeout == 0 {
		timeout = remoteDefaultTimeout
	}
	if timeout < 1 || timeout > remoteMaxTimeout {
		return nil, RemoteSession{}, fmt.Errorf("%w: timeout_sec 须在 1-%d 之间", ErrParamInvalid, remoteMaxTimeout)
	}
	args := map[string]any{"target": target, "access_token": token, "action": action, "timeout_sec": timeout}
	switch action {
	case "exec":
		args["cmd"] = input.Command
	case "list", "read":
		args["path"] = input.Path
	case "write":
		args["path"] = input.Path
		args["data"] = input.Data
	}
	ctx = remoteContext(ctx)
	start := time.Now()
	rawResult, _, runErr := webshellSessionReal(ctx, args)
	finished := time.Now().UTC()
	latency := time.Since(start).Milliseconds()
	if updateErr := m.recordOutcome(id, action, rawResult, latency, finished, runErr, token); updateErr != nil {
		if runErr != nil {
			return nil, RemoteSession{}, runErr
		}
		return nil, RemoteSession{}, updateErr
	}
	if runErr != nil {
		return nil, RemoteSession{}, runErr
	}
	result, ok := rawResult.(map[string]any)
	if !ok {
		return nil, RemoteSession{}, errors.New("remote session: 传输层返回了无效结果")
	}
	view, exists := m.Get(id)
	if !exists {
		return nil, RemoteSession{}, ErrRemoteNotFound
	}
	return result, view, nil
}
