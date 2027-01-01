package next

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	remoteStoreVersion      = 1
	RemoteCredentialService = "artex-next-remote"
)

var remoteStoredIDPattern = regexp.MustCompile(`^[a-f0-9]{24}$`)

// RemoteCredentialVault 只保存远控传输凭据。生产环境由系统密钥库实现，
// 元数据文件永远不包含令牌；测试可注入内存实现验证失败与恢复路径。
type RemoteCredentialVault interface {
	Get(ctx context.Context, name string) (string, error)
	Set(ctx context.Context, name, secret string) error
	Delete(ctx context.Context, name string) error
}

type remoteStoreSnapshot struct {
	Version  int             `json:"version"`
	Sessions []RemoteSession `json:"sessions"`
}

func remoteCredentialAccount(id string) string {
	return "remote-session-" + id
}

// PersistenceError 返回最近一次远控元数据落盘失败；成功落盘后清除。
func (m *RemoteManager) PersistenceError() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastPersistErr
}

// persistLocked 必须由持有 m.mu 写锁的调用方执行。只写安全会话视图和
// 调度元数据，令牌单独保存在 vault，不进入 JSON。
func (m *RemoteManager) persistLocked() (retErr error) {
	if m.storePath == "" {
		m.lastPersistErr = nil
		return nil
	}
	if m.vault == nil {
		m.lastPersistErr = errors.New("remote store: 缺少凭据库")
		return m.lastPersistErr
	}
	defer func() {
		if retErr != nil {
			retErr = fmt.Errorf("remote store: 保存会话元数据失败: %w", retErr)
			m.lastPersistErr = retErr
		} else {
			m.lastPersistErr = nil
		}
	}()

	snap := remoteStoreSnapshot{Version: remoteStoreVersion, Sessions: make([]RemoteSession, 0, len(m.sessions))}
	for _, rec := range m.sessions {
		snap.Sessions = append(snap.Sessions, cloneRemoteSession(rec))
	}
	sort.Slice(snap.Sessions, func(i, j int) bool {
		if snap.Sessions[i].CreatedAt.Equal(snap.Sessions[j].CreatedAt) {
			return snap.Sessions[i].ID < snap.Sessions[j].ID
		}
		return snap.Sessions[i].CreatedAt.Before(snap.Sessions[j].CreatedAt)
	})
	dir := filepath.Dir(m.storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建目录失败: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".artex-remote-*.tmp")
	if err != nil {
		return fmt.Errorf("创建暂存文件失败: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("保护暂存文件失败: %w", err)
	}
	enc := json.NewEncoder(tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(snap); err != nil {
		return fmt.Errorf("编码失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("同步失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭暂存文件失败: %w", err)
	}
	if err := os.Rename(tmpName, m.storePath); err != nil {
		return fmt.Errorf("替换元数据文件失败: %w", err)
	}
	committed = true
	return nil
}

// OpenPersistentRemoteManager 从磁盘恢复会话元数据，并从系统密钥库读取各自
// 凭据。首次启动（文件不存在）返回空管理器。恢复的会话一律离线，真实 ping
// 成功前不能 Run。单个记录/凭据损坏时仍返回其余可用会话，同时返回非 nil
// 错误供调用方记录；文件整体无法解析时返回 nil 错误管理器。
func OpenPersistentRemoteManager(path string, vault RemoteCredentialVault) (*RemoteManager, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("remote store: 元数据路径不能为空")
	}
	if vault == nil {
		return nil, errors.New("remote store: 缺少系统密钥库")
	}
	mgr := NewRemoteManager()
	mgr.storePath = path
	mgr.vault = vault

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return mgr, nil
	}
	if err != nil {
		return nil, fmt.Errorf("remote store: 读取元数据失败: %w", err)
	}
	var snap remoteStoreSnapshot
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("remote store: 解析元数据失败: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("remote store: 元数据文件包含多余内容")
	}
	if snap.Version != remoteStoreVersion {
		return nil, fmt.Errorf("remote store: 不支持的元数据版本 %d", snap.Version)
	}
	if len(snap.Sessions) > remoteMaxSessions {
		return nil, fmt.Errorf("remote store: 会话数超过上限 %d", remoteMaxSessions)
	}

	var problems []error
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, saved := range snap.Sessions {
		id := strings.TrimSpace(saved.ID)
		if !remoteStoredIDPattern.MatchString(id) {
			problems = append(problems, fmt.Errorf("remote store: 跳过非法会话标识 %q", id))
			continue
		}
		if _, exists := mgr.sessions[id]; exists {
			problems = append(problems, fmt.Errorf("remote store: 跳过重复会话 %s", id))
			continue
		}
		name, nameErr := validateRemoteLabel("name", saved.Name, remoteMaxNameBytes, true)
		taskID, taskErr := validateRemoteLabel("task_id", saved.TaskID, remoteMaxTaskIDBytes, false)
		target, targetErr := validateRemoteEndpoint(saved.Target)
		if nameErr != nil || taskErr != nil || targetErr != nil || saved.CreatedAt.IsZero() || saved.UpdatedAt.IsZero() {
			problems = append(problems, fmt.Errorf("remote store: 跳过字段无效的会话 %s", id))
			continue
		}
		saved.ID, saved.Name, saved.TaskID, saved.Target = id, name, taskID, target
		if len(saved.RecentOperations) > remoteMaxOperations {
			saved.RecentOperations = saved.RecentOperations[:remoteMaxOperations]
		}
		// 重启后网络状态未知，不能继承“在线”。只有真实 ping 才能重新置在线。
		saved.Online = false
		rec := &remoteRecord{session: saved, log: append([]RemoteOperation(nil), saved.RecentOperations...)}
		rec.session.RecentOperations = nil
		token, getErr := vault.Get(ctx, remoteCredentialAccount(id))
		if getErr != nil {
			if errors.Is(getErr, ErrSecretNotFound) {
				rec.session.LastError = "restored offline: credential missing; re-register session"
			} else {
				rec.session.LastError = "restored offline: credential vault unavailable"
			}
			problems = append(problems, fmt.Errorf("remote store: 会话 %s 读取密钥库失败: %w", id, getErr))
		} else if !webShellAccessToken.MatchString(token) {
			rec.session.LastError = "restored offline: stored credential invalid; re-register session"
			problems = append(problems, fmt.Errorf("remote store: 会话 %s 的密钥库凭据格式无效", id))
			token = ""
		}
		rec.token = token
		mgr.sessions[id] = rec
	}
	return mgr, errors.Join(problems...)
}
