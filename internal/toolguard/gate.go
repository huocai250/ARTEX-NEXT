package toolguard

// 旧执行路径安全门钩子（第一轮复审 #2）：主 Agent Bash、自定义工具、
// MCP 启动在执行前经此钩子校验。server/next_wire 注入 next 安全门
// （Scope/紧急停止/审批）；未注入时仍查环境紧急停止开关。

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
)

// GateFunc kind: bash|custom-tool|mcp；detail 为命令/工具名（脱敏前原文，
// 钩子实现不得落日志明文凭据）。
type GateFunc func(ctx context.Context, kind, detail string) error

var (
	gateMu sync.RWMutex
	gate   GateFunc
	// inflightRegistrar 在途执行注册（紧急停止取消在途，第二轮修复 H4）：
	// server/next_wire 注入 next.RegisterInflight；未注入时为 no-op。
	inflightRegistrar func(key string, cancel context.CancelFunc) func()
)

// SetInflightRegistrar 注入在途注册函数（server 启动时调用一次）。
func SetInflightRegistrar(f func(key string, cancel context.CancelFunc) func()) {
	gateMu.Lock()
	defer gateMu.Unlock()
	inflightRegistrar = f
}

// RegisterInflight 注册可取消的在途执行，返回注销函数。
func RegisterInflight(key string, cancel context.CancelFunc) func() {
	gateMu.RLock()
	f := inflightRegistrar
	gateMu.RUnlock()
	if f == nil || cancel == nil {
		return func() {}
	}
	return f(key, cancel)
}

type workDirKey struct{}

// WithWorkDir 把命令执行工作目录挂到 ctx（安全门解析脚本/清单
// 相对路径用，第六轮 S1）。
func WithWorkDir(ctx context.Context, dir string) context.Context {
	if strings.TrimSpace(dir) == "" {
		return ctx
	}
	return context.WithValue(ctx, workDirKey{}, dir)
}

// WorkDirFrom 取 ctx 中的工作目录。
func WorkDirFrom(ctx context.Context) string {
	dir, _ := ctx.Value(workDirKey{}).(string)
	return dir
}

// SetGate 注入安全门（server 启动时调用一次）。
func SetGate(f GateFunc) {
	gateMu.Lock()
	defer gateMu.Unlock()
	gate = f
}

// CheckGate 执行前校验；紧急停止环境开关恒生效。
func CheckGate(ctx context.Context, kind, detail string) error {
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_EMERGENCY_STOP"))); v == "1" || v == "on" || v == "true" {
		return errors.New("toolguard: 紧急停止已触发，拒绝执行 " + kind)
	}
	gateMu.RLock()
	f := gate
	gateMu.RUnlock()
	if f == nil {
		return nil
	}
	return f(ctx, kind, detail)
}
