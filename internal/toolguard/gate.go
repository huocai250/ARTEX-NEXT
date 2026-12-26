package toolguard

// 旧执行路径检查钩子：主 Agent Bash、自定义工具、MCP 启动、
// webfetch 在执行前经此钩子。注入的 LegacyGate.Check 现恒
// 放行（无 Scope/审批/风险门控）；唯一仍可能拦截的是
// ARTEX_EMERGENCY_STOP 环境变量（统一布尔方言，见 CheckGate）。

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
)

// GateFunc kind: bash|custom-tool|custom-tool-http|mcp|webfetch；
// detail 为命令/工具名/URL（脱敏前原文，钩子实现不得落日志明文凭据）。
type GateFunc func(ctx context.Context, kind, detail string) error

var (
	gateMu sync.RWMutex
	gate   GateFunc
	// inflightRegistrar 在途执行注册（任务取消时取消在途命令；
	// 紧急停止 API 已移除，不再有"紧急停止取消在途"入口）：
	// server/next_wire 注入 next.RegisterInflight；未注入时为 no-op。
	// 覆盖面：本地前台 Bash（bash.go 注册 global）；sandbox 前台、
	// 后台命令、自定义 script 未注册，取消覆盖不一致。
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

// WithWorkDir 把命令执行工作目录挂到 ctx（历史门控解析脚本
// 相对路径用；现 Check 恒放行，仅保留透传兼容）。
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

// SetGate 注入检查钩子（server 启动时调用一次；现注入的
// LegacyGate.Check 恒放行）。
func SetGate(f GateFunc) {
	gateMu.Lock()
	defer gateMu.Unlock()
	gate = f
}

// CheckGate 执行前检查：ARTEX_EMERGENCY_STOP 为真（统一布尔
// 方言 on/true/1/yes）时拒绝旧路径执行；无法识别的值警告并
// 按未触发处理。除此之外注入钩子恒放行——本函数不做
// Scope/审批/风险拦截。NEXT 工具层不经此钩子。
func CheckGate(ctx context.Context, kind, detail string) error {
	if config.BoolFromEnv("ARTEX_EMERGENCY_STOP", false) {
		return errors.New("toolguard: 紧急停止已触发（ARTEX_EMERGENCY_STOP），拒绝执行 " + kind)
	}
	gateMu.RLock()
	f := gate
	gateMu.RUnlock()
	if f == nil {
		return nil
	}
	return f(ctx, kind, detail)
}
