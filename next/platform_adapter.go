// Platform Adapter（V4.0 第十四章，第二轮修复）：核心业务不直接
// 依赖 OS 细节，统一经此适配层取路径/进程/网络/服务/权限/工具发现。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// PlatformAdapter 跨平台抽象接口。
type PlatformAdapter interface {
	OS() string
	Arch() string
	ConfigDir() string
	DataDir() string
	LogDir() string
	TempDir() string
	ToolPath(name string) (string, bool)
	NetworkInterfaces() ([]string, error)
	ServiceManager() string
	CanWrite(path string) bool
	KillProcessTree(cmd *exec.Cmd)
	Env(name string) string
}

type nativePlatform struct{}

// NativePlatform 当前平台适配器实例。
var NativePlatform PlatformAdapter = nativePlatform{}

func (nativePlatform) OS() string   { return runtime.GOOS }
func (nativePlatform) Arch() string { return runtime.GOARCH }
func (nativePlatform) Env(name string) string {
	return os.Getenv(name)
}

func (nativePlatform) ConfigDir() string {
	if v := os.Getenv("ARTEX_CONFIG_DIR"); v != "" {
		return v
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".artex-next")
	}
	return filepath.Join(dir, "artex-next")
}

func (nativePlatform) DataDir() string {
	if v := os.Getenv("ARTEX_DATA_DIR"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			return filepath.Join(v, "ARTEX-NEXT", "data")
		}
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "ARTEX-NEXT")
	}
	return filepath.Join(home, ".artex-next", "data")
}

func (nativePlatform) LogDir() string {
	if v := os.Getenv("ARTEX_LOG_DIR"); v != "" {
		return v
	}
	return filepath.Join(NativePlatform.DataDir(), "logs")
}

func (nativePlatform) TempDir() string { return os.TempDir() }

// ToolPath 工具路径发现：PATH 查找 + 常见安装目录兜底。
func (nativePlatform) ToolPath(name string) (string, bool) {
	if strings.Contains(name, "/") || strings.Contains(name, "\\") {
		if st, err := os.Stat(name); err == nil && !st.IsDir() {
			return name, true
		}
		return "", false
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	var dirs []string
	switch runtime.GOOS {
	case "windows":
		dirs = []string{`C:\Program Files\ARTEX-NEXT\tools`, `C:\tools`}
	case "darwin":
		dirs = []string{"/opt/homebrew/bin", "/usr/local/bin"}
	default:
		dirs = []string{"/usr/local/bin", "/usr/bin", "/opt/artex-next/tools"}
	}
	for _, d := range dirs {
		cand := filepath.Join(d, name)
		if runtime.GOOS == "windows" {
			cand += ".exe"
		}
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, true
		}
	}
	return "", false
}

func (nativePlatform) NetworkInterfaces() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		var ips []string
		for _, a := range addrs {
			ips = append(ips, a.String())
		}
		out = append(out, fmt.Sprintf("%s %s [%s]", ifc.Name, ifc.Flags, strings.Join(ips, ",")))
	}
	return out, nil
}

func (nativePlatform) ServiceManager() string {
	switch runtime.GOOS {
	case "linux":
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			return "systemd"
		}
		return "none"
	case "darwin":
		return "launchd"
	case "windows":
		return "windows-service"
	}
	return "none"
}

func (nativePlatform) CanWrite(path string) bool {
	dir := path
	if st, err := os.Stat(path); err == nil && !st.IsDir() {
		dir = filepath.Dir(path)
	}
	f, err := os.CreateTemp(dir, ".artex-write-check-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func (nativePlatform) KillProcessTree(cmd *exec.Cmd) { killProcessGroup(cmd) }

// StartProcess 经适配层启动进程（进程组隔离，ctx 取消整组终止）。
func StartProcess(ctx context.Context, argv []string, dir string, env []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	prepareProcessGroup(cmd)
	if dir != "" {
		cmd.Dir = dir
	}
	if len(env) > 0 {
		cmd.Env = env
	}
	return cmd
}
