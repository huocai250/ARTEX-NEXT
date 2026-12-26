// Command artex runs the ARTEX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/internal/dockerproxy"
	"github.com/Autumn-27/artex/internal/toolguard"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "next-local" for local builds.
var version = "next-local"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 自主渗透测试系统")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	if code, handled := toolguard.BackgroundHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	if code, handled := dockerproxy.HandleCLI(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", ":8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		noOpen  = flag.Bool("no-open", false, "do not auto-open the browser on startup")
	)
	flag.Parse()

	// Double-click friendly: load .env next to the executable (and CWD)
	// before anything reads the environment. Existing env wins.
	loadDotEnv()
	if os.Getenv("ARTEX_PG_DSN") == "" {
		if dsn := dsnFromDotEnv(); dsn != "" {
			_ = os.Setenv("ARTEX_PG_DSN", dsn)
		}
	}
	addrSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "addr" {
			addrSet = true
		}
	})
	if !addrSet {
		if port := strings.TrimSpace(os.Getenv("ARTEX_PORT")); port != "" {
			*addr = ":" + port
		}
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 ARTEX_PG_DSN)", cfgPath)
	}

	// 页面「恢复备份」暂存的数据必须在任何组件打开数据目录与数据库之前装好。
	skillDir, err := config.SkillDirE()
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n[启动失败] %v\n", err)
		fmt.Fprintln(os.Stderr, "请修正配置文件后重试（或删除该文件，改用环境变量 ARTEX_PG_DSN）。")
		pauseOnExit()
		return 1
	}
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	restoreResult, err := server.ApplyPendingRestore(*dataDir, skillDir)
	if err != nil {
		log.Printf("[backup] 恢复文件替换未完成，终止本次启动等待重试：%v", err)
		return 1
	}
	server.SetBootRestoreResult(restoreResult)

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n[启动失败] %v\n\n", err)
		fmt.Fprintln(os.Stderr, "请确认 PostgreSQL 已启动，且同目录 config.json 或 .env 里的数据库配置正确。")
		fmt.Fprintln(os.Stderr, "没装数据库可先跑安装脚本：Windows 用 deploy\\install.ps1，Linux/macOS 用 install.sh。")
		pauseOnExit()
		return 1
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	log.Printf("[config] skill 目录: %s", skillDir)
	log.Printf("[config] 工具资源限制: %s", toolguard.FromEnv().Summary())
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	defer srv.Close()
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n[启动失败] 端口 %s 监听失败：%v（可能已有一个 ARTEX 在运行）\n", *addr, err)
		pauseOnExit()
		return 1
	}
	go func() {
		log.Printf("ARTEX %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()
	if !*noOpen {
		openBrowser(browserURL(*addr))
	}

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}

// loadDotEnv reads KEY=VALUE lines from .env in the CWD and next to the
// executable. Variables already present in the environment are not overridden.
func loadDotEnv() {
	seen := map[string]bool{}
	for _, dir := range []string{".", config.BaseDir()} {
		path := filepath.Join(dir, ".env")
		abs, err := filepath.Abs(path)
		if err != nil || seen[abs] {
			continue
		}
		seen[abs] = true
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			line = strings.TrimPrefix(line, "export ")
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if k != "" && os.Getenv(k) == "" {
				_ = os.Setenv(k, v)
			}
		}
		_ = f.Close()
		log.Printf("[config] 已加载 %s", abs)
	}
}

// dsnFromDotEnv assembles a local PostgreSQL DSN from the POSTGRES_* /
// ARTEX_PG_APP_* variables the install scripts write into .env, so a bare
// double-click works when PostgreSQL runs on this machine.
func dsnFromDotEnv() string {
	user := os.Getenv("ARTEX_PG_APP_USER")
	pass := os.Getenv("ARTEX_PG_APP_PASSWORD")
	if user == "" || pass == "" {
		user, pass = os.Getenv("POSTGRES_USER"), os.Getenv("POSTGRES_PASSWORD")
	}
	db := os.Getenv("POSTGRES_DB")
	if user == "" || pass == "" || db == "" {
		return ""
	}
	host := os.Getenv("POSTGRES_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	port := os.Getenv("POSTGRES_PORT")
	if port == "" {
		port = "5432"
	}
	ssl := os.Getenv("POSTGRES_SSLMODE")
	if ssl == "" {
		ssl = "disable"
	}
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pass),
		Host: net.JoinHostPort(host, port), Path: "/" + db, RawQuery: "sslmode=" + url.QueryEscape(ssl)}
	return u.String()
}

func browserURL(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8787"
	}
	return "http://localhost:" + port
}

func openBrowser(target string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	case "darwin":
		cmd = exec.Command("open", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	if err := cmd.Start(); err != nil {
		log.Printf("[browser] 自动打开失败，请手动访问 %s", target)
		return
	}
	log.Printf("[browser] 已打开 %s（加 -no-open 可关闭）", target)
}

// pauseOnExit keeps a double-clicked console window open long enough to read
// the error. Skipped when stdin is not a terminal (services, scripts, CI).
func pauseOnExit() {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return
	}
	fmt.Fprint(os.Stderr, "\n按回车关闭窗口...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}
