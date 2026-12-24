#!/usr/bin/env bash
# GOPROXY 检测：用户已设则不覆盖；先试官方，不通依次试镜像，选第一个通的。
if [ -z "${GOPROXY:-}" ]; then
  _goproxy_ok=""
  for _gp in "https://proxy.golang.org" "https://goproxy.cn" "https://goproxy.io"; do
    if curl -fsS --max-time 5 -o /dev/null "$_gp/github.com/%21autumn-27/norma/@v/list" 2>/dev/null || curl -fsS --max-time 5 -o /dev/null "$_gp/" 2>/dev/null; then
      _goproxy_ok="$_gp"; break
    fi
  done
  if [ -n "$_goproxy_ok" ]; then
    export GOPROXY="$_goproxy_ok,direct"
    echo "[GOPROXY] $_goproxy_ok"
  else
    echo "[错误] proxy.golang.org / goproxy.cn / goproxy.io 都连不上，请检查网络或手动设置 GOPROXY 后重试" >&2
    exit 1
  fi
  unset _gp _goproxy_ok
fi
# ARTEX 安装脚本：
#   1) Docker 部署（推荐：独立沙箱容器 + 全流量透明网关 + 出口代理控制）
#   2) 本地编译运行（Go 编译）
#
# 非交互用法示例：
#   ./install.sh --docker --yes
#   ./install.sh --docker --tag v0.3.33 --yes
#   ./install.sh --local
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

# shellcheck source=scripts/deploy-lib.sh
. ./scripts/deploy-lib.sh

# ---- ARTEX NEXT 本地构建（作者：火柴(huocai250)）----
# 主服务/网关/沙箱镜像全部由本地 NEXT 代码 build，不用上游 ruoji6/* 镜像。
# 旧 .env 里残留的上游镜像名自动改成本地名（用户自定义的其它镜像名不动）。
fix_upstream_image_env(){
  case "$(env_get ARTEX_IMAGE .env)" in
    ruoji6/artex|"") env_set ARTEX_IMAGE artex-next .env ;;
  esac
  case "$(env_get ARTEX_GATEWAY_IMAGE .env)" in
    ruoji6/artex-gateway|"") env_set ARTEX_GATEWAY_IMAGE artex-next-gateway .env ;;
  esac
  case "$(env_get ARTEX_SANDBOX_IMAGE .env)" in
    ruoji6/artex-sandbox|"") env_set ARTEX_SANDBOX_IMAGE artex-next-sandbox:latest .env ;;
  esac
}
# 覆盖 deploy-lib 的 pull_docker_images：本地 build 代替拉上游镜像，
# 只拉第三方基础镜像 postgres。--skip-pull 时跳过（用已构建的本地镜像）。
pull_docker_images(){
  if [ "${ARTEX_SKIP_PULL:-0}" = "1" ]; then
    info_l "已跳过镜像构建/拉取（ARTEX_SKIP_PULL=1，用本地已有镜像）" \
           "Skipped image build/pull (ARTEX_SKIP_PULL=1, using local images)"
    return 0
  fi
  info_l "本地构建 ARTEX NEXT 镜像（主服务内嵌前端 embedui）…" \
         "Building ARTEX NEXT images locally (frontend embedded via embedui)..."
  docker compose -f "$COMPOSE_FILE" build artex docker-socket-proxy artex-perms artex-gateway
  if ! docker compose -f "$COMPOSE_FILE" --profile build-sandbox build sandbox-image; then
    warn_l "沙箱镜像构建失败：沙箱工具将不可用，可稍后单独执行 docker compose --profile build-sandbox build sandbox-image" \
           "Sandbox image build failed; sandbox tools unavailable until built separately"
  fi
  docker pull postgres:16-alpine
}

# ── docker 环境检测 / 自动安装 ───────────────────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok_l "已检测到 docker 与 docker compose" "Detected docker and docker compose"; return
  fi
  warn_l "未检测到 docker / docker compose" "docker / docker compose not found"
  case "$(uname -s)" in
    Linux)
      if is_yes "$(ask_l '自动安装 Docker? (y/n)' 'Install Docker automatically? (y/n)' y)"; then
        curl -fsSL https://get.docker.com | sh
        sudo usermod -aG docker "$USER" || true
        ok_l "Docker 安装完成（用户组变更需重新登录后免 sudo）" \
             "Docker installed (re-login for docker group membership to take effect without sudo)"
      else
        die_l "请自行安装 docker 后重试" "Please install Docker manually and retry"
      fi ;;
    Darwin) die_l "macOS 请安装 Docker Desktop：https://www.docker.com/products/docker-desktop/" \
                  "On macOS, please install Docker Desktop: https://www.docker.com/products/docker-desktop/" ;;
    *)      die_l "请自行安装 docker 后重试" "Please install Docker manually and retry" ;;
  esac
}

# ── ① Docker 部署 ───────────────────────────────────────────────
install_docker(){
  local tag="${1:-}"
  ensure_docker
  preflight_docker
  validate_sandbox_compose "$COMPOSE_FILE" "$tag"
  umask 077
  local is_fresh=0
  [ -f .env ] || is_fresh=1

  prepare_env_for_docker "$tag" .env
  fix_upstream_image_env

  if [ "$is_fresh" -eq 1 ] && [ "${ARTEX_NONINTERACTIVE:-0}" != "1" ]; then
    local key
    key="$(ask_l 'ANTHROPIC_API_KEY（可留空，后续在 UI 配）' 'ANTHROPIC_API_KEY (optional, can be set later in UI)' '')"
    [ -n "$key" ] && env_set ANTHROPIC_API_KEY "$key" .env
  fi

  pull_docker_images
  info_l "启动服务（${COMPOSE_FILE}）…" "Starting services (${COMPOSE_FILE})..."
  docker compose -f "$COMPOSE_FILE" up -d --remove-orphans
  wait_for_health "$COMPOSE_FILE" || warn_l "服务仍在启动中，请执行 docker compose -f ${COMPOSE_FILE} logs -f artex 观察" \
                                            "Service is still starting; watch logs with: docker compose -f ${COMPOSE_FILE} logs -f artex"
  apply_sandbox_firewall .env
  ok_l "启动完成 → http://localhost:8787" "Started -> http://localhost:8787"
  info_l "查看日志：docker compose -f ${COMPOSE_FILE} logs -f artex" "View logs: docker compose -f ${COMPOSE_FILE} logs -f artex"
  info_l "后续升级 / 回滚：./update.sh" "Future upgrades / rollbacks: ./update.sh"
}

# ── ② 本地编译运行 ──────────────────────────────
install_local(){
  echo "$(msg '数据库安装方式：' 'PostgreSQL setup:')"
  echo "$(msg '  1) 连接已有 PostgreSQL' '  1) Connect to an existing PostgreSQL')"
  echo "$(msg '  2) 用 Docker 起一个 PostgreSQL（需要 docker）' '  2) Start a PostgreSQL container via Docker (requires docker)')"
  case "$(ask_l '选择' 'Select' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask_l 'Postgres 密码（回车随机）' 'Postgres password (Enter to auto-generate)' "$(rand)")"
      docker run -d --name artex-pg -p 5432:5432 \
        -e POSTGRES_USER=artex -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=artex \
        -v artex-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=artex DB_PASS="$pw" DB_NAME=artex DB_SSL=disable ;;
    *)
      DB_HOST="$(ask_l '数据库地址' 'Database host' 127.0.0.1)"
      DB_PORT="$(ask_l '端口' 'Port' 5432)"
      DB_USER="$(ask_l '账号' 'Username' artex)"
      DB_PASS="$(ask_l '密码' 'Password' '')"
      DB_NAME="$(ask_l '数据库名' 'Database name' artex)"
      DB_SSL="$(ask_l 'sslmode (disable/require)' 'sslmode (disable/require)' disable)" ;;
  esac

  cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  ok_l "已生成 config.json" "Generated config.json"
  # 本地运行无 Docker 沙箱：写 local，避免 browser MCP 报 docker.sock 错误
  [ -f .env ] || cp .env.example .env
  env_set ARTEX_SANDBOX_MODE local .env

  command -v go >/dev/null 2>&1 || die_l "未检测到 Go，请先安装 Go（>=1.26）：https://go.dev/dl/" \
                                         "Go not found; please install Go (>=1.26): https://go.dev/dl/"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info_l "构建前端静态产物…" "Building static frontend assets..."
    # Termux/android-arm64 自动 --webpack、失败清缓存重试、校验 index.html：
    # 全部在 deploy/build-frontend.sh，不用手动改 package.json（作者：火柴(huocai250)）。
    bash deploy/build-frontend.sh \
      || die_l "前端构建失败，请查看上方日志" "Frontend build failed; see log above"
    info_l "编译内嵌单二进制…" "Building embedded single binary..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn_l "未检测到 npm：将编译**不内嵌前端**的后端（前端需另跑 npm run dev）" \
           "npm not found: building backend WITHOUT embedded frontend (run npm run dev separately)"
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok_l "编译完成 → ./artex" "Build complete -> ./artex"

  info_l "启动…（Ctrl-C 退出）" "Starting... (Ctrl-C to exit)"
  ./start.sh
}

usage(){
  if [ "$ARTEX_SCRIPT_LANG" = "zh" ]; then
    cat <<'USAGE'
用法: ./install.sh [选项]

选项:
  --docker        直接执行 Docker 部署（docker-compose.yml）
  --tag <TAG>     指定镜像版本 tag（如 v0.3.34 / latest）
  --local         使用本地 Go 编译运行
  --skip-pull     跳过镜像拉取（适用于本地已构建镜像）
  -y, --yes       非交互模式（自动填充默认值）
  -h, --help      显示本帮助
USAGE
  else
    cat <<'USAGE'
Usage: ./install.sh [options]

Options:
  --docker        Deploy with Docker (docker-compose.yml)
  --tag <TAG>     Target image tag (e.g. v0.3.34 / latest)
  --local         Build and run locally with Go
  --skip-pull     Skip pulling images (for locally built images)
  -y, --yes       Non-interactive mode (use default values)
  -h, --help      Show this help
USAGE
  fi
}

OPT_DOCKER=0
OPT_TAG=""
OPT_LOCAL=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --docker)    OPT_DOCKER=1 ;;
    --tag)       shift; [ "$#" -gt 0 ] || die_l "--tag 需要参数" "--tag requires a value"; OPT_TAG="$1" ;;
    --local)     OPT_LOCAL=1 ;;
    --skip-pull) export ARTEX_SKIP_PULL=1 ;;
    -y|--yes)    export ARTEX_NONINTERACTIVE=1 ;;
    -h|--help)   usage; exit 0 ;;
    *)           die_l "未知参数：$1（使用 --help 查看帮助）" "Unknown option: $1 (use --help for usage)" ;;
  esac
  shift
done

if [ "$OPT_LOCAL" -eq 1 ]; then
  install_local
  exit 0
fi

if [ "$OPT_DOCKER" -eq 1 ]; then
  install_docker "$OPT_TAG"
  exit 0
fi

echo "=========================================="
echo "$(msg '  ARTEX 安装部署' '  ARTEX Installer')"
echo "$(msg '  1) Docker 部署（推荐：独立沙箱 + 全流量网关）' '  1) Docker deployment (recommended: isolated sandbox + transparent gateway)')"
echo "$(msg '  2) 本地运行（Go 编译）' '  2) Local run (build with Go)')"
echo "=========================================="
case "$(ask_l '选择' 'Select' 1)" in
  1) install_docker "$OPT_TAG" ;;
  2) install_local ;;
  *) die_l "无效选择" "Invalid selection" ;;
esac
