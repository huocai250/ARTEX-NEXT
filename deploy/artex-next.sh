#!/usr/bin/env bash
# ARTEX NEXT 原生部署生命周期脚本 Linux/macOS（作者：火柴(huocai250)，AGPL-3.0）
# 用法：bash deploy/artex-next.sh <install|start|stop|restart|status|update|uninstall|env-check> [--purge]
# 二进制查找顺序：$ARTEX_BIN > ./artex > dist/artex-next-<os>-<arch> > PATH 中的 artex-next。
# 数据目录 ./data、配置 config.json/.env 卸载默认保留，--purge 才删数据（不可恢复）。
set -u
cd "$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(pwd)"
PIDFILE="${ARTEX_PIDFILE:-$ROOT/.artex-next.pid}"
LOGFILE="${ARTEX_LOGFILE:-$ROOT/artex-next.log}"
ADDR="${ARTEX_ADDR:-:8787}"
PORT="${ADDR##*:}"

find_bin() {
  if [ -n "${ARTEX_BIN:-}" ] && [ -x "$ARTEX_BIN" ]; then echo "$ARTEX_BIN"; return; fi
  if [ -x "$ROOT/artex" ]; then echo "$ROOT/artex"; return; fi
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"; case "$arch" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; esac
  if [ -x "$ROOT/dist/artex-next-$os-$arch" ]; then echo "$ROOT/dist/artex-next-$os-$arch"; return; fi
  command -v artex-next 2>/dev/null || true
}

running_pid() {
  [ -f "$PIDFILE" ] || return 1
  pid="$(cat "$PIDFILE" 2>/dev/null || true)"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && { echo "$pid"; return 0; }
  return 1
}

cmd_env_check() {
  echo "== 环境检查 $(uname -s) $(uname -m)"
  for c in go node npm docker curl git; do
    if command -v "$c" >/dev/null 2>&1; then echo "[ok] $c: $($c --version 2>/dev/null | head -1)"
    else echo "[--] $c 未安装"; fi
  done
  bin="$(find_bin)"
  [ -n "$bin" ] && echo "[ok] 二进制: $bin" || echo "[--] 未找到二进制（先 bash deploy/build-matrix.sh 或 ./install.sh --local）"
  [ -f .env ] && echo "[ok] .env 存在" || echo "[--] .env 不存在（cp .env.example .env）"
  [ -f config.json ] && echo "[ok] config.json 存在（原生部署连 PG 用）" || echo "[--] config.json 不存在（原生部署需配 PG，或用 Docker 部署）"
  if command -v systemctl >/dev/null 2>&1; then echo "[ok] systemd 可用"
  elif [ "$(uname -s)" = "Darwin" ]; then echo "[ok] launchd 可用（macOS）"; fi
}

cmd_install() {
  bin="$(find_bin)"
  if [ -z "$bin" ]; then
    echo "未找到二进制，先构建（内嵌前端）…"
    bash deploy/build-matrix.sh
    bin="$(find_bin)"
  fi
  [ -n "$bin" ] || { echo "构建后仍无二进制" >&2; exit 1; }
  dest="${INSTALL_DIR:-/usr/local/bin}"
  if install -m 0755 "$bin" "$dest/artex-next" 2>/dev/null; then
    echo "已装到 $dest/artex-next"
  else
    mkdir -p "$HOME/.local/bin"
    install -m 0755 "$bin" "$HOME/.local/bin/artex-next"
    echo "已装到 ~/.local/bin/artex-next（确保在 PATH）"
  fi
  [ -f .env ] || cp .env.example .env
  case "$(uname -s)" in
    Linux)
      if command -v systemctl >/dev/null 2>&1; then
        echo "systemd 服务（需 sudo）：sudo cp deploy/systemd/artex-next.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now artex-next"
        echo "装服务前把 unit 里的 WorkingDirectory/User 改成本机实际值。"
      fi ;;
    Darwin)
      echo "launchd 服务：cp deploy/macos/com.artex.next.plist ~/Library/LaunchAgents/ 后改路径，再 launchctl load ~/Library/LaunchAgents/com.artex.next.plist" ;;
  esac
  echo "完成。启动：bash deploy/artex-next.sh start → http://localhost:$PORT"
}

cmd_start() {
  if pid="$(running_pid)"; then echo "已在运行 pid=$pid → http://localhost:$PORT"; return 0; fi
  bin="$(find_bin)"
  [ -n "$bin" ] || { echo "未找到二进制，先 install 或 build-matrix" >&2; exit 1; }
  mkdir -p data
  nohup "$bin" -addr "$ADDR" -proxy "${ARTEX_PROXY_ADDR:-127.0.0.1:8788}" >>"$LOGFILE" 2>&1 &
  echo $! > "$PIDFILE"
  i=0
  while [ $i -lt 30 ]; do
    curl -fsS --max-time 2 "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1 && {
      echo "已启动 pid=$(cat "$PIDFILE") → http://localhost:$PORT（日志 $LOGFILE）"; return 0; }
    kill -0 "$(cat "$PIDFILE")" 2>/dev/null || { echo "进程已退出，看日志：tail -50 $LOGFILE" >&2; exit 1; }
    i=$((i + 1)); sleep 1
  done
  echo "已拉起但健康检查未过，看日志：tail -50 $LOGFILE" >&2; exit 1
}

cmd_stop() {
  if pid="$(running_pid)"; then
    kill -TERM "$pid" 2>/dev/null || true
    i=0
    while kill -0 "$pid" 2>/dev/null && [ $i -lt 15 ]; do i=$((i + 1)); sleep 1; done
    kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    rm -f "$PIDFILE"; echo "已停止 pid=$pid"
  else
    rm -f "$PIDFILE"; echo "未在运行"
  fi
}

cmd_status() {
  if pid="$(running_pid)"; then
    echo "运行中 pid=$pid addr=$ADDR"
    curl -fsS --max-time 3 "http://127.0.0.1:$PORT/api/health" && echo || echo "健康接口无响应"
  else
    echo "未运行"; return 3
  fi
}

cmd_update() {
  if [ -d .git ] && command -v git >/dev/null 2>&1; then
    git pull --ff-only || { echo "git pull 未能快进，沿用当前代码继续构建" >&2; }
  fi
  was_running=0; running_pid >/dev/null && was_running=1
  [ "$was_running" = 1 ] && cmd_stop
  bin="$(find_bin)"
  [ -n "$bin" ] && cp "$bin" "$bin.old" && echo "已备份旧二进制 → $bin.old"
  bash deploy/build-matrix.sh
  [ "$was_running" = 1 ] && cmd_start
  echo "更新完成（回滚：mv <bin>.old <bin> 后 restart）"
}

cmd_uninstall() {
  cmd_stop || true
  for f in /usr/local/bin/artex-next "$HOME/.local/bin/artex-next"; do
    [ -f "$f" ] && rm -f "$f" 2>/dev/null && echo "已删 $f" || true
  done
  if command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/artex-next.service ]; then
    echo "systemd unit 仍在（需 sudo）：sudo systemctl disable --now artex-next && sudo rm /etc/systemd/system/artex-next.service"
  fi
  [ -f "$HOME/Library/LaunchAgents/com.artex.next.plist" ] && \
    echo "launchd plist 仍在：launchctl unload ~/Library/LaunchAgents/com.artex.next.plist && rm ~/Library/LaunchAgents/com.artex.next.plist"
  if [ "${1:-}" = "--purge" ]; then
    rm -rf data "$LOGFILE" "$PIDFILE"
    echo "已删除 data/ 与日志（--purge）"
  else
    echo "数据与配置保留（data/、.env、config.json）；彻底删除加 --purge"
  fi
}

case "${1:-}" in
  install) cmd_install ;;
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart) cmd_stop; cmd_start ;;
  status) cmd_status ;;
  update) cmd_update ;;
  uninstall) cmd_uninstall "${2:-}" ;;
  env-check) cmd_env_check ;;
  *) echo "用法：bash deploy/artex-next.sh <install|start|stop|restart|status|update|uninstall [--purge]|env-check>" >&2; exit 2 ;;
esac
