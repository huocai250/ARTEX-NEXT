# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# 基础镜像按 digest 钉版（2026-12-26 核对 Docker Hub 多架构 index digest，tag 仅作可读标注）；
# 升级时用 `docker buildx imagetools inspect <镜像:tag>` 取新 digest 后同步改全部 Dockerfile，勿只改 tag。
# 四镜像分工（主服务；其余见 deploy/DEPLOY.md「镜像与 Compose 文件」），不是四选一。
#
# ARTEX NEXT 主服务镜像（作者：火柴(huocai250)，参考 ARTEX，AGPL-3.0）。
# 自包含多阶段构建：前端静态导出 -> 内嵌进 Go 二进制（-tags embedui）-> 最小运行镜像。
# 不再依赖预编译 dist/<arch>/artex，也不用上游镜像 ruoji6/artex：
#   docker build -t artex-next:latest .
#   docker compose up -d --build        # compose 主服务走本地 build
# 多架构：docker buildx build --platform linux/amd64,linux/arm64 -t artex-next:latest .
# 前端与 Go 编译均在构建平台原生执行（--platform=$BUILDPLATFORM + 交叉编译），
# arm64 目标不走 QEMU 模拟编译。

# ---- 1) 前端静态导出（web/out）----
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
# Turbopack 构建失败时自动 --webpack 重试（与 install.sh / deploy/build-frontend.sh 一致），
# 并校验产物存在，避免打出打开首页 404 的无前端二进制。
RUN npm run build:static || NEXT_BUILD_WEBPACK=1 npm run build:static
RUN test -f out/index.html

# ---- 2) Go 编译（内嵌前端）----
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
COPY --from=web-builder /src/web/out ./server/webui/dist
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG ARTEX_BUILD_VERSION=next-local
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
      -tags embedui -trimpath \
      -ldflags="-s -w -buildid= -X main.version=${ARTEX_BUILD_VERSION}" \
      -o /out/artex ./cmd/artex && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags="-s -w -buildid=" -o /out/artex-next-worker ./cmd/artex-next-worker && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags="-s -w -buildid=" -o /out/artex-next-migrate ./next/cmd/artex-next-migrate

# ---- 3) 运行镜像（最小依赖；工具链在沙箱/Worker 镜像里）----
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl tzdata \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV TZ=Asia/Shanghai
COPY --from=go-builder /out/artex /app/artex
COPY --from=go-builder /out/artex-next-worker /app/artex-next-worker
COPY --from=go-builder /out/artex-next-migrate /app/artex-next-migrate
# 守护启动脚本：进程退出后按退出码决定是否重新拉起（页面一键更新靠它换装），
# 并把 SIGTERM 转发给 artex 做优雅关闭（docker stop 只把信号发给 PID 1）。
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/artex-next-worker /app/artex-next-migrate /app/start.sh
COPY skills/ /app/skills/
# NEXT Prompt 模板（next.PromptDirCandidates 找程序目录/prompts，WORKDIR=/app）
COPY prompts/ /app/prompts/
# 控制面以非 root（compose 默认 ARTEX_RUN_AS=1000:1000）运行；/app 归该用户所有，
# 页面「一键更新」才能在容器可写层里换装二进制。
RUN mkdir -p /app/data && chown -R 1000:1000 /app
VOLUME ["/app/data"]
EXPOSE 8787 8788
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=6 \
  CMD curl -fsS --max-time 3 http://127.0.0.1:8787/api/health >/dev/null || exit 1
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
