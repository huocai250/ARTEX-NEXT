# ARTEX NEXT 混合 / 分布式部署（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）

对应提示词 §13.4 混合部署、§13.5 分布式部署。组件经认证 API 通信；
第一版不强制 Kubernetes，但不阻碍未来扩展。

## 拓扑示例
```
                 ┌──────────────── 控制面主机（Linux）────────────────┐
 浏览器 ────────▶│ artex 主服务 :8787（API+内嵌前端）                 │
                 │ postgres（Docker 或独立 PG）                      │
                 │ docker-socket-proxy + artex-gateway（沙箱隔离）    │
                 └───────▲───────────────────────▲──────────────────┘
            注册/心跳/分发│                       │注册/心跳/分发
        ┌────────────────┴───────┐   ┌───────────┴────────────────┐
        │ Worker A（同机 compose）│   │ Worker B（远程/内网区域）   │
        │ --profile worker       │   │ Dockerfile.worker / 原生   │
        └────────────────────────┘   └────────────────────────────┘
  Windows 主机跑本地 LLM（Ollama/LM Studio 等）→ 在系统 LLM profile 里
  把供应商 Base URL 指向该机即可，控制面与 Worker 不必同机。
```

## 同机多 Worker（Compose）
```bash
# .env 里先设 ARTEX_CLUSTER_TOKEN=<随机长串>（控制面与 Worker 一致）
docker compose up -d --build
docker compose --profile worker up -d --build worker
docker compose --profile worker up -d --scale worker=3 worker   # 扩到 3 个
```
每副本节点 ID 默认用容器主机名（唯一）；手动设 `ARTEX_WORKER_ID` 时多副本必须各不相同。
Worker 启动自动注册 + 每 10s 心跳（`deploy/worker-entrypoint.sh`），
控制面重启丢注册表时心跳 404 自动重新注册。

## 远程 Worker（不同网络区域的授权测试）
远程机只需 Docker（或原生二进制），不需整套 compose：
```bash
docker build -f Dockerfile.worker -t artex-next-worker:latest .
docker run -d --name artex-worker --restart unless-stopped \
  -e ARTEX_CLUSTER_CONTROL_URL=https://control.example.com \
  -e ARTEX_CLUSTER_TOKEN=<与控制面一致> \
  -e ARTEX_WORKER_ID=zone-lan-1 \
  -e ARTEX_WORKER_ADDR=http://10.0.0.21:8787 \
  -e ARTEX_WORKER_LABELS=zone=lan,tool=nmap \
  -e ARTEX_WORKER_CAPACITY=2 \
  -e ARTEX_PG_DSN='postgres://artex_app:<密码>@<控制面PG地址>:5432/artex?sslmode=require' \
  -e ARTEX_NEXT_TOOL_EXEC=off \
  -p 8787:8787 -v artex-worker-data:/app/data \
  artex-next-worker:latest
```
要点：
- `ARTEX_WORKER_ADDR` 必须是控制面能回连的地址（分发结果按此返回）。
- 远程连中心 PG 时务必 `sslmode=require` 并用非超级用户 `artex_app`；
  PG 不要裸曝公网，走 VPN/内网或只放行 Worker 源 IP。
- `ARTEX_NEXT_TOOL_EXEC=on` 才启用真实工具执行，仍受授权范围/审批/CRITICAL 门控；
  工具 Path 见 `deploy/tool-paths.md`，缺工具 Health 报 unavailable。
- 原生远程节点：`bash deploy/build-matrix.sh` 后把对应平台二进制拷到远程机，
  同样设上述环境变量后 `bash deploy/artex-next.sh start`（注册/心跳由
  `deploy/worker-entrypoint.sh` 在容器内完成；原生节点需自行按下面 API 注册/心跳，
  或用 cron/systemd timer 周期 curl 心跳）。

## 节点注册 / 心跳 / 分发 API（next/cluster.go）
认证：控制面设了 `ARTEX_CLUSTER_TOKEN` 时，请求带 `X-Cluster-Token: <令牌>`
（或 `Authorization: Bearer <令牌>`）。接口同时挂在既有 JWT 鉴权之后时，
浏览器侧调用还要登录态；Worker 直连以集群令牌为准（以实际接线为准，
自检脚本会探活并报告状态码）。
```bash
# 注册（id/addr 必填，capacity<=0 视为 1，labels 用于按区/工具分发）
curl -X POST http://localhost:8787/api/next/cluster/register \
  -H 'Content-Type: application/json' -H "X-Cluster-Token: $ARTEX_CLUSTER_TOKEN" \
  -d '{"id":"zone-lan-1","addr":"http://10.0.0.21:8787","capacity":2,"labels":{"zone":"lan"}}'
# 心跳（默认 TTL 30s 内须续约；可带 load 上报当前负载）
curl -X POST http://localhost:8787/api/next/cluster/heartbeat \
  -H 'Content-Type: application/json' -H "X-Cluster-Token: $ARTEX_CLUSTER_TOKEN" \
  -d '{"id":"zone-lan-1","load":1}'
# 节点列表（含 alive 存活标记）
curl http://localhost:8787/api/next/cluster/nodes -H "X-Cluster-Token: $ARTEX_CLUSTER_TOKEN"
# 任务提交/领取/回报：提交是控制面职责（admin，任务须带 scope）；
# claim/complete 限 Worker 身份（X-Cluster-Token）或 admin，
# 普通 operator API token 不可冒领/伪造回报。Worker 本地 Scope
# 与任务 scope 取交集执行，载荷须带 evidence_refs（不自动补）。
# /api/next/v1/cluster/* 与 /api/next/cluster/* 等价。
# 按标签+负载分发（选存活、标签匹配、未满载、负载最低的节点；无可用节点 503）
curl -X POST http://localhost:8787/api/next/cluster/dispatch \
  -H 'Content-Type: application/json' -H "X-Cluster-Token: $ARTEX_CLUSTER_TOKEN" \
  -d '{"task_id":"task-123","required_labels":{"zone":"lan"}}'
```
节点状态：`online` 正常接任务；`draining` 只心跳不接新任务（维护前置）；
心跳超 TTL 视为离线，分发自动跳过。注册/心跳/分发/释放均记集中审计事件。

## 扩展预留（§13.5）
- 多 API 实例：主服务无状态部分可多开，前面加反向代理；集群注册表当前为
  内存实现（`ClusterRegistry`），多控制面时需换落库/共享存储实现
  （接口 `ClusterStore` 已预留），否则各实例注册表不一致——第一版按单控制面部署。
- 分布式调度：分发已按标签/容量/负载选节点；任务传输本体与故障转移
  需在真实多节点环境联调验证（心跳间隔、任务下发执行），不要当已实测。
- 集中日志/审计：容器日志 json-file 轮转（prod 覆盖），可接 Loki/ELK 采集；
  集群审计事件与工具执行审计落 PG，可集中查询。
- 高可用数据库：生产用托管 PG 或 Patroni 等 HA 方案，控制面只认
  `ARTEX_PG_DSN`，切换不改代码；备份见 `deploy/DEPLOY.md`。
- Kubernetes：镜像与环境变量已容器化，未来可直接写 Deployment/Service，
  第一版不提供 chart。
