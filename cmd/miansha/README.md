# MianSha Windows Agent

`miansha.exe` 是 ARTEX-NEXT 的 Windows 出站端点程序。它只需访问服务端 HTTP(S)，不监听入站端口。

## 经端点访问内部 TCP 服务

已入网端点可通过 `miansha_control` 的 `operation=tcp_exchange` 执行一次有界的 TCP 请求/响应交换。参数为 `target`（内部服务 `host:port`）、`data_base64`（要发送的原始字节，可为空以读取服务横幅）和 `max_bytes`（响应上限）。服务端先校验参数，再通过原有命令队列和租约投递；结果中的 `receipt.content` 是端点返回的文本响应（过长会截断），同时保留字节数与 SHA-256。

- 请求最多 32 KiB，响应最多 1 MiB，`max_bytes` 默认 64 KiB；`timeout_sec` 同时约束连接、发送和接收。发送完请求后会半关闭写方向，并在调用返回前关闭连接。
- 适合访问端点能到达的内部 HTTP/1.x、Redis 明文请求、SMTP/FTP 横幅等。它不是持久隧道，不提供 SOCKS、监听端口、TLS 包装或交互式会话；TLS 握手后的密文不会自动解密。
- 对保持连接的 HTTP 服务，可在请求中发送 `Connection: close`。若服务在超时前未关闭但已返回部分字节，端点会保留已收到的响应并标记 `end=deadline`。
- `cancel` 可以撤回尚未执行的命令，已经发出的网络请求不会因此撤回；需要重跑时使用新的命令 ID，避免重复产生副作用。

## 经端点扫描内部 TCP 端口可达性

`operation=tcp_scan` 让已入网端点对授权内网主机的指定端口逐个做独立的 TCP connect 可达性检查。它会补足 `tcp_exchange` 单端口手工探测的效率问题，但不发送应用层数据，也不识别服务指纹或漏洞。

- `target` 必须是单个主机名或 IPv4/IPv6 字面量，不接受 `host:port`、CIDR、逗号分隔主机或 URL。`ports` 必填，例如 `22,80,443,445,3389,5985,8000-8010`；支持逗号分隔的单端口与升序闭区间，重复项合并，规范化排序后最多 256 个唯一端口。服务端、工具层与端点使用同一解析规则。
- 端点最多 32 路并发，每个端口连接最多等待 2 秒；`timeout_sec` 是整次命令总时限，默认 60 秒、最大 300 秒。成功建立 TCP 连接后立即关闭，不写业务数据。关闭、连接超时（`filtered`）和网络错误不会使整次扫描失败。
- 回执正文是 JSON，包含 `target`、`requested`、`probed`、`complete`、`dial_timeout_ms`，以及 `open`、`closed`、`filtered` 端口数组和 `errors`。`receipt.ok=true` 且 `complete=true` 只表示每个请求端口均已尝试；`open` 只表示 TCP 可达，还需后续指纹/协议/漏洞验证，不能当作主机控制证据。
- 总时限到达或命令取消时，只输出已有结论的端口，`complete=false`、`receipt.ok=false` 并给出已探测数量；未尝试或未判定的端口保持缺失，绝不算作关闭。底层连接拨号不会像 `tcp_exchange` 那样发送数据或维持会话，不是高速扫描器、SYN 半开扫描器或服务漏洞扫描器；`cancel` 通过上下文取消正在等待的连接并停止继续派发。

## 经端点请求内部 HTTP(S) 服务

`operation=http_request` 使用端点本机的网络与 TLS 栈完成一次 HTTP 请求，适合访问端点可达但操作者无法直连的内网网页、管理接口和自签名 HTTPS 设备。它仍然通过同一条出站命令队列投递，不要求端点开放入站端口。

- 请求使用独立的直连传输，不读取 `HTTP_PROXY`、`HTTPS_PROXY` 或 `NO_PROXY`。端点环境配置的代理不会改道内部目标，也不会收到请求中的凭据；服务端自身访问代理的环境变量不影响此能力。

- `url` 必填，只接受带主机名的 `http://` 或 `https://`，最长 8192 字节。`method` 可选 `GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE`、`OPTIONS`，默认 `GET`。例如：`miansha_control` 的 `action=run`、`operation=http_request`、`agent_id=<真实端点ID>`、`url=http://10.20.30.40/admin`、`method=POST`、`headers_json={"Content-Type":"application/json"}`、`data_base64=<请求体Base64>`、`timeout_sec=30`。
- 请求体仍用 `data_base64`，解码后最多 32 KiB。`headers_json` 必须是字符串到字符串的 JSON 对象，最多 32 项；禁止 CR/LF、非法头名称以及 `Content-Length`、`Transfer-Encoding`、`Connection` 等由传输层管理的头。可显式设置 `Host`。`Authorization`、`Cookie` 等请求头会交给端点发送，但不会出现在 `miansha_control` 的命令摘要或工具结果里；工具结果中的 URL 凭据部分会脱敏。命令存储仍保留实际请求参数，以支持可信重试，请按凭据同等保护服务端状态文件。
- `max_bytes` 限制响应体（默认 64 KiB，最大 1 MiB）；`timeout_sec` 约束整次请求。`receipt.content` 给出状态行、排序后的响应头和文本正文，二进制正文仅给出字节数与 SHA-256，不嵌入模型上下文。这里默认校验 TLS 证书；仅在明确知道对象使用自签名或私有 CA、且本次请求需要时设置 `insecure_tls=true`。
- 不自动跟随 `3xx` 重定向、不透明解压响应体，也不维护 Cookie 罐或登录会话。需要多步登录时，由操作者显式安排每一步及携带的 Cookie；需要读取重定向目标时，再以新的请求访问 `Location`。收到 `4xx/5xx` 只表示服务有响应，不能据此认定利用成功或端点已被控制。
- `http_request` 与 `tcp_exchange` 都是一次性网络交换，不是 SOCKS/端口转发或持久交互隧道；`http_request` 的响应不参与自动闭环对执行控制权的判定。`cancel` 不能撤回已经发出的请求，POST/PUT/PATCH/DELETE 必须由操作者避免无意的重复副作用。

## 后台运行：Windows 服务

以下命令在**管理员 PowerShell**中执行。服务默认名为 `ArtexMianSha`，以 LocalSystem 运行并自动启动。

1. 先完成一次注册。服务状态与交互式代理的当前用户状态分开保存，默认位于 `C:\ProgramData\ArtexMianSha\agent.json`：

   ```powershell
   .\miansha.exe -server http://127.0.0.1:8080 -enroll-token "<ENROLL_TOKEN>" -state "$env:ProgramData\ArtexMianSha\agent.json" -once
   ```

   `-once` 在注册后会正常轮询一批命令，然后退出。请使用服务端可达的地址；若使用 HTTPS 且是私有 CA，需要由系统证书存储信任该 CA。

2. 安装并启动服务，复用上一步的已注册状态：

   ```powershell
   .\miansha.exe -install-service -server http://127.0.0.1:8080
   ```

   可用 `-service-name "MyArtexAgent"` 自定义服务名，或 `-state "D:\secure\agent.json"` 指定服务状态文件。若安装时没有显式给出 `-state`，使用机器级默认路径，而不是当前用户的交互式状态路径。

3. 查看状态与日志：

   ```powershell
   sc.exe query ArtexMianSha
   Get-Content "$env:ProgramData\ArtexMianSha\agent.json.log" -Wait
   ```

4. 停止并卸载服务（保留已注册状态和日志）：

   ```powershell
   .\miansha.exe -uninstall-service
   ```

安装时会在服务控制管理器登记 `-service`、服务名、服务器地址、端点显示名、绝对状态路径及轮询间隔。**注册令牌不会写入服务命令行或服务元数据**，服务只读取已注册的代理令牌。安装程序将状态目录和状态文件的 DACL 收紧为仅 SYSTEM 与 Administrators 完全控制；请同时限制 `miansha.exe` 所在目录的写权限，避免低权限用户替换二进制。

服务的优雅停止最多等待 30 秒；超时后服务控制管理器可能结束进程。已经提交给操作系统的动作不会因撤销而被强行回滚，取消后的结果仍会按原命令 ID 幂等回报。重装/升级前先卸载服务，再替换二进制并重新执行 `-install-service`。

## 吊销失陷或退役端点

在「下一代 → MianSha 端点控制台」中选中端点并点击「吊销端点」，或由已认证操作员调用：

```http
DELETE /api/next/miansha/agents/{agent_id}
```

吊销会立即删除该端点的令牌哈希、待发命令、租约中的命令记录和已保存回执，并原子写入持久化快照；快照写入失败时回滚，不返回虚假的成功。旧代理令牌之后领取命令或提交回执都会收到 `401`，以服务方式运行的代理会退出；其他端点不受影响。**已经送达并在执行的进程无法被服务端撤回**，其后续回执会被拒绝。需要重新获得控制时，使用注册令牌重新注册并安装/启动服务。
