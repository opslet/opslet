# `agent` 受控端（`opslet`）说明

[English](agent.md) | 简体中文

`agent` 实现轻量级受控端 `opslet`（CMake 目标 `opslet_agent`），面向 Linux 服务器、嵌入式 MIPS/ARM 路由器及边缘节点，在低内存占用下提供远程命令执行、流式文件传输与 5 类可裁剪传输接入。

---

## 1. 运行时架构与并发模型

`opslet` 采用**单线程网络事件循环 + 有界 Worker 线程 + Wakeup 背压桥接**架构：

```text
  [传输适配器: http_srv / ws_srv / http_cli / ws_cli / mqtt]
                           │  (单线程网络事件循环)
                           ▼
               [分发路由: 鉴权 / 控制面 / 流帧]
                 ├──▶ [命令执行管理] ◀──(wakeup 唤醒队列 + 背压)── [执行 Worker 线程]
                 └──▶ [文件传输引擎] (主线程事件驱动流式读写)
```

- **主循环**：周期轮询网络事件（空闲 `50ms`，有待消费事件时 `5ms`），依次执行 wakeup 事件排空、传输定时维护、命令超时巡检与文件续传清理；若排空后仍有待发数据，追加一次零等待轮询立即冲刷发送缓冲。
- **跨线程唤醒与背压（仅 `OPSLET_ENABLE_EXEC=ON` 时初始化）**：
  - 使用 socketpair 唤醒主线程，队列容量 `128`；其中输出事件最多占用 `96` 个槽位，按计数预留 `32` 个名额给进程退出事件，防止输出打满队列导致退出事件无法入队。
  - 主线程每轮最多处理 `32` 条事件，保持同一 `stream_id` 严格 FIFO，并在消费输出前检查发送水位；对端消费缓慢时暂停出队并反压子进程管道。
- **优雅退出**：捕获 `SIGINT` / `SIGTERM` 后，依次标记关闭状态、终止全部子进程树、清理未完成临时文件、优雅断开传输连接（MQTT 主动发布离线保留消息），最后释放 TLS 资源。

---

## 2. 配置、鉴权与请求分发

- **配置加载**：
  - 优先级：`内置默认值 < 配置文件（-c/--config）< 环境变量（OPSLET_*）< 命令行参数`。
  - 配置文件自动识别 JSON 对象（首非空字节 `{`）或 `key=value`（`#` 注释），上限 `1 MiB`，仅识别唯一规范 `snake_case` 键名；布尔值（`tls_insecure` / `OPSLET_TLS_INSECURE`）执行严格校验。
  - 支持全部配置项对应的 `OPSLET_*` 环境变量，以及写入临时脚本时使用的临时目录环境变量（POSIX 读取 `TMPDIR`，默认 `/tmp`；Windows 使用系统临时目录）。
  - 未指定 `--id` / `--node-id` 时自动取 `hostname`（合法字符 `[A-Za-z0-9._:-]`，最长 127 字节），否则回退为 `opslet-node`。
- **鉴权与路由**：
  - 基于 `--token`（SK）与 `node_id`（AK）启用全协议 `HMAC-SHA256` 双向校验：HTTP 接口使用 `OPSLET-HMAC-SHA256` 请求/响应双向验签与有界 Nonce 缓存（支持 `401` `X-Opslet-Server-Ts` 时钟校偏）；WS 与 MQTT 使用 2 步二进制握手（`AUTH_INIT`/`AUTH_RESP`）+ 20 字节安全记录头 + 16 字节 MAC + 64 位防重放窗口。
  - 支持的控制操作：`sys.ping`、`sys.info`、`exec.run`、`exec.stdin`、`exec.kill`、`exec.status`、`exec.log`、`file.put.init`、`file.get.init`、`file.seg.hash`、`file.seg.ack`、`file.abort`；编译期裁剪掉的功能返回 `5001 NOT_SUPPORTED`，未知操作返回 `4004 NOT_FOUND`。
  - 流 ID（`stream_id`）从 `1001` 递增分配；受控端主动推送的事件（`sys.hello`、`exec.exit`、`file.seg.hash`、`file.seg.ack`、`file.done`、`file.abort`）使用 `ev-<seq>` 作为消息 ID。

完整 CLI 参数、配置文件键与默认值见 [../reference/cli-and-config.zh-CN.md](../reference/cli-and-config.zh-CN.md)。

---

## 3. 命令与脚本执行

受编译开关 `OPSLET_ENABLE_EXEC` 控制，实现无 PTY 的命令/脚本异步与同步执行：

- **并发与槽位**：最大同时运行任务数为 `--max-tasks`（默认 `4`，范围 `1..16`）；内部槽位池共 `32` 个，已退出任务保留 `120s` 供后续 `exec.status` / `exec.log` 查询（槽位满时淘汰最早退出任务）。
- **命令 vs 脚本**：
  - `cmd` 直接拉起子进程执行。
  - `script` 使用 CSPRNG 生成 16 位随机十六进制后缀，以 `0600` 独占创建临时文件（冲突最多重试 `8` 次；POSIX 默认 `.sh`，Windows 下 `cmd.exe` 使用 `.cmd` 并剥离首部 UTF-8 BOM、PowerShell 使用 `.ps1` 并补齐首部 UTF-8 BOM），任务结束后自动清理。
- **双通道并发读取与异步 `stdin`**：每个任务由主 Worker 读取 `stdout` 并拉起辅助线程并发读取 `stderr`（单块最大 `8192` 字节），避免管道互锁；同时配备独立 `stdin` 写线程与 `128 KiB` 有界异步队列，防止子进程阻塞标准输入时卡死主事件循环。
- **同步 vs 流式模式与输出清洗**：
  - `stream=true`（WS / 反向 HTTP / MQTT 默认）：立即响应 `running`，实时输出 `STDOUT`/`STDERR` 二进制帧，结束时先发 0 字节 `STDOUT`（带 `EOF` 标志），再发 `exec.exit` 事件。
  - `stream=false`（正向 HTTP 默认）：延迟至进程退出后一次性返回 `stdout` / `stderr`（各自上限 `64 KiB`，超限标记 `truncated: true`）。
  - 经 JSON 控制信封返回的输出（同步 `stdout`/`stderr` 与 `exec.log`）自动将嵌入 NUL（`0x00`）与非法/截断 UTF-8 字节序列替换为 `U+FFFD`，避免严格 JSON/WS UTF-8 校验失败；Windows 受控端在管道读取层对非 UTF-8 本地代码页输出按行自适应归一化为 UTF-8（Linux 保持原始字节透传）。
- **合并滑动日志缓冲**：所有任务保留最近 `64 KiB` 的合并输出日志，供 `exec.log` 或 `GET /v1/tasks/{task_id}/log` 拉取。
- **超时与强杀**：每 `200ms` 检查截止时间（默认超时 `60s`，上限 `3600s`），超时或收到 `exec.kill` 时强杀整个进程树并关闭 `stdin`。网络断连不会终止已启动任务，仅解除通道绑定，任务仍可通过 `exec.status`/`exec.log` 追踪。

---

## 4. 低内存流式文件传输

受编译开关 `OPSLET_ENABLE_FILE_XFER` 控制，正向 HTTP 传输与协议分片传输**共享** `--max-xfers` 并发配额（默认 `2`，范围 `1..8`）以及统一的挂起续传会话表（默认容量 `8`、TTL `3600s`，定期清理过期条目与 `.tmp`）：

- **安全落盘、分段校验与断点续传**：
  - 上传文件均写入目标同目录 `0600` 独占临时文件（`.<basename>.opslet.<tag>.tmp`），按逻辑校验段独立计算并核对 SHA-256；每段校验通过且 `fflush` 后推进确认偏移，断连或中断时将 `.tmp` 截断回退并挂起保留以供 `resume_id` 续传。
  - 全部校验完成且终态大小与源端 `mtime_ms` 一致后，执行可选 `chmod`（关闭命令执行时权限上限收紧为 `0777`）并原子发布（`overwrite=false` 时在 Linux 上优先使用 `renameat2(RENAME_NOREPLACE)` 防覆盖竞态）。单次文件上传受 `--max-file-size` 上限约束（默认 `1 GiB`，`0` 表示不限制）。
- **正向 HTTP 流式通道**：
  - **统一分段上传**：通过 `POST /v1/file/upload/init` 创建或恢复会话（默认分段 `16 MiB`，范围 `1..32 MiB`）；`PUT /v1/file/upload/{upload_id}?offset=<u64>` 在请求头阶段接管流式写盘并逐段校验 SHA-256（支持 `Content-Length`、`Transfer-Encoding: chunked` 与 `Expect: 100-continue`）；`POST /v1/file/upload/{upload_id}/commit` 校验终态后原子发布；`DELETE /v1/file/upload/{upload_id}` 显式中止清理。
  - **增强 Range 下载（`GET /v1/file`）**：按 `16 KiB` 逐块读取并维持 `32 KiB` 发送水位背压；支持单段 `Range`（`206 Partial Content` / `416`）；响应附带 `X-File-Mtime` 与非阻塞预计算区间 SHA-256（写入 `X-Opslet-Content-Sha256`，单次上限 `64 MiB`，超限返回 `413` 引导分段下载）。
- **协议分片通道**：
  - 实现 `file.put.init`、`file.get.init`、`file.seg.hash`、`file.seg.ack`、`file.abort` 控制交互（不内置目录列举/删除）。
  - 协商 `chunk_size`（默认 `64 KiB`，范围 `4..64 KiB`）、逻辑校验段 `segment_size`（默认 `4 MiB`，范围 `256 KiB..32 MiB`）与滑动窗口 `window`（默认上限 `16`，范围 `1..32`），采用累积 `FILE_ACK`（每 `max(1, window / 2)` 帧或 `200ms` / 段边界 / EOF 确认）与空闲 `30s` 超时挂起。
  - 在反向 HTTP（`--console http(s)://...`）链路上，将 `file.put.init` 桥接为 `GET /v1/agent/file/{xfer_id}` Keep-Alive 分段拉取（默认 `512 KiB`），将 `file.get.init` 桥接为 `POST /v1/agent/frames` 批量上送与段哈希校验。

---

## 5. 多传输接入管理

传输管理器在同一进程内按启用参数挂载并驱动多类传输链路（最多同时活跃 1 个监听端 + 1 个控制台端 + 1 个 MQTT 端；启动部分失败时原子回滚已初始化链路），统一管理最多 `64` 个活动逻辑通道（按 `channel_id` 隔离各链路输出与断连清理），并隔离预加载服务端与客户端两套独立 TLS PEM 缓冲（单文件上限 `2 MiB`）：

| 传输类型 | 启用方式与 `caps` 标识 | 角色与职责 |
| :--- | :--- | :--- |
| 正向 HTTP 服务端 | `--listen http(s)://...`（`http_srv`，编入 `WS_SERVER` 时含 `ws_srv`） | 提供 `/v1/rpc`、`/v1/tasks/{id}/log`、`/v1/file`、`/v1/file/upload/*` 并复用同端口响应 `/v1/ws`（未编入 WS 时 `/v1/ws` 返回 `501`）；支持连接上限、超时保护与可选 CORS |
| 正向 WS 服务端 | `--listen ws(s)://...`（纯 `ws_srv`）或同端口复用 | 处理 `GET /v1/ws` 升级，最大并发 `32` 连接、`5s` 握手超时、流数据发送高水位 `512 KiB`（控制帧缓冲上限 `256 KiB`）；独立纯 WS 监听下普通 HTTP 请求返回 `426 Upgrade Required` |
| 反向 HTTP 客户端 | `--console http(s)://...`（`http_cli`） | 由 4 条子连接协作主动出站轮询控制台并完成异步指令、帧上送与文件拉取 |
| 反向 WS 客户端 | `--console ws(s)://...`（`ws_cli`） | 携带 `X-Node-Id` 主动长连控制台，执行 2 步握手、安全记录封装与断线重连 |
| MQTT 客户端 | `--mqtt <url>`（`mqtt`） | 通过 MQTT Broker 承载多控制端并发控制与流式传输 |

关键运行细节：

- **反向 HTTP 四子连接机制**：`poll`（短连接，自适应退避，挂起超时 `35s`）、`reply`（短连接，队列上限 `64` 条，失败按 `1s..30s` 指数退避重试）、`frames`（HTTP/1.1 Keep-Alive `15s` 复用；命令输出缓冲上限 `512 KiB`，满 `16 KiB` / `200ms` / EOF 冲刷；文件下载按 `http_pull_chunk_size` 批量打包；最多重试 `3` 次）、`file`（HTTP/1.1 Keep-Alive `15s` 复用；按 `http_pull_chunk_size` 默认 `512 KiB` Range 分段拉取并逐段校验 SHA-256 与 `X-File-Mtime`，单段最多重试 `3` 次，队列上限 `8`）。
- **反向 WS 心跳与重连**：建连超时 `15s`，握手后发送 `sys.hello`；空闲 `25s` 发送 Ping / `10s` Pong 超时；断线重连退避 `1s..60s`（`±20%` 抖动）。
- **MQTT 并发、QoS 与防洪**：使用 MQTT 3.1.1（`client_id=opslet-<safe_prefix>-<safe_node_id>`，非 `[A-Za-z0-9_-]` 字符替换为 `-`，最长 `262` 字节；`keepalive=30s`，空闲 `20s` Ping / `10s` 超时）；控制与文件帧走 QoS 1，`STDOUT`/`STDERR` 帧走 QoS 0；`status` 保留消息配 LWT；单条连接维护 `16` 个并发控制端槽位，订阅并校验 `SUBACK` 后才发布 `online:true`；收到 `AUTH_INIT` 先验 `SK` MAC 再分配槽位，空闲槽位按 `15s pending / 60s 活跃保护窗 / 300s 空闲` 分级淘汰；收到未知 `sid` 时经双层限速（单槽 `>=1s`、全局 `4 次/1s`）签发 `AUTH_RESET`。
- **出站域名解析**：反向出站链路在未配置 `--dns` / `OPSLET_DNS` 时默认走异步主机解析并保留原始 `Host:` 头与 TLS SNI——反向 WS 与 MQTT 每次重连自动重解析，反向 HTTP 4 条子连接共享 `30s` 短 TTL 缓存且任意子连接建连失败即失效重解析；显式配置 `--dns` 时改走指定 UDP DNS 服务器。

各接口路径、请求体和 Topic 规范详见 [../reference/api.zh-CN.md](../reference/api.zh-CN.md)。
