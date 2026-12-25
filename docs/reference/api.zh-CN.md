# API、通道与错误码参考

[English](api.md) | 简体中文

本参考文档汇总 `opslet` 全部控制面操作（`op`）、正向与反向 HTTP/WebSocket 端点、MQTT Topic 契约及统一错误码表。

---

## 1. 控制面操作契约（JSON 信封 `op`）

### 1.1 系统操作（`sys.*`）

| `op` | `type` | 请求/事件 `data` | 响应 `data` |
| :--- | :---: | :--- | :--- |
| `sys.ping` | `req` -> `resp` | `{}` | `{"uptime_sec": u64, "active_tasks": u32, "active_xfers": u32}` |
| `sys.info` | `req` -> `resp` | `{}` | `node_id`, `hostname`, `os`, `arch`, `version`, `caps[]`, `limits: {max_tasks, max_xfers, chunk_size, window}`, `uptime_sec`, `active_tasks`, `active_xfers`, `cwd`, `reload_count`, `last_reload_status`, `reload_pending_confirm`, `reload_rollback_in_sec` |
| `sys.hello` | `event`（受控端上行） | `node_id`, `hostname`, `os`, `arch`, `version`, `caps[]`, `limits`, `reload_pending_confirm`, `reload_rollback_in_sec` | —（反向 WS 建连推送并复用于反向 HTTP `poll`；MQTT 模式下由控制端建连首包 `sys.info` 获取） |
| `sys.reload` | `req` -> `resp` | `{"force"?: bool, "confirm_timeout_sec"?: u32}`（默认 `force=false`、`confirm_timeout_sec=60`，范围 `0..3600`，`0` 关闭回滚） | `{"ok": true, "reloading": true, "config_path": string, "confirm_timeout_sec": u32, "forced": bool, "active_tasks": u32, "active_xfers": u32}`（配置/TLS 预检失败返回 `4000`；待确认期重入返回 `4009`；存在活跃任务或未提交上传且未传 `force=true` 返回 `4029`） |
| `sys.reload.confirm` | `req` -> `resp` | `{}` | `{"ok": true, "confirmed": bool, "reload_count": u64}`（显式确认待确认重载并取消自动回滚；无待确认重载时幂等返回 `confirmed=false`） |
| `sys.restart` | `req` -> `resp` | `{"force"?: bool}`（默认 `force=false`） | `{"ok": true, "restarting": true, "mode": "execv"\|"win_service"\|"win_spawn", "executable": string, "forced": bool, "active_tasks": u32, "active_xfers": u32}`（排空前先执行异步无 shell `--check-config` 预检与 Windows SCM 策略核验；预检失败返回 `4000`、重载待确认期返回 `4009`、存在活跃任务/未提交上传且未传 `force=true` 返回 `4029`） |

- `caps` 可能包含的值（按启用的传输位掩码与编译开关决定）：`"exec"`、`"file"`、`"http_srv"`、`"ws_srv"`、`"http_cli"`、`"ws_cli"`、`"mqtt"`。
- `limits` 中 `chunk_size` 固定汇报 `65536`，`window` 汇报受控端配置的 `xfer_max_window`（默认 `16`）。
- `sys.info` 中 `last_reload_status` 可能的值：`"none"`、`"pending_confirm"`、`"ok"`、`"rolled_back"`。

### 1.2 命令与脚本执行（`exec.*`）

| `op` | `type` | 请求/事件 `data` | 响应 `data` |
| :--- | :---: | :--- | :--- |
| `exec.run` | `req` -> `resp` | `cmd` 或 `script`（至少其一）；可选 `shell`、`cwd`、`env`（最多 128 组 `string:string`）、`stdin`、`stdin_eof`（默认 `true`）、`stream`（HTTP 服务端默认 `false`，其余默认 `true`）、`timeout_ms`（默认 `60000`，上限 `3600000`） | **流式（`stream=true`）**：`{"task_id", "stream_id", "status": "running"}`<br>**同步（`stream=false`）**：`{"task_id", "status": "exited", "exit_code", "reason", "stdout", "stderr", "truncated"}` |
| `exec.stdin` | `req` -> `resp` | `{"task_id", "data"?: string, "eof"?: bool}` | `{"ok": true}`（任务非运行态返回 `4009 CONFLICT`） |
| `exec.kill` | `req` -> `resp` | `{"task_id"}` | `{"ok": true, "status": "killed"}` |
| `exec.status` | `req` -> `resp` | `{"task_id"}` | `{"task_id", "stream_id", "status": "running"\|"exited", "exit_code": int\|null, "reason", "log_size": u64}` |
| `exec.log` | `req` -> `resp` | `{"task_id", "offset"?: u64, "limit"?: u32}`（默认 `limit=32768`，上限 `65536`） | `{"task_id", "offset", "next_offset", "eof": bool, "status", "exit_code": int\|null, "data": string}` |
| `exec.exit` | `event`（受控端上行） | `{"task_id", "stream_id", "exit_code", "reason", "duration_ms"}` | —（仅流式任务退出时发送，位于 `STDOUT` EOF 帧之后） |

- `reason` 取值：`"ok"`、`"timeout"`、`"killed"`、`"error"`（运行中为 `""`）。
- 同步模式 `stdout`/`stderr` 各上限 `64 KiB`；合并滚动日志缓冲上限 `64 KiB`；退出任务保留 `120s`。

### 1.3 文件传输（`file.*`）

受控端仅内置以下文件传输控制操作与事件（无 `file.stat` / `file.ls` / `file.rm`）：

| `op` | `type` | 请求/事件 `data` | 响应 `data` |
| :--- | :---: | :--- | :--- |
| `file.put.init` | `req` -> `resp` | `path`（必填）；可选 `size`、`mtime_ms`、`mode`、`chunk_size`、`segment_size`、`window`、`overwrite`（默认 `true`）、`resume_id` | `{"xfer_id", "resume_id", "stream_id", "offset", "chunk_size", "segment_size", "window", "ack_interval"}` |
| `file.get.init` | `req` -> `resp` | `path`（必填，需为常规文件）；可选 `offset`（u64，续传起始偏移）、`expected_size`（u64，续传时必填）、`expected_mtime_ms`（u64）、`chunk_size`、`segment_size`、`window` | `{"xfer_id", "stream_id", "size", "mtime_ms", "mode", "offset", "chunk_size", "segment_size", "window", "ack_interval"}` |
| `file.seg.hash` | `event`（发送方 -> 接收方） | `{"xfer_id", "stream_id", "seg_idx", "offset", "len", "sha256", "eof"}` | —（逻辑校验段末发出，供对端核对段 SHA-256 并推进检查点） |
| `file.seg.ack` | `event`（接收方 -> 发送方） | `{"xfer_id", "stream_id", "seg_idx", "confirmed_offset"}` | —（段校验落盘成功后回发，确认检查点推进） |
| `file.abort` | `req` 或 `event` | `{"xfer_id"?: string, "stream_id"?: u32, "resume_id"?: string, "code"?: int, "reason"?: string}` | 收到 `type="req"` 时返回 `{"ok": true}`（未找到对应会话时返回 `4004 NOT_FOUND`）；`type="event"` 无响应 |
| `file.done` | `event`（受控端上行） | `{"xfer_id", "stream_id", "size", "mtime_ms"?: u64}` | —（全部分段校验通过并原子落盘/发完后推送） |

- `file.put.init` 参数约束：`size` 与 `mtime_ms`（u64）用于源端变更核对；`mode` 取值 `1..4095`（`OPSLET_ENABLE_EXEC=OFF` 时上限收紧为 `0777` 即 `511`，`0` 视为未设置）。

---

## 2. 正向服务端端点（`--listen http(s)://` 与 `ws(s)://`）

| 方法与路径 | 鉴权方式 | 请求 / 响应说明 |
| :--- | :--- | :--- |
| `POST /v1/rpc` | `OPSLET-HMAC-SHA256` 双向签名 | 请求体为 `type="req"` JSON 控制信封；响应 `200 application/json` 为 `type="resp"` 信封（通道表满 `503`，未授权 `401`） |
| `GET /v1/tasks/{task_id}/log` | `OPSLET-HMAC-SHA256` 双向签名 | 查询参数：`offset`（默认 `0`）、`limit`（默认 `32768`，最大 `65536`）；响应 `200` / `404` JSON `exec.log` 信封（禁用 exec 返回 `501`） |
| `POST /v1/file/upload/init` | `OPSLET-HMAC-SHA256` 双向签名 | 初始化或恢复分段上传会话，成功 `200` 返回 `{"v":1,"upload_id","resume_id","offset","segment_size"}` |
| `PUT /v1/file/upload/{upload_id}` | `OPSLET-HMAC-SHA256` 双向签名 | 查询参数 `offset` 流式上传单个分段并校验段哈希；成功 `200` 返回 `{"v":1,"offset":u64}` |
| `POST /v1/file/upload/{upload_id}/commit` | `OPSLET-HMAC-SHA256` 双向签名 | 提交分段上传会话并原子落盘。JSON 请求体：`size`（必填）、可选 `mtime_ms`（核对源端未变更）。成功 `200`：`{"v":1,"size":u64}` |
| `DELETE /v1/file/upload/{upload_id}` | `OPSLET-HMAC-SHA256` 双向签名 | 显式中止分段上传会话并清理 `.tmp` 临时文件。成功 `200`：`{"v":1,"ok":true}` |
| `GET /v1/file` | `OPSLET-HMAC-SHA256` 双向签名 | 按查询参数 `path` 下载文件，支持单段 `Range`，附带修改时间与分段哈希头 |
| `GET /v1/ws` | Binary 2 步握手 + 外层安全记录层 | 升级为 WebSocket（仅接受 Binary 帧）；纯 WS 监听下非升级请求返回 `426 Upgrade Required` |
| `OPTIONS *` | 无需鉴权 | 当 `OPSLET_ENABLE_CORS=ON` 且 `cors_origin` 非空时返回 `204` 预检响应 |

端点详细约束：
- **`POST /v1/file/upload/init`**：JSON 请求体为 `path`（必填），可选 `size`、`mtime_ms`、`mode`（十进制 `<=4095`，`OPSLET_ENABLE_EXEC=OFF` 时 `<=511`）、`overwrite`（默认 `true`）、`segment_size`（默认 `16 MiB`，范围 `1..32 MiB`）、`resume_id`。
- **`PUT /v1/file/upload/{upload_id}`**：`offset` 必填且须等于服务端当前 `confirmed_offset`（否则返回 `409` 并附带服务端 `offset`）；须带 `Content-Length` 或 `Transfer-Encoding: chunked`（否则 `411`），支持 `Expect: 100-continue`；以 `X-Opslet-Content-Sha256` 校验段哈希，失败回滚截断并返回 `422`。
- **`GET /v1/file`**：支持单段 `Range: bytes=start-end / start- / -suffix`（返回 `206` 或 `416`，附带 `Content-Range`）；所有 `200`/`206` 响应均附带 `X-File-Mtime` 与非阻塞预计算的分段 SHA-256（写入 `X-Opslet-Content-Sha256`，单次请求硬上限 `64 MiB`，超限返回 `413` 提示改用 `Range` 分段下载）。
- **`GET /v1/ws`**：启用 `ws_srv` 时可用（`--listen http(s)://` 默认同端口复用，`--listen ws(s)://` 独立监听）；5s 内须完成 `AUTH_INIT`/`AUTH_RESP` 握手（否则 `4401` 关闭），控制信封与 16B 流帧均封装在 20B 安全记录头 + 16B MAC 中。
- **`OPTIONS *`**：允许方法 `GET, POST, PUT, DELETE, OPTIONS`，放行 `Authorization, Content-Type, Range, X-Opslet-Ts, X-Opslet-Nonce, X-Opslet-Content-Sha256` 请求头，并暴露 `Content-Range, X-File-Mtime, X-Opslet-Ts, X-Opslet-Nonce, X-Opslet-Content-Sha256, X-Opslet-Sig, X-Opslet-Server-Ts` 响应头。

---

## 3. 反向控制台端点（`--console http(s)://` 与 `ws(s)://`）

受控端与控制台 SDK 适配器（Python `create_asgi_app` / Node.js `attachToServer`）默认前缀均为 `/v1/agent`。受控端所有反向 HTTP 请求均携带 `X-Node-Id: <node_id>` 与 `OPSLET-HMAC-SHA256` 双向签名头，并校验控制台返回响应签名。

### 3.1 反向 HTTP 端点（`--console http(s)://`）

| 方法与路径 | 方向与契约 |
| :--- | :--- |
| `POST /v1/agent/poll` | 受控端上行：`{"node": <hello_data>, "active_tasks": u32, "active_xfers": u32}`<br>控制台响应 `200`：`{"interval_ms"?: u32, "messages": [<req/event 信封>, ...]}` |
| `POST /v1/agent/reply` | 受控端上行：`{"node_id": "...", "messages": [<resp/event 信封>, ...]}`（单批最多 64 条）<br>控制台响应 `200`：`{"ok": true}` |
| `POST /v1/agent/frames` | 受控端上行：`Content-Type: application/octet-stream`，包含连续拼接的 16B+payload 二进制流帧<br>控制台响应 `200`：`{"ok": true}` |
| `GET /v1/agent/file/{xfer_id}` | 受控端在收到 `file.put.init` 后通过 `Range: bytes=S-E` 分段拉取控制台暂存文件 |

反向流式与文件端点补充约束：
- **`POST /v1/agent/frames`**：启用 HTTP/1.1 Keep-Alive `15s` 连接复用；命令输出帧使用 `512 KiB` 缓冲上限并按 `16 KiB` / `200ms` / `EOF` 冲刷，文件 GET 帧按 `http_pull_chunk_size`（默认 `512 KiB`）批量打包；SDK 适配器默认请求体上限 `8 MiB`。
- **`GET /v1/agent/file/{xfer_id}`**：按 `http_pull_chunk_size`（默认 `512 KiB`，可配 `64 KiB..1 MiB`）通过 Keep-Alive 连接分段拉取；SDK 适配器强制按 `node_id` 校验归属（跨节点返回 `403`）、附带 `X-File-Mtime` 并按段通过 `X-Opslet-Content-Sha256` 校验 SHA-256。

### 3.2 反向 WebSocket 端点（`--console ws(s)://`）

- 路径：`GET /v1/agent/ws`（受控端连向 `--console` 指定的完整 WS URL）。
- 鉴权：升级握手后 5s 内由受控端主动发送二进制 `AUTH_INIT`（携带 `node_id`），控制台经 `secret_provider` 查表校验并返回 `AUTH_RESP`，随后首条 `seq >= 1` 业务数据帧完成会话提升并注册上线；未通过或超时以 `4401` 关闭。
- 建连后受控端首先发送 `sys.hello` 事件（若与已认证 `node_id` 不一致返回 `4003 FORBIDDEN` 并以 `4403` 关闭连接）。

---

## 4. MQTT Topic 契约（`--mqtt`）

设 `<pfx>` 为 `--mqtt-prefix`（默认 `"opslet"`），`<id>` 为 `node_id`，`<ctrl_id>` 为控制端实例标识：

- **`<ctrl_id>` 规范**：长度 `1..64` 字节，字符集 `[A-Za-z0-9._-]`（单层 Topic 安全字符，不含 `/`、`+`、`#`、`:`、空白或控制字符）。控制端未显式配置时默认生成 `c-` + `24` 位小写十六进制（如 `c-4f8a9c01e2b37d6510aa98ef`）。同一 Broker + `<pfx>` 下并发运行的多个控制端必须使用不同的 `<ctrl_id>`。
- **`<pfx>` 规范**：长度 `1..127` 字节可见 ASCII（`0x21..0x7E`），禁止首尾 `/`、连续 `//` 以及 MQTT 通配符 `+`、`#`（允许内部单个 `/`）。
- **`<id>` 规范**：长度 `1..127` 字节，字符集 `[A-Za-z0-9._:-]`。
- **受控端并发槽位**：单条 Broker 连接上最多维护 `16` 个并发控制端会话槽位，每槽位拥有独立传输通道与独立 `HMAC-SHA256` 安全会话状态。
- **握手方向**：控制端主动发起 `AUTH_INIT`（载荷携带目标 `node_id`）→ 受控端回 `AUTH_RESP`（暂存 `pending`）→ 控制端发送首条 `sys.info`（`DATA_CTRL`，`seq = 1`）完成转正并获取节点元数据。
- **自愈机制**：受控端重启或槽位回收后收到未知 `sid` 的合法记录，会限速回发以 `SK` 签名的 `AUTH_RESET`（`flags = 0x03, sid = sid_old, seq = 0, payload = 16B 随机`）；控制端验签后清理旧挂起调用并自动重握手，无需重新发现。

| Topic | 发布方 | 订阅方 | QoS | Retain | 载荷格式 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `<pfx>/<id>/status` | 受控端 | 控制台 | `1` | `true` | 上线：`{"node_id":"<id>","online":true,"ts":<wall_ms>}`<br>LWT/优雅下线：`{"node_id":"<id>","online":false}` |
| `<pfx>/<id>/c/<ctrl_id>/ctrl/down` | 控制端 | 受控端 | `1` | `false` | 外层安全记录（`AUTH_INIT`（首包，`sid = 0, seq = 0`）/ `DATA_CTRL` 包裹单条 JSON 信封） |
| `<pfx>/<id>/c/<ctrl_id>/ctrl/up` | 受控端 | 控制端 | `1` | `false` | 外层安全记录（`AUTH_RESP` / `AUTH_RESET` / `DATA_CTRL` 包裹单条 JSON 信封；控制端建连后首条业务请求为 `sys.info`） |
| `<pfx>/<id>/c/<ctrl_id>/stream/down` | 控制端 | 受控端 | `1` | `false` | 外层安全记录（`DATA_FRAME` 包裹 16B+payload 流帧） |
| `<pfx>/<id>/c/<ctrl_id>/stream/up` | 受控端 | 控制端 | 文件帧 `1`<br>输出帧 `0` | `false` | 外层安全记录（`DATA_FRAME` 包裹 16B+payload 流帧） |

### 4.1 订阅与确认规则

所有 `SUBSCRIBE` 均以 `QoS 1` 发起，并须校验 `SUBACK` 返回码不含 `0x80` 拒绝码：

- **受控端（`agent`）**：
  1. `<pfx>/<id>/c/+/ctrl/down`
  2. `<pfx>/<id>/c/+/stream/down`
  - 时序约束：受控端必须在 `CONNACK(0)` 且两条下行通配符订阅均收到合法 `SUBACK` 后，才发布 `online: true` 的保留 `status` 消息；若 `SUBACK` 含 `0x80` 立即主动关闭连接并进入退避重连。
- **多节点桥接端（`MqttBridge`）**：
  1. `<pfx>/+/status`
  2. `<pfx>/+/c/<ctrl_id>/ctrl/up`
  3. `<pfx>/+/c/<ctrl_id>/stream/up`
- **单节点直连端（`opsctl` / `web-console`）**：
  1. `<pfx>/<id>/c/<ctrl_id>/ctrl/up`
  2. `<pfx>/<id>/c/<ctrl_id>/stream/up`
  - 不订阅 `<pfx>/+/status`，避免海量节点广播唤醒终端。

### 4.2 `status` 探活与非权威语义

`status` 消息不带动态 MAC，控制端将其视为**非权威触发信号**：

- 收到 `online: true`：本地无活跃已认证会话时启动 `AUTH_INIT`→`AUTH_RESP`→`sys.info`；已有活跃会话时绝不重置会话，仅触发限速（间隔 `>= 3s`）签名 `sys.ping` 探活。若受控端确实重启，它会回发签名 `AUTH_RESET` 触发无感重握手。
- 收到 `online: false`：对已注册节点触发同限速签名 `sys.ping` 探活（超时 `5s`）；仅当探活失败且期间 `activeSid` 未变化时，才将节点置为离线。

---

## 5. 统一错误码表

### 5.1 控制面错误码（`opslet_err_code_t` / `ErrorCode`）

| 错误码 | 符号名 | 常见 HTTP 映射 | 说明 |
| :---: | :--- | :---: | :--- |
| `0` | `OK` | `200` | 成功（无错误） |
| `4000` | `BAD_REQUEST` | `400` | 请求格式错误、参数缺失/非法或协议校验失败 |
| `4001` | `UNAUTHORIZED` | `401` | 缺少或无效的鉴权令牌 |
| `4003` | `FORBIDDEN` | `403` | 权限拒绝（如路径逃逸 `--root-dir`、跨节点拉取暂存文件、WS 节点身份不匹配） |
| `4004` | `NOT_FOUND` | `404` | 未知 `op`、未知路由、任务或文件不存在 |
| `4008` | `TIMEOUT` | `408` | RPC、命令执行或传输等待超时 |
| `4009` | `CONFLICT` | `409` | 状态冲突（如 `overwrite=false` 目标文件已存在、向已退出任务写 stdin） |
| `4029` | `BUSY` | `429` / `503` | 达到并发限额（`max_tasks`、`max_xfers`、通道表满或反向 HTTP 队列满） |
| `4220` | `CHECKSUM_MISMATCH` | `422` | 文件 SHA-256 哈希或字节长度校验不匹配 |
| `5000` | `INTERNAL_ERROR` | `500` | 内部 IO、进程创建、内存分配等未预期错误 |
| `5001` | `NOT_SUPPORTED` | `501` | 功能在编译期被裁剪（如未启用 `EXEC` 或 `FILE_XFER`）或当前模式不支持 |

### 5.2 控制台适配器 WebSocket 关闭码

| 关闭码 | 触发场景 |
| :---: | :--- |
| `4401` | 鉴权失败、握手超时（5s）或安全记录校验失败 |
| `4403` | 节点身份校验冲突（`FORBIDDEN`） |
| `4404` | WebSocket 路径不匹配 |
| `1002` | 其他协议错误（`OpsletError`） |
| `1009` | 单条 WebSocket 消息超过体积上限（默认 `2 MiB`） |
