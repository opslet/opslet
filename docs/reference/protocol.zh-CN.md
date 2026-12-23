# 线协议规范

[English](protocol.md) | 简体中文

`opslet` 在全部传输链路上统一使用**控制面 JSON 信封 + 数据面 16 字节大端二进制流帧**双平面协议（协议版本 `v = 1`）。

---

## 1. 载荷类型判别与安全层封装

全协议强制启用 AK/SK（`HMAC-SHA256`）安全校验：
- **HTTP 传输**：所有请求与响应（除 CORS `OPTIONS *`）均执行 `OPSLET-HMAC-SHA256` 双向签名（请求头 `Authorization` / `X-Opslet-Ts` / `X-Opslet-Nonce` / `X-Opslet-Content-Sha256`，反向 HTTP 另带 `X-Node-Id`；响应头 `X-Opslet-Sig` / `X-Opslet-Ts` / `X-Opslet-Nonce` / `X-Opslet-Content-Sha256`，时钟超窗 `401` 附带 `X-Opslet-Server-Ts`）。
- **WebSocket 与 MQTT 传输**：所有控制信封与 16B 流帧外层统一包裹 36 字节开销的二进制安全记录层（见第 6 节），通过记录头 `flags` 区分 `DATA_CTRL (0x04)` 与 `DATA_FRAME (0x05)`，WS 仅接受 Binary 帧。

解开安全记录层后，当需要区分一条载荷属于控制面还是数据面时，按首字节判别：

- **二进制流帧**：`len > 0 && buf[0] == 0x4F`（ASCII `'O'`）。
- **JSON 控制信封**：跳过前导 ASCII 空白（` `、`\t`、`\n`、`\r`）后首字节为 `{`（`0x7B`）。

---

## 2. JSON 控制信封

### 2.1 字段定义与约束

| 字段 | 类型 | 必填 | 约束说明 |
| :--- | :--- | :---: | :--- |
| `v` | `int` | 是 | 协议版本号，必须等于 `1`（`OPSLET_PROTO_VER`） |
| `id` | `string` | 是 | 消息唯一标识，长度 `1..63` 字节，仅允许可见 ASCII（`0x21..0x7E`） |
| `type` | `string` | 是 | 固定枚举：`"req"`（请求）、`"resp"`（响应）、`"event"`（单向事件） |
| `op` | `string` | 是 | 操作名，长度 `3..31` 字节，仅允许 `[A-Za-z0-9._-]`，必须包含至少一个 `.`，不得以 `.` 开头/结尾或含连续 `..` |
| `ts` | `int64` | 否 | Unix 毫秒时间戳（C 端构造时传入 `<= 0` 则省略） |
| `data` | `object` | 否 | 业务负载 JSON 对象；构造请求/成功响应/事件时缺省为 `{}` |
| `err` | `object` | 否 | 错误对象 `{"code": <int > 0>, "msg": <string>}`，**仅允许出现在 `type == "resp"` 中**；C 端 `msg` 上限 `127` 字节（UTF-8 安全截断） |

解析限制：
- 严格遵守 RFC 8259，拒绝嵌入 NUL / `\u0000`、未配对 UTF-16 代理项、尾随多余字节、非整数小数或指数形式的整数字段，以及超过 `30` 层的 JSON 嵌套（`OPSLET_JSON_MAX_DEPTH`）。
- 响应信封中 `data` 与 `err` 互斥：成功响应携带 `data`，错误响应携带 `err`。

### 2.2 信封示例

```json
// 请求 (req)
{"v":1,"id":"cli-1","type":"req","op":"sys.ping","ts":1730000000000,"data":{}}

// 成功响应 (resp)
{"v":1,"id":"cli-1","type":"resp","op":"sys.ping","ts":1730000000005,"data":{"uptime_sec":42,"active_tasks":0,"active_xfers":0}}

// 错误响应 (resp)
{"v":1,"id":"cli-2","type":"resp","op":"exec.kill","err":{"code":4004,"msg":"task not found"}}

// 异步事件 (event)
{"v":1,"id":"ev-1","type":"event","op":"exec.exit","data":{"task_id":"t-1001","stream_id":1001,"exit_code":0,"reason":"ok","duration_ms":120}}
```

---

## 3. 16 字节二进制流帧

所有多字节整型均为**网络字节序（大端，Big-Endian）**。单帧总长度 = `16 + len` 字节。

### 3.1 帧头字节布局

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| magic (0x4F)  | ver(4)|flags(4)|     kind      |   reserved    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         stream_id (u32 BE)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            seq (u32 BE)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            len (u32 BE)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     payload (len bytes, 0..65536)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| 偏移 | 长度 | 字段 | 约束说明 |
| :--- | :---: | :--- | :--- |
| `0` | 1 B | `magic` | 固定 `0x4F`（`OPSLET_FRAME_MAGIC`） |
| `1` | 1 B | `(ver << 4) \| flags` | 高 4 位 `ver` 必须为 `1`；低 4 位为标志位掩码（允许位 `0x07`，未知位拒绝） |
| `2` | 1 B | `kind` | 流帧类型（`0x01..0x05`） |
| `3` | 1 B | `reserved` | 编码填 `0x00`，解码忽略 |
| `4..7` | 4 B | `stream_id` | 无符号 32 位流标识，必须 `!= 0`（受控端自 `1001` 起递增分配） |
| `8..11` | 4 B | `seq` | 无符号 32 位分片序号（从 `0` 开始递增） |
| `12..15` | 4 B | `len` | 载荷字节数，范围 `0..65536`（`OPSLET_MAX_FRAME_PAYLOAD = 64 KiB`）；当 `kind == FILE_ACK` 时**必须为 `0`** |
| `16..` | `len` B | `payload` | 原始二进制数据（`len == 0` 时无载荷） |

### 3.2 `flags` 位定义

| 常量 | 掩码 | 含义 |
| :--- | :---: | :--- |
| `OPSLET_FLAG_EOF` | `0x01` | 流结束标志（命令输出结束、stdin 关闭、文件末块或空文件 0 字节结束帧） |
| `OPSLET_FLAG_ACK` | `0x02` | 分片确认标志（常配合 `FILE_ACK` 使用） |
| `OPSLET_FLAG_ERR` | `0x04` | 流错误/中止标志（如分片乱序或校验失败） |

### 3.3 `kind` 枚举定义

| 常量 | 值 | 方向与用途 |
| :--- | :---: | :--- |
| `OPSLET_KIND_STDOUT` | `0x01` | 受控端 -> 控制端，命令标准输出流（结束时发 0 字节 + `EOF`） |
| `OPSLET_KIND_STDERR` | `0x02` | 受控端 -> 控制端，命令标准错误流 |
| `OPSLET_KIND_STDIN` | `0x03` | 控制端 -> 受控端，二进制标准输入流（支持 `EOF` 关闭管道） |
| `OPSLET_KIND_FILE_CHUNK` | `0x04` | 双向，文件分片数据块 |
| `OPSLET_KIND_FILE_ACK` | `0x05` | 双向，文件分片窗口确认帧（`len` 必须为 `0`） |

---

## 4. 文件分片滑动窗口流控、逻辑段校验与断点续传

在 WebSocket、MQTT 及反向流式文件传输中，数据面通过 `FILE_CHUNK` + 累积 `FILE_ACK` 实现低内存背压流控，并通过控制面 `file.seg.hash` / `file.seg.ack` 实现逻辑校验段完整性校验与段检查点断点续传：

1. **协商参数**：控制面 `file.put.init` / `file.get.init` 协商 `chunk_size`（默认 `65536`，受控端钳位至 `[4096, 65536]`）、`segment_size`（默认 `4 MiB`，钳位至 `[256 KiB, 32 MiB]` 并按 `chunk_size` 对齐）、`window`（默认 `xfer_max_window`，受控端默认上限 `16`，可配置 `1..32`）与 `ack_interval`（`max(1, window / 2)`）。
2. **发送窗口与在途段限制**：发送方维护 `next_seq` 与 `last_acked_seq`，在途分片数不超过 `window` 且未确认逻辑段数不超过 `2`（且底层写缓冲未达水位）时继续发送下一分片；空文件发送 1 个 `seq=0, len=0, flags=EOF` 帧并附带空段 `file.seg.hash`。
3. **累积 ACK 与逻辑段校验**：
   - 接收方要求 `seq` 严格连续递增，不在每帧后回发 `FILE_ACK`，而是在累计接收达到 `ack_interval` 帧、延迟达 `200ms`、到达段边界或收到 `EOF` 时合并发送一次累积 `FILE_ACK(last_seq)`。
   - 发送方每发完一个逻辑段（或到达 `EOF`）即发送 `file.seg.hash` 事件（含 `seg_idx`、`offset`、`len`、`sha256`、`eof`）；接收方落盘并校验该段 SHA-256 通过且 `fflush` 后，推进 `confirmed_offset` 并回复 `file.seg.ack`。
   - 全部逻辑段校验通过且终态大小一致（发送端同步核对源端起止 `size` / `mtime_ms`）后，执行权限设置与原子重命名，回复 `FILE_ACK`（`flags = ACK | EOF`）并发送 `file.done` 控制事件。
4. **断线挂起与段检查点续传**：
   - 上传过程若发生断连、超时（默认空闲 `30000ms`）或分片乱序，受控端将 `.tmp` 文件截断回退到最近的 `confirmed_offset` 并挂起保留在续传会话表（默认 TTL `3600s`、上限 `8` 条），由客户端携带 `resume_id` 重新发起 `file.put.init` 从已确认检查点接续；下载过程由客户端携带 `offset`、`expected_size`、`expected_mtime_ms` 重新发起 `file.get.init` 续传。
   - 若校验失败且不可恢复，或收到显式 `file.abort`，则删除 `.tmp` 文件并清理会话。

---

## 5. C 语言编解码返回码（`opslet_proto_rc_t`）

| 枚举常量 | 值 | 说明 |
| :--- | :---: | :--- |
| `OPSLET_OK` | `0` | 成功 |
| `OPSLET_E_INVAL` | `-1` | 参数非法（空指针、非法 `stream_id == 0`、`FILE_ACK` 载荷非零等） |
| `OPSLET_E_TRUNCATED` | `-2` | 缓冲区长度不足（帧头或载荷截断） |
| `OPSLET_E_OVERFLOW` | `-3` | 载荷超过 `65536` 字节或目标输出缓冲不足 |
| `OPSLET_E_MAGIC` | `-4` | 帧魔数非 `0x4F` |
| `OPSLET_E_VERSION` | `-5` | 协议版本号非 `1` |
| `OPSLET_E_KIND` | `-6` | 未知 `kind` 值 |
| `OPSLET_E_FLAGS` | `-7` | 包含未知标志位（`flags & ~0x07 != 0`） |
| `OPSLET_E_JSON` | `-8` | JSON 语法或信封字段校验失败 |
| `OPSLET_E_NOMEM` | `-9` | 内存分配失败 |
| `OPSLET_E_NOT_FOUND` | `-10` | JSON 字段不存在或为 `null` |

---

## 6. 应用层安全协议（AK/SK `HMAC-SHA256`）

### 6.1 HTTP 请求 / 响应双向签名

- **请求规范串**：`opslet-http-req-v1\n<METHOD>\n<path>\n<raw_query>\n<node_id>\n<req_ts>\n<req_nonce>\n<content_sha256>`
  - 正向直连时 `<node_id>` 为空串；反向 HTTP 为 `X-Node-Id` 值。
  - 请求头：`Authorization: OPSLET-HMAC-SHA256 <64-lower-hex>`、`X-Opslet-Ts`、`X-Opslet-Nonce`（32 位小写十六进制）、`X-Opslet-Content-Sha256`（64 位小写十六进制）。
- **响应规范串**：`opslet-http-resp-v1\n<status>\n<METHOD>\n<path>\n<raw_query>\n<node_id>\n<req_nonce>\n<resp_ts>\n<resp_nonce>\n<content_sha256>`
  - 响应头：`X-Opslet-Sig: OPSLET-HMAC-SHA256 <64-lower-hex>`、`X-Opslet-Ts`、`X-Opslet-Nonce`、`X-Opslet-Content-Sha256`；时钟超窗 `401` 额外携带 `X-Opslet-Server-Ts`（须等于已签名的 `X-Opslet-Ts`）。
- **服务端校验顺序**：(1) 请求头格式与密钥查表（失败返回无签名 `401`）→ (2) `HMAC-SHA256` 签名校验（失败返回无签名 `401`）→ (3) `±300s` 时间窗校验（失败返回带签名 `401` + `X-Opslet-Server-Ts`）→ (4) 有界 Nonce 防重放缓存（容量 `2048`、TTL `>= 600s`；按 `scope` 维度维护淘汰水位线，缓存满淘汰时优先淘汰同 `scope` 最旧条目并抬高该 `scope` 的 `min_req_ts_ms` 水位线且不超过当前壁钟时间，防止跨 `scope` 驱逐与旧请求重放，失败返回带签名 `401`）→ (5) 请求体 SHA-256 校验。

### 6.2 WS / MQTT 外层二进制安全记录层

记录结构：`20B Header (BE) || payload || 16B truncated HMAC-SHA256`（总开销 `36B`）：

- `0..1`：`magic` 固定 `"OS"`（`0x4F 0x53`）
- `2`：`ver_alg` 为 `0x11`（v1 + HMAC-SHA256-128 明文模式）或 `0x12`（启用 `--encrypt` 时的 v1 + RFC 8439 `ChaCha20-Poly1305` AEAD 加密模式）
- `3`：`flags`（高 5 位必须为 `0`，低 3 位为记录类型：`0x01 AUTH_INIT`、`0x02 AUTH_RESP`、`0x03 AUTH_RESET`、`0x04 DATA_CTRL`、`0x05 DATA_FRAME`、`0x06 STATUS` 用于加密 MQTT `status`/LWT）
- `4..11`：`sid`（u64 BE，握手后由 HKDF 派生，若为 `0` 置 `1`）
- `12..19`：`seq`（u64 BE，业务帧自 `1` 严格递增，接收端维护 64 位滑动防重放窗口，**先验 MAC 再推进窗口**）
- MAC 输入：`u16be(len(AAD)) || AAD || hdr_20B || payload`
  - 正向 WS AAD：`ws-dir:c2a` / `ws-dir:a2c`，`channel_id = ws-dir`
  - 反向 WS AAD：`ws-rev:c2a:<node_id>` / `ws-rev:a2c:<node_id>`，`channel_id = ws-rev:<node_id>`
  - MQTT `channel_id`：`mqtt:<prefix>/<node_id>/c/<ctrl_id>`
  - MQTT 记录层 AAD（按实际 Topic 方向精确绑定）：
    - 下行控制：`mqtt:c2a:<prefix>/<node_id>/c/<ctrl_id>/ctrl/down`
    - 上行控制：`mqtt:a2c:<prefix>/<node_id>/c/<ctrl_id>/ctrl/up`
    - 下行数据流：`mqtt:c2a:<prefix>/<node_id>/c/<ctrl_id>/stream/down`
    - 上行数据流：`mqtt:a2c:<prefix>/<node_id>/c/<ctrl_id>/stream/up`
- 2 步握手（`AUTH_INIT` / `AUTH_RESP`）使用 `SK` 鉴权并经 `HKDF-SHA256(salt=nonce_init||nonce_resp, ikm=SK, info="opslet-sec-v1|"||channel_id)` 派生 `sid (8B) || K_c2a (32B) || K_a2c (32B)`；响应端采用 4 槽 `pending` 池（15s TTL），仅在收到合法 MAC 且 `seq >= 1` 业务帧时将其晋升为 `active`；晋升时若原 `active` 会话存在，则将其迁入 `prev` 宽限槽（15s TTL）以继续承接在途旧会话帧，实现无中断切换。
  - 握手方向：正向 WS 与 MQTT 均由控制端主动发起 `AUTH_INIT`（MQTT 载荷内必须携带非空目标 `node_id`，受控端核对载荷、Topic 与本机 `node_id` 三者一致）；反向 WS 由受控端主动发起 `AUTH_INIT`。
  - MQTT 自愈：受控端在槽位丢失或 `unwrap_data` 返回 `UNKNOWN_SID` 时，经限速后使用 `SK` 与上行控制 AAD 构造 `AUTH_RESET`（`flags = 0x03, sid = sid_old, seq = 0, payload = 16B 随机`）；控制端校验 `flags/seq/sid/payload_len/SK MAC` 通过后清理旧会话挂起调用并重新握手。

### 6.3 可选端到端载荷加密（`encrypt = true`）

默认关闭（`ver_alg = 0x11` / `OPSLET-HMAC-SHA256`）。通信双方同时启用时生效（严格模式匹配，不自动降级）：

- **WS / MQTT 数据帧（`ver_alg = 0x12`）**：握手与复位帧（`AUTH_INIT`/`AUTH_RESP`/`AUTH_RESET`）携带 `ver_alg = 0x12` 并继续使用 `SK` 的 `HMAC-SHA256-128` 鉴权；会话密钥域标签切换为 `opslet-sec-v1-aead|<channel_id>`；`DATA_CTRL`（`0x04`）与 `DATA_FRAME`（`0x05`）以 RFC 8439 `ChaCha20-Poly1305` 替代 16B HMAC（零额外字节开销），`nonce = 0x00000000 || be64(seq)`，`AAD = u16be(len(ctx_aad)) || ctx_aad || hdr_20B`。
- **MQTT `status` 与 LWT（`ver_alg = 0x12, flags = 0x06`）**：20B 头（`"OS"`, `0x12`, `0x06`, 16B 随机 `status_salt`）+ 密文 + 16B Poly1305 Tag（有效总长 `37..1024B`）；密钥与 Nonce 由 `HKDF-SHA256(salt=status_salt, ikm=SK, info="opslet-mqtt-status-v1-aead|" || full_status_topic, 44B)` 派生，`AAD = u16be(len("mqtt:status:" || topic)) || "mqtt:status:" || topic || hdr_20B`。
- **HTTP（`OPSLET-HMAC-SHA256-ENC`）**：请求/响应规范串首行切换为 `opslet-http-req-enc-v1` / `opslet-http-resp-enc-v1`；`X-Opslet-Content-Sha256` 对线上密文计算；非空 Body 使用 `Content-Type: application/octet-stream` 与 RFC 8439 流式 `ChaCha20`（初始计数器 `0`），请求密钥经 `HKDF-SHA256(salt=req_nonce_bytes, ikm=SK, info="opslet-http-enc-req-v1|" || node_id, 44B)` 派生，响应密钥经 `HKDF-SHA256(salt=req_nonce_bytes || resp_nonce_bytes, ikm=SK, info="opslet-http-enc-resp-v1|" || node_id, 44B)` 派生。各端在流式封装层均显式执行 32 位块计数溢出保护（`fail-closed`）。
