# 安全与加固指南

[English](security.md) | 简体中文

`opslet` 提供远程命令执行与文件读写能力，属于高权限运维代理。本指南总结生产环境部署与加固的关键实践；完整的请求头、安全帧格式、参数范围与错误码请查阅 [../reference/protocol.zh-CN.md](../reference/protocol.zh-CN.md)、[../reference/api.zh-CN.md](../reference/api.zh-CN.md) 与 [../reference/cli-and-config.zh-CN.md](../reference/cli-and-config.zh-CN.md)。

---

## 1. 鉴权与密钥管理

### 1.1 全协议强制 Token 鉴权
- `opslet` 启动时必须提供非空 `--token`（作为节点共享密钥 `SK`，`node_id` 作为 `AK`），缺失时直接拒绝启动。
- 密钥与摘要比对采用恒定时间比较，避免时序侧信道泄露。

### 1.2 保护凭证与轮换密钥
- **用配置文件或环境变量替代命令行传参**：命令行中的 `--token` / `--mqtt-pass` 会暴露在 `ps` 进程列表中；生产环境应通过 `-c` / `--config` 从权限设为 `0600` 的配置文件读取密钥，或通过 `OPSLET_TOKEN` / `OPSLET_MQTT_PASS` 环境变量注入。
- **按节点隔离密钥**：反向控制台（`ConsoleHub`）除静态 `token` 外，支持传入 `secret_provider(node_id)` / `secretProvider(nodeId)` 回调按节点返回独立 `SK`，便于单节点吊销与轮换。
- **全链路防重放、完整性保护与可选载荷加密**：
  - HTTP 接口强制双向 `HMAC-SHA256` 签名、请求/响应体哈希校验与防重放时间窗；双端启用 `--encrypt` / `encrypt=true` 时，HTTP 请求/响应体将采用 `OPSLET-HMAC-SHA256-ENC` 与 `ChaCha20`（按请求/响应独立 HKDF 派生密钥）加密。
  - WebSocket 与 MQTT 建连后通过握手派生会话密钥，所有控制报文与流数据均受完整性校验与防重放保护；启用 `--encrypt` / `encrypt=true` 时，会话记录与 MQTT `status`/LWT 均以 RFC 8439 `ChaCha20-Poly1305` AEAD 加密，且双方严格拒绝明文/密文模式降级（协议细节见 [../reference/protocol.zh-CN.md](../reference/protocol.zh-CN.md)）。

---

## 2. TLS 与 mTLS 部署实践

TLS 能力由编译选项 `OPSLET_TLS_BACKEND` 决定（完整选项与限制见 [../reference/build-options.zh-CN.md](../reference/build-options.zh-CN.md)）：

> **明文传输风险提示**：默认构建使用 `OPSLET_TLS_BACKEND=NONE`（不启用传输层加密）且载荷加密默认关闭（`encrypt=false`）。明文模式下应用层 `HMAC-SHA256` 仅提供身份认证、完整性校验与防重放，**不对传输内容加密**——命令参数、输出日志与文件内容在明文链路中均可见。在需要穿透不可信中继/公共 MQTT Broker 或无 TLS 场景下，可启用应用层可选载荷加密（`--encrypt` / `encrypt=true`，基于 RFC 8439 `ChaCha20-Poly1305` 与 `ChaCha20`）获得端到端机密性；生产环境（尤其是跨网或公网部署）强烈建议配合 `OPENSSL` 或 `MBEDTLS` 版本（如 `make build TLS_BACKEND=OPENSSL MTLS=ON` 或发行包中的 `opslet-<os>-<arch>-tls-mbedtls`）启用 TLS 1.2+，同时保护传输元数据与服务端身份校验。

| 场景需求 | 推荐 `OPSLET_TLS_BACKEND` | 说明 |
| :--- | :--- | :--- |
| 仅跑在内网/VPN 隧道内 | `NONE`（默认） | 体积最小；明文传输，启动时拒绝 `https://` / `wss://` / `mqtts://` 地址 |
| 资源受限边缘设备，仅需链路加密 | `BUILTIN` | 内置轻量 TLS 1.3；不支持 CA 校验、mTLS 与出站 SNI；要求本机时钟准确且对端证书有效；本地私钥支持 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 与 RSA（最高 4096 位） |
| 生产公网 / 跨网传输，需 CA 校验或双向认证 | `OPENSSL` / `MBEDTLS` | 支持 TLS 1.2+ 完整证书链校验、SNI/IP SAN 与可选 mTLS（生产推荐；通用 Linux 源码编译常用 `OPENSSL`，OpenWrt 与官方发行包使用 `MBEDTLS`） |

### 部署建议与注意事项
1. **生产环境禁止 `--tls-insecure`**：在 `OPENSSL` / `MBEDTLS` 构建下，客户端连接 TLS 端点必须校验服务端证书——`opslet` 出站（`--console` / `--mqtt`）通过 `--tls-client-ca <ca.pem>` 指定 CA（单个文件支持拼接多个根证书），`opsctl` 使用 `--tls-ca <ca.pem>`；`--tls-insecure` 仅限临时排查使用。`BUILTIN` 构建不支持 CA 校验与 mTLS（`--tls-server-ca` 会直接拒绝，`--tls-client-ca` / `opsctl --tls-ca` 会跳过加载并打印 `WARN` 日志忽略），出站连接会自动跳过证书校验并打印 `WARN` 日志，不适合有防中间人攻击要求的公网环境。
2. **服务端与客户端 TLS 独立配置（含 mTLS）**：
   - 编译期启用服务端 mTLS 需同时开启 `OPSLET_ENABLE_MTLS=ON`（如 `make build TLS_BACKEND=OPENSSL MTLS=ON` 或 `TLS_BACKEND=MBEDTLS MTLS=ON`）。
   - `opslet` 的服务端与客户端 TLS 凭据互相独立，单进程可同时配置“单向 HTTPS/WSS 监听 + 校验上游 CA 的 MQTTS/WSS 出站”：
     - 正向监听（`--listen https://...` / `wss://...`）：成对配置 `--tls-server-cert` 与 `--tls-server-key`；若需校验来访客户端证书（服务端 mTLS），额外传入 `--tls-server-ca`（要求 `OPSLET_ENABLE_MTLS=ON`）。
     - 反向出站（`--console` / `--mqtt`）：配置 `--tls-client-ca` 校验上游证书；若上游要求客户端证书，额外成对配置 `--tls-client-cert` 与 `--tls-client-key`。
   - 命令行控制端 `opsctl` 仅作为客户端，使用 `--tls-ca`、`--tls-cert` 与 `--tls-key`。
3. **私钥格式与文件大小限制**：单份 PEM 文件上限为 `2 MiB`；使用 `BUILTIN` 后端时，私钥支持未加密的 SEC1 / PKCS#1 / PKCS#8 PEM 格式的 `secp256r1` EC 与 RSA（1024–4096 位；低算力嵌入式设备优先推荐 `secp256r1` EC 以减少握手 CPU 开销）。

### 2.1 生产 MQTT Broker Topic ACL 示例（Mosquitto）

生产环境应在 Broker 层启用 Topic 级 ACL，按 `<node_id>` 与 `<ctrl_id>` 隔离读写权限。以下为 Mosquitto `acl_file` 示例（需配合 `password_file` 与 `allow_anonymous false` 使用）：

```conf
# 受控端账号 node-gw-01：仅可发布自身状态/上行 Topic，仅可订阅自身下行通配符
user node-gw-01
topic write opslet/gw-01/status
topic write opslet/gw-01/c/+/ctrl/up
topic write opslet/gw-01/c/+/stream/up
topic read opslet/gw-01/c/+/ctrl/down
topic read opslet/gw-01/c/+/stream/down

# 集中控制台账号 hub-backend：读取全部节点状态与上行，可写入全部节点下行
user hub-backend
topic read opslet/+/status
topic read opslet/+/c/+/ctrl/up
topic read opslet/+/c/+/stream/up
topic write opslet/+/c/+/ctrl/down
topic write opslet/+/c/+/stream/down

# 单节点运维终端账号 ops-gw-01（适用于 opsctl / Web 控制台等每次生成随机 ctrl_id 的客户端）：
# 仅放行目标节点 gw-01，ctrl_id 段使用单层通配符 +；
# 若为后端 SDK（MqttBridge）且显式指定了固定 controller_id / controllerId，可将 + 收紧为具体 <ctrl_id>
user ops-gw-01
topic read opslet/gw-01/c/+/ctrl/up
topic read opslet/gw-01/c/+/stream/up
topic write opslet/gw-01/c/+/ctrl/down
topic write opslet/gw-01/c/+/stream/down
```

- `opsctl` 与 Web 控制台每次运行都会生成随机 `ctrl_id`，单节点 ACL 的 `ctrl_id` 段须使用 `+`；仅当使用 SDK（`MqttBridge`）且显式指定了固定 `controller_id` / `controllerId` 时，才可将 `+` 收紧为固定值（并确保多实例不重复）。
- 受控端与单节点客户端应按具体节点收紧为 `<prefix>/<node_id>/c/+/...`（`opsctl` 与 Web 控制台无需订阅 `status`）；集中控制台需保留 `<prefix>/+/status` 的订阅权限以发现节点。

---

## 3. 文件系统隔离与最小权限运行

通过 `--root-dir <dir>` 可将操作限制在指定根目录内：

- **约束范围**：覆盖远程命令默认工作目录及 `-C/--cwd` 越界检查，以及所有文件上传/下载路径。
- **防逃逸与原子写入**：受控端会逐级解析路径中的符号链接（包括目标文件尚未创建时的父级链接）以拦截目录逃逸；文件写入采用同目录 `0600` 临时文件，校验通过后再原子重命名。
- **重要边界**：`--root-dir` 仅约束受控端解析的路径与工作目录，**不是 OS 级容器或 `chroot` 沙箱**——命令执行本身仍继承 `opslet` 进程所在系统用户的权限。生产环境务必为 `opslet` 创建专用低权限系统账号运行，避免直接以 `root` 启动。

---

## 4. CORS 与 Web 控制台安全

- 正向 HTTP 默认开启 CORS（`OPSLET_ENABLE_CORS=ON`）且 `--cors-origin` 默认为 `*`。
- 若仅通过 `opsctl` 或后端 SDK 控制节点，建议编译时关闭 `-DOPSLET_ENABLE_CORS=OFF`；若需使用 Web 控制台跨域直连，建议将 `--cors-origin` 收紧为受控的前端域名（如 `https://ops.example.com`）。
- Web 控制台默认不将 Token 与 MQTT 密码写入浏览器本地存储，导出节点配置时默认清空敏感凭证；仅当用户主动勾选记住凭证时才会持久化到浏览器 `localStorage`，分享配置前仍应注意核查。

---

## 5. 资源与并发限流

- 根据宿主机算力与业务需求收紧 `--max-tasks` 与 `--max-xfers`，防止并发命令或大文件传输耗尽 CPU、内存或磁盘 IO（取值范围与默认超时见 [../reference/cli-and-config.zh-CN.md](../reference/cli-and-config.zh-CN.md)）。
- 发起长耗时任务时按需设置合理的超时时间（超时后受控端会终止整个进程组/进程树，避免孤儿进程残留）。
