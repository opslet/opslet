# 部署与通信方式指南

[English](deployment-modes.md) | 简体中文

`opslet` 通过启动参数 `--listen`、`--console`、`--mqtt` 及其 URL 协议直接启用对应的传输链路，并支持在**单个 `opslet` 进程内同时运行多种链路**（最多同时启用 1 个监听端 + 1 个控制台端 + 1 个 MQTT 端）。所有链路共享同一 `node_id`、`token` 以及并发任务和文件配额，各个控制端通道相互独立、互不干扰。

---

## 1. 传输方式与启用规则

| 启动参数与 URL 协议 | 能力标识（`caps`） | 连接方向 | 典型控制端 | 实时输出流 | 适用网络环境 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--listen http(s)://...` | `http_srv` + `ws_srv`（编入 `WS_SERVER` 时） | 正向（同端口复用） | `opsctl`、Web、`DirectClient` | 优先 WS，支持 HTTP 降级 | **正向直连首选**，大文件走原生 HTTP 流 |
| `--listen ws(s)://...` | 仅 `ws_srv` | 正向（纯 WS 监听） | `opsctl`、Web、`DirectClient` | 原生双向二进制帧 | 需要低延迟直连且拒绝普通 HTTP API（返回 `426`） |
| `--console http(s)://...` | `http_cli` | 反向（受控端轮询控制台） | `ConsoleHub` + ASGI / `nodeHttp` | 批量 `POST /v1/agent/frames` | 受控端在 NAT/防火墙后且中间代理禁止长连接 |
| `--console ws(s)://...` | `ws_cli` | 反向（受控端长连控制台） | `ConsoleHub` + ASGI / `nodeHttp` | 原生双向二进制帧 | **反向纳管首选**，NAT 穿透 + 低延迟实时交互 |
| `--mqtt <url>` | `mqtt` | 经由 MQTT Broker 中转 | `ConsoleHub` + `MqttBridge`、`opsctl`、Web | `stream/up` & `stream/down` 帧 | 已有 MQTT 基础设施、大规模 IoT 设备纳管 |

### 缺省与校验规则

- **未传任何传输参数时的默认监听**：仅当 `--listen`、`--console`、`--mqtt` **三者均未指定**时生效：
  - 若编入 `OPSLET_ENABLE_HTTP_SERVER`：自动默认 `--listen http://0.0.0.0:8380`；
  - 否则若仅编入 `OPSLET_ENABLE_WS_SERVER`：自动默认 `--listen ws://0.0.0.0:8380`；
  - 否则（仅含反向客户端或 MQTT 的裁剪构建，如 `edge-http`、`edge-ws`、`iot-mqtt`）：**不会自动启用监听**，直接报错退出并提示传入当前二进制支持的 `--console` 或 `--mqtt`。
- **按 URL 前缀精确匹配**：`--console` 仅根据 URL 前缀启用对应适配器（`http(s)://` 走反向 HTTP，`ws(s)://` 走反向 WebSocket），不做隐式探测。
- **编译裁剪校验**：传入当前二进制未编入的传输参数或协议（如在未开启 `WS_SERVER` 的构建下传 `--listen ws://...`）会在启动时直接报错退出。

---

## 2. 各传输接入与多链路共存示例

### 2.1 正向直连监听（`--listen`）

适用于控制端可直接访问受控端 IP/端口的场景（局域网、VPN、跳板机）：

```bash
opslet \
  --id edge-01 \
  --listen http://0.0.0.0:8380 \
  --token "$OPSLET_TOKEN" \
  --root-dir /srv/app
```

- `--listen http://...`（当编译期同时启用 `WS_SERVER` 时）在同一端口同时响应 HTTP（`/v1/rpc`、`/v1/file`、`/v1/tasks/{id}/log`）与 WebSocket（`/v1/ws`）；若需纯 WebSocket 监听（拒绝普通 HTTP API 并返回 `426 Upgrade Required`），改用 `--listen ws://0.0.0.0:8380`。
- 启用 TLS 时将 `--listen` 改为 `https://0.0.0.0:8443`（或 `wss://0.0.0.0:8443`），并成对提供 `--tls-server-cert` 与 `--tls-server-key`（编译期需启用非 `NONE` TLS 后端）；若需服务端同时校验来访客户端证书（mTLS），额外传入 `--tls-server-ca`（要求 `OPSLET_ENABLE_MTLS=ON`）。

### 2.2 反向 WebSocket 纳管（`--console ws(s)://`）

适用于受控端位于内网/NAT 后、无公网 IP，但可主动出站连接控制台的场景：

1. 启动控制台（以 Python SDK + uvicorn 为例，监听 `8443`，挂载 `/v1/agent/ws`）：
   - 创建 `ConsoleHub(token="secret")` 并通过 `create_asgi_app(hub)` 暴露服务（Node.js 使用 `attachToServer(server, hub)`）。
2. 启动受控端主动回连：

```bash
opslet \
  --id branch-router-01 \
  --console wss://console.example.com:8443/v1/agent/ws \
  --token "$OPSLET_TOKEN" \
  --tls-client-ca /etc/opslet/ca.pem
```

> 注：以上及下文反向 HTTP / MQTT 示例中的 `--tls-client-ca` 适用于 `OPENSSL` / `MBEDTLS` 构建；若使用 `BUILTIN` 构建（如发行包中的 `opslet-<os>-<arch>-tls-builtin`），不支持 `--tls-client-ca`，省略即可（即使传入也会跳过加载并打印 `WARN` 日志忽略；客户端连接 TLS 端点默认跳过服务端证书校验并打印 `WARN` 日志，无需手动传 `--tls-insecure`）。

连接特性：
- 建连后自动上报节点元数据与已启用的传输能力列表。
- 空闲 `25s` 自动发送 WebSocket Ping，若 `10s` 内无响应则断开重连。
- 断线重连采用指数退避（`1s` 起步，上限 `60s`，带随机抖动）。

### 2.3 反向 HTTP 轮询纳管（`--console http(s)://`）

适用于受控端出站经过严格 HTTP 代理或网关（无法维持 WebSocket 长连接）的场景：

```bash
opslet \
  --id branch-http-01 \
  --console https://console.example.com:8443 \
  --token "$OPSLET_TOKEN" \
  --poll-sec 30 \
  --tls-client-ca /etc/opslet/ca.pem
```

轮询与自适应调度行为：
- `--console` 传入基础 URL，受控端自动请求 `{console_url}/v1/agent/poll`、`/reply`、`/frames`、`/file/{xfer_id}`。
- 空闲轮询间隔默认 `60s`（可由 `--poll-sec` 设置，也会采纳控制台响应中的 `interval_ms`，下限 `100ms`）；当控制台下发指令后立即加速到 `<= 200ms`，存在活跃任务或文件传输时保持 `<= 500ms`。
- 建议在 `ConsoleHub` 上配置 `long_poll_ms`（如 `10000`~`20000`ms）以降低指令下发延迟，同时避免高频空轮询。

### 2.4 MQTT 纳管（`--mqtt`）

适用于已部署 EMQX / Mosquitto 等 MQTT Broker 的 IoT 或边缘设备集群：

```bash
opslet \
  --id gw-mips-01 \
  --mqtt mqtts://broker.example.com:8883 \
  --mqtt-user opslet-dev \
  --mqtt-pass "$MQTT_PASS" \
  --mqtt-prefix opslet \
  --token "$OPSLET_TOKEN" \
  --tls-client-ca /etc/opslet/ca.pem
```

运行特点：
- **多控制端并发**：使用 MQTT 3.1.1（`clean_session=true`，Client ID 为 `opslet-<safe_prefix>-<safe_node_id>`，归一化至 `[A-Za-z0-9_-]`、最长 `262` 字节），单条连接支持最多 `16` 个控制端并发操作同一节点；`MqttBridge` 多实例、`opsctl` 与 Web 控制台可同时接入，互不干扰。
- **在线状态与断线恢复**：上线后向 `<prefix>/<node_id>/status` 发布保留消息并配置遗嘱消息（LWT）；受控端重启或会话过期后，控制端支持自动重握手恢复。
- **双层安全边界**：除 Broker 层的用户名/密码、TLS/mTLS 与 Topic ACL 外，应用层始终基于 `--token` 执行握手与 `HMAC-SHA256` 双向校验。

#### 公共 MQTT 测试服务器（EMQX Public Broker）

若尚未自建 Broker，可临时使用 EMQX 提供的公共测试服务器进行联调验证：

| 项目 | 信息 | `opslet` 生态接入说明 |
| :--- | :--- | :--- |
| Broker | `broker.emqx.io` | — |
| TCP 端口 | `1883` | `opslet` / `opsctl` / `MqttBridge` 使用 `mqtt://broker.emqx.io:1883` |
| WebSocket 端口 | `8083` | `opslet` / `opsctl --proto mqtt` / `web-console` / `MqttBridge` 使用 `ws://broker.emqx.io:8083/mqtt` |
| SSL/TLS 端口 | `8883` | `opslet` / `opsctl` / `MqttBridge` 使用 `mqtts://broker.emqx.io:8883`（配合下方 CA 证书） |
| WebSocket Secure 端口 | `8084` | `opslet` / `opsctl --proto mqtt` / `web-console` / `MqttBridge` 使用 `wss://broker.emqx.io:8084/mqtt` |
| QUIC 端口 | `14567` | 当前 `opslet` 受控端与各控制端暂不支持 MQTT over QUIC |
| CA 证书文件 | [broker.emqx.io-ca.crt](https://assets.emqx.com/data/broker.emqx.io-ca.crt) | TLS 连接时下载并通过 `opslet --tls-client-ca` / `opsctl --tls-ca` 指定（`OPENSSL` / `MBEDTLS` 构建） |

公共服务器联调示例（TLS 加密接入）：

```bash
# 下载公共 Broker CA 证书
curl -fsSLO https://assets.emqx.com/data/broker.emqx.io-ca.crt

# 启动受控端（务必使用唯一的 --mqtt-prefix 与强 --token；--encrypt 开启端到端载荷加密）
opslet \
  --id demo-node-01 \
  --mqtt mqtts://broker.emqx.io:8883 \
  --mqtt-prefix opslet-demo-unique \
  --token "$OPSLET_TOKEN" \
  --tls-client-ca ./broker.emqx.io-ca.crt \
  --encrypt

# 使用 opsctl 探活与执行命令（需同样传入 --encrypt）
opsctl -H mqtts://broker.emqx.io:8883 \
  -n demo-node-01 \
  --mqtt-prefix opslet-demo-unique \
  -t "$OPSLET_TOKEN" \
  --tls-ca ./broker.emqx.io-ca.crt \
  --encrypt \
  ping
```

> **公共环境安全提示**：
> - `broker.emqx.io` 为公开共享测试环境，**切勿用于生产环境**，也不要传输敏感命令、密钥或业务数据。
> - 公共 Broker 无隔离与 ACL 限制，其他用户可能订阅或向同前缀 Topic 发包：务必设置高强度 `--token` 并使用足够独特的前缀（`--mqtt-prefix`）及 `--id` 避免碰撞。
> - 建议双端同时启用 `--encrypt`（`ChaCha20-Poly1305`）隐藏命令、输出、文件载荷与 `status`/LWT 内容；但 Broker 仍可见连接来源、Topic（含前缀与 `node_id`）、消息时序与包大小等元数据。
> - 若构建启用了 TLS（`OPENSSL` / `MBEDTLS`），建议优先使用 `mqtts://broker.emqx.io:8883` 或 `wss://broker.emqx.io:8084/mqtt`，避免在公网明文传输内容。

### 2.5 多链路共存与独立 TLS 配置示例

单个 `opslet` 进程可同时开启正向监听、反向控制台与 MQTT，且服务端与客户端 TLS 凭据完全独立、互不干扰（例如：内网监听开启单向 HTTPS，同时出站严格校验上游控制台与 MQTT 的 CA 证书；单个 `--tls-client-ca` PEM 文件可拼接多个根证书）：

```bash
opslet \
  --id hybrid-node-01 \
  --listen https://0.0.0.0:8443 \
  --tls-server-cert /etc/opslet/server.crt \
  --tls-server-key /etc/opslet/server.key \
  --console wss://console.example.com:8443/v1/agent/ws \
  --mqtt mqtts://broker.example.com:8883 \
  --tls-client-ca /etc/opslet/upstream-cas.pem \
  --token "$OPSLET_TOKEN"
```

- 此配置下节点上报的活跃能力列表为：`["exec","file","http_srv","ws_srv","ws_cli","mqtt"]`。
- 未传 `--tls-server-ca` 时，`https://` 监听保持单向 TLS（直连控制端无需提供客户端证书），同时出站 `--console` 与 `--mqtt` 仍使用 `--tls-client-ca` 校验上游证书；若需服务端也强制验证直连客户端证书，补充 `--tls-server-ca` 即可（要求 `OPSLET_ENABLE_MTLS=ON`）。

---

## 3. 配置文件部署（JSON 与 `key=value`）

生产环境建议使用 `-c` / `--config <path>` 加载配置（避免命令行泄露密钥），支持自动识别以下两种格式（单文件上限 `1 MiB`）：

**JSON 格式（`opslet.json`，键名使用规范 `snake_case`）**：

```json
{
  "node_id": "edge-01",
  "console": "wss://console.example.com:8443/v1/agent/ws",
  "token": "replace-with-strong-token",
  "root_dir": "/srv/ops",
  "max_tasks": 4,
  "max_xfers": 2,
  "tls_client_ca": "/etc/opslet/ca.pem"
}
```

**`key=value` 格式（`opslet.conf`，支持多传输共存配置）**：

```ini
# 以 # 开头的注释行会被忽略
node_id = edge-01
listen = https://0.0.0.0:8443
console = wss://console.example.com:8443/v1/agent/ws
mqtt = mqtts://broker.example.com:8883
token = "replace-with-strong-token"
tls_server_cert = /etc/opslet/server.crt
tls_server_key = /etc/opslet/server.key
tls_client_ca = /etc/opslet/ca.pem
cors_origin = https://ops.example.com
```

所有配置项同样支持对应的 `OPSLET_*` 环境变量（优先级：`内置默认值 < 配置文件 < 环境变量 < 命令行参数`），完整参数键表与格式约束见 [../reference/cli-and-config.zh-CN.md](../reference/cli-and-config.zh-CN.md)。

---

## 4. 生产服务托管与反向代理示例

> 提示：一键安装脚本（[installation.zh-CN.md](./installation.zh-CN.md)）已内置 `systemd`、OpenWrt `procd` 与原生 Windows 服务托管。安装脚本在 `systemd` 下默认以 `root` 运行，如需按下方手动示例使用专用低权限账号，传入 `--user opslet`（或 `OPSLET_INSTALL_USER=opslet`）即可。

### 4.1 Linux `systemd` 托管示例

生产环境建议创建专用低权限系统账号（如 `opslet`），配合权限为 `0600` 的配置文件托管运行：

```ini
# /etc/systemd/system/opslet.service
[Unit]
Description=opslet remote agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=opslet
Group=opslet
ExecStart=/usr/local/bin/opslet -c /etc/opslet/opslet.conf
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### 4.2 OpenWrt `procd` 托管示例

```sh
#!/bin/sh /etc/rc.common
# /etc/init.d/opslet

START=99
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/opslet -c /etc/opslet/opslet.conf
    procd_set_param respawn 3600 5 5
    procd_set_param stderr 1
    procd_close_instance
}
```

### 4.3 Nginx 反向代理示例（WebSocket 与大文件流式传输）

当在 `opslet` 或控制中心前端部署 Nginx 时，需放行 WebSocket `Upgrade`、适当延长读写超时，并在文件上传与批量帧接口关闭请求缓冲：

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name ops.example.com;

    ssl_certificate     /etc/nginx/certs/server.crt;
    ssl_certificate_key /etc/nginx/certs/server.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    client_max_body_size 4m;

    # 1. 代理正向直连 opslet 时：大文件上传/下载路径需关闭请求体大小限制与缓冲
    location ^~ /v1/file {
        client_max_body_size 0;
        proxy_pass http://127.0.0.1:8380;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }

    # 2. 若代理反向控制台（ConsoleHub），/v1/agent/frames 需匹配 SDK 默认 8 MiB 上限
    # location = /v1/agent/frames {
    #     client_max_body_size 8m;
    #     ...
    # }

    # 其余 RPC 与 WebSocket（/v1/ws 或 /v1/agent/ws）
    location / {
        proxy_pass http://127.0.0.1:8380;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }
}
```
