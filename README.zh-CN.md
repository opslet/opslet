<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">opslet</h1>

<p align="center">
  <strong>通过 MQTT 穿透双端 NAT 纳管设备 —— 零依赖纯 C11 单文件受控端，无需公网 IP、无需 VPN、无需部署服务端。</strong>
</p>

<p align="center"><a href="README.md">English</a> | 简体中文</p>

`opslet` 是一套面向服务器、边缘网关与嵌入式设备（含 MIPS / OpenWrt）的轻量级远程运维受控端（`opslet`）与命令行工具（`opsctl`）。通过 **MQTT 双端 NAT 穿透**、反向回连或直连模式，直接使用**单文件 Web 控制台**、**`opsctl` CLI** 或 **Python / Node.js SDK**，即可完成流式远程命令执行与大文件断点续传。

## 核心特性

- **双端 NAT 穿透，零后端即管**：受控端与单文件 Web 控制台（或 `opsctl`）接入同一个 MQTT Broker 即可跨内网直控，无需公网 IP、端口映射、VPN 或自建后端；同时内置反向回连与正向直连模式。
- **纯 C11 单文件，零运行时依赖**：编译期按需裁剪传输协议与 TLS 后端（无 TLS / 内置轻量 TLS 1.3 / Mbed TLS / OpenSSL），覆盖 12 平台预编译产物：Linux 静态 musl（`amd64`、`386`、`arm64`、`armv7`、`mipsle`、`mips`、`riscv64`）、Windows（`amd64`、`386`、`arm64`）与 macOS（`darwin-arm64`、`darwin-amd64`）。
- **可靠的远程执行与大文件传输**：支持流式输出、`stdin` 交互与进程树强杀；全协议（含 MQTT）支持分段 SHA-256 校验、原子落盘与断点续传（`--resume`）。
- **跨网默认安全**：内置全协议 AK/SK（`HMAC-SHA256`）双向认证与防重放，配合 TLS / mTLS 与 `--root-dir` 目录隔离，即便经由共享 MQTT Broker 也能防止伪造注入。
- **开箱即用，也可嵌入平台**：零散设备直接用单文件 Web 控制台或 `opsctl` 操控；规模化纳管可通过官方 Python（`opslet-sdk`）/ Node.js（`@opslet/sdk`）SDK 嵌入自有业务系统。

## 30 秒快速体验（MQTT 双端 NAT 穿透）

无需公网 IP、无需端口映射、无需自建任何服务端——在目标主机安装受控端后，配合公共测试 MQTT Broker 与在线单文件 Web 控制台，即可立即体验跨双端 NAT 纳管：

### 1. 安装并启动受控端，生成预填链接

根据受控端系统运行对应命令。安装脚本会自动生成随机 Token 并在末尾打印，同时输出一条带预填参数的 Web 控制台链接（链接中不含 Token）：

**Linux**

```sh
PREFIX="opslet-demo-$(openssl rand -hex 4)"
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sudo sh -s -- \
    --id demo-node \
    --mqtt mqtts://broker.emqx.io:8883 \
    --mqtt-prefix "$PREFIX" \
    --encrypt \
  && printf '\nWeb 控制台预填链接：\nhttps://opslet.github.io/web-console/#add?transport=mqtt&endpoint=wss://broker.emqx.io:8084/mqtt&node=demo-node&prefix=%s&encrypt=1&name=demo-node\n' "$PREFIX"
```

**OpenWrt**（需固件支持 HTTPS，即 `libustream` + `ca-bundle`；极简固件请使用 `--archive` 离线安装）

```sh
PREFIX="opslet-demo-$(dd if=/dev/urandom bs=4 count=1 2>/dev/null | hexdump -ve '1/1 "%02x"')"
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- \
    --id demo-node \
    --mqtt mqtts://broker.emqx.io:8883 \
    --mqtt-prefix "$PREFIX" \
    --encrypt \
  && printf '\nWeb 控制台预填链接：\nhttps://opslet.github.io/web-console/#add?transport=mqtt&endpoint=wss://broker.emqx.io:8084/mqtt&node=demo-node&prefix=%s&encrypt=1&name=demo-node\n' "$PREFIX"
```

**Windows**（请以管理员身份打开 PowerShell 执行）

```powershell
$env:OPSLET_NODE_ID = 'demo-node'
$env:OPSLET_MQTT = 'mqtts://broker.emqx.io:8883'
$env:OPSLET_MQTT_PREFIX = "opslet-demo-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
$env:OPSLET_ENCRYPT = 'true'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
Write-Host "`nWeb 控制台预填链接："
Write-Host "https://opslet.github.io/web-console/#add?transport=mqtt&endpoint=wss://broker.emqx.io:8084/mqtt&node=demo-node&prefix=${env:OPSLET_MQTT_PREFIX}&encrypt=1&name=demo-node"
```

### 2. 打开链接，粘贴 Token 即可控制

1. 在浏览器中打开第 1 步输出的预填链接，页面会自动弹出「添加节点」表单，并预填好相关配置和节点名称。
2. 粘贴第 1 步输出的随机 **Token**，点击 **保存** 并连接节点。
3. 连接成功后，即可在浏览器中直接执行流式命令、交互输入 Stdin，或拖拽上传/下载大文件。

### 3. 体验结束：一键清理，或切换自建 Broker

彻底卸载并清理配置：

```sh
# Linux
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sudo sh -s -- --uninstall --purge

# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --uninstall --purge
```

```powershell
# Windows（管理员权限 PowerShell）
$env:OPSLET_INSTALL_UNINSTALL = '1'; $env:OPSLET_INSTALL_PURGE = '1'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

或保留现有 Token 与 `encrypt = true` 配置，直接切换到自建 Mosquitto / EMQX 进入生产（如需关闭载荷加密，请追加 `--no-encrypt` 或 PowerShell `-NoEncrypt`，并同步关闭控制端加密选项）：

```sh
# Linux
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sudo sh -s -- --update-config --mqtt mqtts://your-broker.example.com:8883 --unset mqtt_prefix

# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --update-config --mqtt mqtts://your-broker.example.com:8883 --unset mqtt_prefix
```

```powershell
# Windows（管理员权限 PowerShell）
$env:OPSLET_INSTALL_UPDATE_CONFIG = '1'
$env:OPSLET_MQTT = 'mqtts://your-broker.example.com:8883'
$env:OPSLET_INSTALL_UNSET = 'mqtt_prefix'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

> **关于公共 MQTT Broker 的安全说明**
>
> - **链路、认证与载荷加密**：默认使用 `mqtts://`（8883）与 `wss://`（8084）传输加密，内置全协议 AK/SK（`HMAC-SHA256`）双向认证与防重放，并默认开启可选端到端载荷加密（`--encrypt`，RFC 8439 `ChaCha20-Poly1305`，隐藏命令、输出、文件载荷与 MQTT `status`/LWT 内容）；配合随机 `--mqtt-prefix` 及 `client_id` 前缀隔离，共享 Broker 上的其他用户无法撞车或注入命令。
> - **适用边界**：`broker.emqx.io` 为公开共享测试服务且无 ACL 隔离，Broker 端仍可见连接来源、Topic（含前缀与 `node_id`）、消息时序与包大小等传输元数据。**仅限快速体验，切勿用于生产环境或传输敏感数据**；生产使用请切换为自建 Mosquitto / EMQX 或私有云 MQTT。

## 为什么选择 opslet

| 能力维度 | opslet | SSH + frp | Tailscale | rtty | Ansible |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 跨双端 NAT（免自建专有中继服务端） | ✅ | ❌ | ✅ | ❌ | ❌ |
| 轻量 C 单文件（低配 OpenWrt 友好） | ✅ | ❌ | ❌ | ✅ | ❌ |
| 跨平台覆盖（Linux / Windows / macOS / OpenWrt） | ✅ | ⚠️ | ⚠️ | ❌ | ❌ |
| 大文件断点续传（分段 SHA-256 校验） | ✅ | ⚠️ | ❌ | ❌ | ❌ |
| 零后端单文件 Web 控制台 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 平台集成 SDK（Python / Node.js） | ✅ | ❌ | ❌ | ❌ | ⚠️ |
| 全屏交互式 PTY 终端（`vim` / `htop`） | ❌ | ✅ | ✅ | ✅ | ❌ |
| 三层虚拟组网 / 任意端口转发 | ❌ | ✅ | ✅ | ❌ | ❌ |
| 声明式配置编排 | ❌ | ❌ | ❌ | ❌ | ✅ |

> ✅ 原生支持 · ⚠️ 部分支持或需额外配置/工具 · ❌ 不支持或非设计目标（`opslet` 跨双端 NAT 复用任意标准 MQTT Broker，无需自建专有服务端）

## 架构与通信方式

### 模式一：正向直连

面向本地/内网排障、脚本自动化与平台直连场景。控制侧通过 `HTTP / WebSocket` 主动连接 `opslet`，无需部署后端服务即可使用命令行控制端 `opsctl` 或单文件 Web 控制台直接操控节点，也可通过 Python / Node.js 控制台 SDK（`opslet-sdk` / `@opslet/sdk`）的 `DirectClient` 嵌入你的业务系统。

```mermaid
flowchart TB
    ctl["opsctl / Control Hub (SDK)"]
    a1["opslet"]
    a2["opslet"]
    a3["opslet"]

    ctl -->|"HTTP / WebSocket"| a1
    ctl -->|"HTTP / WebSocket"| a2
    ctl -->|"HTTP / WebSocket"| a3
```

### 模式二：反向连接控制台

面向受控端位于跨网或 NAT 后的平台集成与统一管理场景。由 `opslet` 通过 `HTTP / WebSocket` 主动回连控制中心，通过 Python / Node.js 控制台 SDK（`opslet-sdk` / `@opslet/sdk`）的 `ConsoleHub` 将控制能力嵌入你的业务系统。

```mermaid
flowchart TB
    hub["Control Hub (SDK)"]
    a1["opslet"]
    a2["opslet"]
    a3["opslet"]

    hub ~~~ a1
    hub ~~~ a2
    hub ~~~ a3
    a1 -->|"HTTP / WebSocket"| hub
    a2 -->|"HTTP / WebSocket"| hub
    a3 -->|"HTTP / WebSocket"| hub
```

### 模式三：MQTT 接入

面向控制端与受控端均在各自内网，或大规模 IoT / 边缘集群集中纳管场景。双方共同接入 `MQTT Broker` 进行远程控制，可使用 `opsctl` 或单文件 Web 控制台直接操控，也可通过控制台 SDK 的 `MqttBridge` 多实例并发纳管。

```mermaid
flowchart TB
    ctl["opsctl / Control Hub (SDK)"]
    mqtt["MQTT Broker"]
    a1["opslet"]
    a2["opslet"]
    a3["opslet"]

    ctl ~~~ a1
    ctl ~~~ a2
    ctl ~~~ a3
    ctl -->|"MQTT"| mqtt
    a1 -->|"MQTT"| mqtt
    a2 -->|"MQTT"| mqtt
    a3 -->|"MQTT"| mqtt
```

## 一键安装

使用一键安装脚本即可自动下载校验、生成默认配置与随机 Token，并在 Linux / OpenWrt / Windows 注册启动后台服务（macOS 仅安装二进制与配置；默认仅安装 `tls-builtin` 受控端，不安装 `opsctl`）：

```sh
# Linux / OpenWrt / macOS（POSIX sh）
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh
```

```powershell
# Windows（管理员权限 PowerShell）
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

如需同时安装 `opsctl`、切换 TLS 变体（`none` / `mbedtls`）、通过环境变量自定义接入配置或卸载，见 [docs/guides/installation.zh-CN.md](docs/guides/installation.zh-CN.md)。

**AI Agent Skill**：如需让 AI Agent 自动完成已发布版本 `opslet` / `opsctl` 的部署、使用与清理，可安装内置 skill（`skills/opslet/SKILL.md`）：

```sh
npx skills add opslet/opslet
```

## 快速开始

### 1. 正向直连（`opsctl` 访问 `opslet`）

适用于控制端可直接连通受控端的场景。

**网络要求：`opsctl` 必须能够访问 `opslet` 的监听地址与端口。**

启动 `opslet` 受控端：

```bash
opslet \
  --id dev-node-1 \
  --listen http://127.0.0.1:8380 \
  --token my-secret-token
```

使用 `opsctl` 连接并操控节点：

```bash
export OPSLET_HOST=http://127.0.0.1:8380
export OPSLET_TOKEN=my-secret-token

# 查看节点信息与探测延迟
opsctl info
opsctl ping

# 执行远程命令（自动优先走 WebSocket 流式输出）
opsctl exec "uname -a"

# 上传与下载文件（自动分段校验、原子落盘，支持 --resume 断点续传）
opsctl put ./local.txt /tmp/remote.txt --mode 0644
opsctl get /tmp/remote.txt ./downloaded.txt

# 启动模拟连续会话（自动跟踪 cwd 与本地 export）
opsctl shell
```

### 2. 反向连接控制台（`opslet` 访问控制台）

适用于受控端位于内网或 NAT 后、控制侧无法主动连入受控端的场景。

**网络要求：`opslet` 必须能够主动出站访问控制台（控制中心 SDK 提供的 `ConsoleHub`）地址**，控制台无需直连 `opslet`。

启动 `opslet` 主动回连控制台（支持 WebSocket `ws://` / `wss://` 或 HTTP 轮询 `http://` / `https://`）：

```bash
opslet \
  --id edge-node-1 \
  --console ws://console.example.com:8443/v1/agent/ws \
  --token my-secret-token
```

连接建立后，即可通过控制台（Python / Node.js 控制中心 SDK）向 `edge-node-1` 下发命令与收发文件。

### 3. MQTT 接入（`opsctl` 与 `opslet` 均访问 MQTT Broker）

适用于控制端与受控端均在各自内网、无法互相直连的场景。

**网络要求：`opsctl` 和 `opslet` 都必须能够访问同一个 MQTT Broker。**

```bash
# 受控端接入 MQTT Broker
opslet \
  --id gw-node-1 \
  --mqtt mqtt://127.0.0.1:1883 \
  --token my-secret-token

# 使用 opsctl 通过同一 Broker 远程探测
opsctl \
  -H mqtt://127.0.0.1:1883 \
  -n gw-node-1 \
  -t my-secret-token \
  ping
```

### 4. 程序与发行包说明

- **`opslet`**：受控端程序，部署在被管理的服务器、边缘网关或嵌入式设备上，提供远程命令执行与文件传输能力。
- **`opsctl`**：命令行控制端，运行在运维本机或跳板机上，用于直连或通过 MQTT Broker 操控 `opslet` 节点。

按目标平台可从 GitHub Releases 下载预编译独立发布压缩包（`opslet-<version>-<os>-<arch>.tar.gz` / `.zip`；Linux musl 为全静态，Windows 与 macOS 仅依赖系统基础库并静态链接 Mbed TLS），包内扁平提供 1 份全功能 `opsctl`（兼容以下全部 3 种 TLS 配置的受控端）与 3 份全协议 `opslet`（如需按 `direct` / `edge-http` / `edge-ws` / `iot-mqtt` 进一步裁剪单协议体积，见 [docs/guides/build-and-profiles.zh-CN.md](docs/guides/build-and-profiles.zh-CN.md)）：

| 包内文件（Windows 带 `.exe`） | 说明与适用场景 |
| :--- | :--- |
| `opsctl` | 全功能独立控制端（静态链接 Mbed TLS + mTLS），按 URL 协议自动适配明文与加密受控端 |
| `opslet-<os>-<arch>-tls-none` | 全协议无 TLS，体积最小，适合纯内网、隧道内或前置反代终结 TLS |
| `opslet-<os>-<arch>-tls-builtin` | 全协议内置轻量 TLS 1.3，零外部依赖；仅加密、无 CA 证书链校验与 mTLS（支持 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 与 RSA 私钥） |
| `opslet-<os>-<arch>-tls-mbedtls` | 全协议完整 Mbed TLS + mTLS，支持 CA/SAN 校验与双向认证，生产公网推荐 |

## 配套生态

`opslet` 配套的控制端与 SDK 作为独立仓库维护，共享同一套线协议与安全规范：

- **Python SDK（`opslet-sdk`）**：[github.com/opslet/sdk-python](https://github.com/opslet/sdk-python)
- **Node.js SDK（`@opslet/sdk`）**：[github.com/opslet/sdk-js](https://github.com/opslet/sdk-js)
- **单文件 Web 控制台（`web-console`）**：[github.com/opslet/web-console](https://github.com/opslet/web-console)

## 目录结构

```text
.
├── core/                  # 公共静态库（线协议编解码、SHA-256、安全层、DNS、跨平台 PAL）
├── agent/                 # opslet 受控端（事件循环、命令执行、文件传输、5 类传输适配器）
├── cli/                   # opsctl 命令行控制端（多协议自适应、断点文件传输、模拟 shell）
├── cmake/                 # CMake 编译选项、编译器标志与 Linux musl / Windows MinGW / macOS 工具链
├── scripts/               # 一键安装脚本（Linux/OpenWrt/macOS POSIX sh 与 Windows PowerShell）
├── skills/                # Agent Skill（基于已发布版本的部署、使用与清理）
├── tests/                 # C 单元测试（安全层、日志、Windows UTF-8 归一化、配置解析）
├── third_party/           # 第三方依赖（Mongoose）
├── docs/                  # 使用指南、模块说明、协议与 API 参考文档
├── CMakeLists.txt
├── Makefile
├── COPYRIGHT
├── LICENSE
├── SECURITY.md
└── THIRD_PARTY_NOTICES.md
```

## 详细文档

- 文档中心总览：[docs/README.zh-CN.md](docs/README.zh-CN.md)
- 一键安装指南：[docs/guides/installation.zh-CN.md](docs/guides/installation.zh-CN.md)
- 快速上手指南：[docs/guides/quick-start.zh-CN.md](docs/guides/quick-start.zh-CN.md)
- 编译构建与裁剪 Profile：[docs/guides/build-and-profiles.zh-CN.md](docs/guides/build-and-profiles.zh-CN.md)
- 部署与通信模式：[docs/guides/deployment-modes.zh-CN.md](docs/guides/deployment-modes.zh-CN.md)
- 安全与加固指南：[docs/guides/security.zh-CN.md](docs/guides/security.zh-CN.md)
- 模块架构说明：[docs/modules/README.zh-CN.md](docs/modules/README.zh-CN.md)
- 协议、API 与配置参考：[docs/reference/README.zh-CN.md](docs/reference/README.zh-CN.md)
- SDK 概览与选型：[docs/sdks/README.zh-CN.md](docs/sdks/README.zh-CN.md)

## 许可证与安全

- Copyright (C) 2026 ZhangTianJie `<ztj1993@gmail.com>`，详见 [COPYRIGHT](COPYRIGHT)。
- 本项目遵循 `GPL-2.0-only` 开源许可证，详见 [LICENSE](LICENSE)；第三方组件与可选 TLS 后端（Mbed TLS / OpenSSL）许可说明详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- 如发现安全漏洞，请勿通过公开 Issue 披露，请按 [SECURITY.md](SECURITY.md) 指引私密报告。
