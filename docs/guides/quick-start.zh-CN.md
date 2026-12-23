# 快速上手指南

[English](quick-start.md) | 简体中文

本文档面向初次使用 `opslet` 的运维与开发人员，介绍如何从 GitHub Releases 下载二进制程序快速完成首次部署与连接测试，包括启动受控端 `opslet`、使用命令行控制端 `opsctl` 通过正向直连执行远程命令与收发文件、利用统一的环境变量和配置文件启动服务、使用公共 MQTT Broker 进行跨网联调，以及配合单文件 Web 控制台进行图形化操作。

---

## 1. 安装或下载二进制程序

### 方式一：一键脚本安装（推荐）

自动完成 SHA-256 校验、默认配置与随机 Token 生成，并在 Linux / OpenWrt / Windows 注册后台服务（macOS 仅安装二进制与配置；示例额外启用 `--install-cli` 同时安装 `opsctl`）：

```sh
# Linux / OpenWrt / macOS（POSIX sh）
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh -s -- --install-cli
```

```powershell
# Windows（管理员权限 PowerShell）
$env:OPSLET_INSTALL_CLI = '1'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

完整参数、环境变量（`OPSLET_INSTALL_*` 与 `OPSLET_*`）、TLS 变体选择、升级与卸载说明见 [installation.zh-CN.md](./installation.zh-CN.md)。

### 方式二：手动下载发布压缩包

前往项目的 GitHub Releases 页面下载对应平台的发布压缩包（Linux `amd64` / `386` / `arm64` / `armv7` / `mipsle` / `mips` / `riscv64` 与 macOS `darwin-arm64` / `darwin-amd64` 为 `.tar.gz`，Windows `amd64` / `386` / `arm64` 为 `.zip`），解压后即可直接运行，无需额外配置运行库：

```bash
tar -xzf opslet-<version>-linux-amd64.tar.gz
```

解压后包含命令行控制端 `opsctl` 以及 3 个不同 TLS 配置的全协议受控端可执行文件（Windows 文件名带 `.exe`）：

- `opslet-<os>-<arch>-tls-none`：无 TLS，体积最小，适合内网、隧道或本机直连测试
- `opslet-<os>-<arch>-tls-builtin`：内置轻量 TLS 1.3，仅加密，不做 CA 证书链校验与 mTLS
- `opslet-<os>-<arch>-tls-mbedtls`：完整 Mbed TLS + mTLS，支持 CA 校验与双向认证，适合公网和生产环境

如需从源码自行编译、交叉编译或按单协议进一步裁剪体积，可参考 [build-and-profiles.zh-CN.md](./build-and-profiles.zh-CN.md)。

---

## 2. 启动 `opslet` 受控端（正向直连）

本节以本机正向直连为例。使用无 TLS 版本指定节点 ID、监听地址与鉴权 Token 启动受控端：

```bash
./opslet-linux-amd64-tls-none \
  --id dev-node-1 \
  --listen http://127.0.0.1:8380 \
  --token my-secret-token
```

> 启动受控端必须提供非空 `--token`（也可通过环境变量 `OPSLET_TOKEN` 或配置文件中的 `token` 字段传入）。

---

## 3. 使用 `opsctl` 操控节点

`opsctl` 会优先复用当前监听端口上的 WebSocket 通道进行实时流式交互，文件传输默认分段计算 SHA-256 校验并支持断点续传。通过环境变量传入受控端地址与 Token 后即可操作：

```bash
export OPSLET_HOST=http://127.0.0.1:8380
export OPSLET_TOKEN=my-secret-token

# 1. 查看节点信息与探测延迟
./opsctl info
./opsctl ping

# 2. 执行远程命令
./opsctl exec "uname -a"
./opsctl exec -C /tmp -e FOO=bar "echo \$FOO && pwd"

# 3. 上传与下载文件
echo "hello opslet" > /tmp/demo-src.txt
./opsctl put /tmp/demo-src.txt /tmp/demo-dst.txt --mode 0644
./opsctl get /tmp/demo-dst.txt /tmp/demo-back.txt

# 4. 进入模拟连续会话（无 PTY，自动跟踪 cwd 与本地 export）
./opsctl shell
```

除 `shell` 外，所有子命令均支持 `-j` / `--json` 输出 JSON 格式结果，方便在脚本中解析。完整命令与参数说明见 [../modules/cli.zh-CN.md](../modules/cli.zh-CN.md) 与 [../reference/cli-and-config.zh-CN.md](../reference/cli-and-config.zh-CN.md)。

---

## 4. 通过公共 MQTT Broker 快速体验（可选）

如果控制端与受控端不在同一网络且手头暂时没有自建 MQTT Broker，可以直接使用 EMQX 提供的公共测试服务器（`broker.emqx.io:1883`）进行临时联调。下面结合统一的 `OPSLET_*` 环境变量启动受控端，随机生成 `--mqtt-prefix` 以避免与他人测试冲突，并开启 `OPSLET_ENCRYPT=true` 对载荷做端到端加密（通信双方须保持一致）：

```bash
# 终端 1：生成随机前缀，设置环境变量并启动受控端
export OPSLET_NODE_ID=demo-node-01
export OPSLET_MQTT_PREFIX="opslet-demo-$(openssl rand -hex 4)"
export OPSLET_TOKEN=my-strong-secret-token
export OPSLET_ENCRYPT=true
echo "当前使用的 mqtt-prefix: $OPSLET_MQTT_PREFIX"

./opslet-linux-amd64-tls-none --mqtt mqtt://broker.emqx.io:1883
```

在另一个终端中，使用相同的 `OPSLET_NODE_ID`、`OPSLET_MQTT_PREFIX`、`OPSLET_TOKEN` 和 `OPSLET_ENCRYPT` 运行 `opsctl` 进行探活与命令执行：

```bash
# 终端 2：将 <终端 1 输出的 mqtt-prefix> 替换为上一步打印的值
export OPSLET_HOST=mqtt://broker.emqx.io:1883
export OPSLET_NODE_ID=demo-node-01
export OPSLET_MQTT_PREFIX=<终端 1 输出的 mqtt-prefix>
export OPSLET_TOKEN=my-strong-secret-token
export OPSLET_ENCRYPT=true

./opsctl ping
./opsctl exec "uname -a"
```

> **提示**：`broker.emqx.io` 为公开共享测试环境，**切勿用于生产环境**，也不要传输敏感信息；测试时请务必使用随机 `--mqtt-prefix` 与高强度 `--token`。上述示例通过 `OPSLET_ENCRYPT=true`（`ChaCha20-Poly1305`）隐藏命令、输出与文件载荷，但 Broker 仍可见连接来源、Topic 与消息时序/大小等元数据；如需 `mqtts://` 链路加密、CA 证书校验或自建 Broker，见 [deployment-modes.zh-CN.md](./deployment-modes.zh-CN.md)。

---

## 5. 使用配置文件与环境变量（可选）

`opslet` 与 `opsctl` 均支持 `-c` / `--config <path>` 加载配置文件（自动识别 JSON 或 `key=value` 格式，键名统一为 `snake_case`），以及一一对应的 `OPSLET_*` 环境变量，配置优先级为：**内置默认值 < 配置文件 < 环境变量 < 命令行参数**。

例如在生产环境中，建议将密钥和常用参数写入配置文件，避免在命令行参数中明文暴露：

```ini
# opslet.conf（key=value 格式）
node_id = dev-node-1
listen = http://127.0.0.1:8380
token = my-secret-token
```

```ini
# opsctl.conf（key=value 格式）
host = http://127.0.0.1:8380
token = my-secret-token
```

加载配置文件启动：

```bash
./opslet-linux-amd64-tls-none -c ./opslet.conf
./opsctl -c ./opsctl.conf info
```

如需在运行时临时覆盖个别参数，可直接通过环境变量或命令行参数覆盖（例如 `./opsctl -c ./opsctl.conf --timeout 10 ping`）。全部配置键与环境变量对照见 [../reference/cli-and-config.zh-CN.md](../reference/cli-and-config.zh-CN.md)。

---

## 6. 使用单文件 Web 控制台（可选）

如果习惯图形界面操作多台节点，可以配合独立仓库 `https://github.com/opslet/web-console` 提供的单文件 Web 控制台使用：

1. 在浏览器中直接打开打包后的单文件页面 `opslet-console.html`。
2. 在左侧节点列表点击新增节点，填入 `http://127.0.0.1:8380` 与 Token `my-secret-token`。
3. 连接成功后，即可在 **命令终端**、**文件传输**、**节点概览** 三个面板中管理节点。

> 跨主机在浏览器中访问受控端 HTTP 接口时，受控端默认已允许跨域（`--cors-origin` 默认 `*`）。

---

## 7. 下一步

- 反向连接控制台、自建 MQTT Broker 或多链路共存部署：查看 [deployment-modes.zh-CN.md](./deployment-modes.zh-CN.md)。
- 生产环境开启 TLS / mTLS 认证与 `--root-dir` 目录隔离：查看 [security.zh-CN.md](./security.zh-CN.md)。
- 从源码编译、交叉编译或裁剪单协议体积：查看 [build-and-profiles.zh-CN.md](./build-and-profiles.zh-CN.md)。
- 通过 Python / Node.js SDK 接入业务系统：查看 [../sdks/README.zh-CN.md](../sdks/README.zh-CN.md)。
