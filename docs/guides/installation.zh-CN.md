# 一键安装指南

[English](installation.md) | 简体中文

`opslet` 提供零额外依赖的一键安装脚本，支持标准 Linux（`systemd`，7 种架构）、OpenWrt（`procd`）、无 init 容器环境、macOS（`darwin-arm64` / `darwin-amd64`，仅安装二进制与配置）以及 Windows（`amd64` / `386` / `arm64`，原生 Windows 服务托管）。两个脚本随每次 GitHub Release 作为顶层附件同步发布，并纳入 `SHA256SUMS.txt` 校验清单。

---

## 1. 快速安装

### Linux / OpenWrt / macOS（POSIX `sh`）

```sh
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh
```

在精简 Linux 或 OpenWrt 上，可使用 `uclient-fetch`（OpenWrt 默认工具，需固件具备 HTTPS 支持，即 `libustream` + `ca-bundle`；无 HTTPS 支持时见第 6 节离线安装）或 `wget`：

```sh
# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh | sh

# 精简 Linux / 已安装完整版 wget 的环境
wget -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh | sh
```

### Windows（管理员权限 PowerShell）

```powershell
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

---

## 2. 默认行为说明

不传额外参数直接运行安装脚本时，默认执行以下操作：

- **安装组件**：仅安装 `opslet` 受控端；默认不安装 `opsctl`（可通过 `--install-cli` 或 `OPSLET_INSTALL_CLI=1` 启用）。
- **TLS 变体**：默认安装 `tls-builtin` 变体并统一命名为 `opslet`（Windows 为 `opslet.exe`），可通过 `--tls none|builtin|mbedtls` 或 `OPSLET_INSTALL_TLS` 切换。
  > `tls-builtin` 提供零外部依赖的轻量 TLS 1.3 加密，但不做 CA 证书链校验与 mTLS（支持 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 与 RSA 私钥；受限设备优先推荐 `secp256r1` EC）。若生产公网需要 CA 校验或双向认证，请显式指定 `OPSLET_INSTALL_TLS=mbedtls`。
- **完整性校验**：自动下载同版本发布压缩包与 `SHA256SUMS.txt` 并完成 SHA-256 校验后再解压安装。
- **配置文件**：
  - 路径：Linux / OpenWrt / macOS 为 `/etc/opslet/opslet.conf`，Windows 为 `%ProgramData%\opslet\opslet.conf`（使用系统默认文件创建权限）。
  - 未传入 `token` 时，自动生成 64 位十六进制随机强密钥写入配置，并在安装末尾打印一次。
  - 未传入 `listen`、`console`、`mqtt` 中的任意一项时，显式写入 `listen = http://0.0.0.0:8380`。
  - 重复执行或升级时默认保留已有 `opslet.conf`，仅在传入 `--update-config` / `-UpdateConfig` 或 `--force-config` / `-ForceConfig` 时修改。
  - 修改已有 `opslet.conf` 前，脚本自动在同目录生成时间戳备份（`<配置文件>.bak.<年月日时分秒>`）。
- **二进制目录**：标准 Linux / macOS 为 `/usr/local/bin`，OpenWrt 为 `/usr/bin`，Windows 为 `%ProgramFiles%\opslet`（默认加入系统 `PATH`）。
- **服务托管**：
  - **Linux（`systemd`）**：注册并启动 `opslet.service`，默认以 `root` 运行（可通过 `--user` / `OPSLET_INSTALL_USER` 指定其他账号，不存在时自动创建系统账号）。
  - **OpenWrt（`procd`）**：写入、启用并重启 `/etc/init.d/opslet`。
  - **Windows**：注册并启动名为 `opslet` 的原生 Windows 服务（通过 `--win-service` 接入 SCM，开机自动启动，首次创建以 `LocalSystem` 运行，依赖 `Tcpip`，异常崩溃或非零退出时自动重启）。若宿主机存在旧版脚本创建的同名根路径计划任务，安装/升级时会自动停止并清理以平滑迁移。
  - **macOS（`darwin-arm64` / `darwin-amd64`）**：仅完成二进制与配置文件落盘，不注册 `launchd` 系统服务（`INIT_SYSTEM=none`），并打印手动启动命令。
  - **容器 / 无 init 环境**：完成二进制与配置文件落盘，并打印手动启动命令。

---

## 3. 常用安装示例

### 安装 `opslet` + `opsctl`（Mbed TLS + 反向 WebSocket / MQTT 接入）

Linux（通过环境变量控制，接入反向 WebSocket）：

```sh
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sudo env \
    OPSLET_INSTALL_TLS=mbedtls \
    OPSLET_INSTALL_CLI=1 \
    OPSLET_NODE_ID=edge-01 \
    OPSLET_CONSOLE=wss://console.example.com:8443/v1/agent/ws \
    OPSLET_TLS_CLIENT_CA=/etc/opslet/ca.pem \
    OPSLET_TOKEN=replace-with-strong-token \
    sh
```

Linux（通过 `sh -s --` 传递参数，指定 `systemd` 低权限用户并接入 MQTT）：

```sh
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sudo sh -s -- \
    --tls mbedtls \
    --install-cli \
    --user opslet \
    --node-id edge-01 \
    --mqtt mqtts://broker.example.com:8883 \
    --tls-client-ca /etc/opslet/ca.pem \
    --token replace-with-strong-token
```

OpenWrt（默认 `root` 执行，使用 `uclient-fetch`，无需 `sudo`；仅安装受控端，如需同时安装 `opsctl` 可追加 `--install-cli`；`procd` 下忽略 `--user`，在线下载需固件支持 HTTPS，否则见第 6 节离线安装）：

```sh
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- \
    --tls mbedtls \
    --node-id router-01 \
    --mqtt mqtts://broker.example.com:8883 \
    --tls-client-ca /etc/opslet/ca.pem \
    --token replace-with-strong-token
```

Windows（通过环境变量配合 `irm | iex`）：

```powershell
$env:OPSLET_INSTALL_TLS = 'mbedtls'
$env:OPSLET_INSTALL_CLI = '1'
$env:OPSLET_NODE_ID = 'win-node-01'
$env:OPSLET_CONSOLE = 'wss://console.example.com:8443/v1/agent/ws'
$env:OPSLET_TLS_CLIENT_CA = 'C:\ProgramData\opslet\ca.pem'
$env:OPSLET_TOKEN = 'replace-with-strong-token'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

### 仅安装 `opsctl` 控制端（免受控端、免 root/管理员）

Linux / macOS（安装到 `~/.local/bin`）：

```sh
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --no-agent --install-cli --bin-dir "$HOME/.local/bin"
```

Windows（安装到 `%LOCALAPPDATA%\opslet\bin`，普通用户即可执行）：

```powershell
$env:OPSLET_INSTALL_AGENT = '0'
$env:OPSLET_INSTALL_CLI = '1'
$env:OPSLET_INSTALL_ADD_PATH = '0'
$env:OPSLET_INSTALL_BIN_DIR = "$env:LOCALAPPDATA\opslet\bin"
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

### 预览安装计划（`--dry-run`）

```sh
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --dry-run --tls mbedtls --install-cli
```

---

## 4. 参数与环境变量参考

所有选项均同时支持环境变量与命令行参数，优先级为：**脚本默认值 < 环境变量 < 命令行参数**。布尔型环境变量不区分大小写地接受 `1`/`0`/`true`/`false`/`yes`/`no`/`on`/`off`。

### 4.1 安装行为控制项（`OPSLET_INSTALL_*`）

| 环境变量 | `install.sh` 参数 | `install.ps1` 参数 | 默认值与说明 |
| :--- | :--- | :--- | :--- |
| `OPSLET_INSTALL_VERSION` | `--version <ver>` | `-Version <ver>` | `latest`；可指定发布标签（如 `v0.1.0`） |
| `OPSLET_INSTALL_TLS` | `--tls <variant>` | `-Tls <variant>` | `builtin`；可选 `none`、`builtin`、`mbedtls` |
| `OPSLET_INSTALL_AGENT` | `--install-agent` / `--no-agent` | `-InstallAgent` / `-NoAgent` | `1`；是否安装 `opslet` 受控端 |
| `OPSLET_INSTALL_CLI` | `--install-cli` / `--no-cli` | `-InstallCli` / `-NoCli` | `0`；是否安装 `opsctl` 控制端 |
| `OPSLET_INSTALL_BIN_DIR` | `--bin-dir <dir>` | `-BinDir <dir>` | `/usr/local/bin`（Linux/macOS）、`/usr/bin`（OpenWrt）、`%ProgramFiles%\opslet`（Windows） |
| `OPSLET_INSTALL_CONFIG` | `--config <path>` | `-Config <path>` | `/etc/opslet/opslet.conf`（Linux/OpenWrt/macOS）、`%ProgramData%\opslet\opslet.conf`（Windows） |
| `OPSLET_INSTALL_UPDATE_CONFIG` | `--update-config` | `-UpdateConfig` | `0`；跳过下载，对已有 `key=value` 配置增量合并（先生成时间戳备份）并重启服务 |
| `OPSLET_INSTALL_UNSET` | `--unset <keys>` | `-Unset <keys>` | 空；配合 `--update-config` 删除逗号分隔的 `snake_case` 配置键（`install.sh` 支持重复传 `--unset`，`install.ps1` 使用 `-Unset a,b`） |
| `OPSLET_INSTALL_FORCE_CONFIG` | `--force-config` | `-ForceConfig` | `0`；备份旧配置并强制重写（未传 `--token`/`OPSLET_TOKEN` 时自动沿用旧配置中的 `token`） |
| `OPSLET_INSTALL_SERVICE` | `--service` / `--no-service` | `-Service` / `-NoService` | 安装受控端或 `--update-config` 时默认 `1`（Linux/OpenWrt/Windows 控制服务托管与重启，macOS 自动跳过），否则为 `0` |
| `OPSLET_INSTALL_SERVICE_NAME` | `--service-name <name>` | `-ServiceName <name>` | `opslet`；`systemd` 单元、`procd` 脚本或 Windows 服务名称 |
| `OPSLET_INSTALL_USER` | `--user <name>` | — | `root`；`systemd` 服务运行用户（不存在时自动创建） |
| `OPSLET_INSTALL_BASE_URL` | `--base-url <url>` | `-BaseUrl <url>` | `https://github.com/opslet/opslet/releases`；自定义镜像或内网源基址 |
| `OPSLET_INSTALL_ARCHIVE` | `--archive <path>` | `-Archive <path>` | 空；指定本地 `.tar.gz` / `.zip` 发布包执行离线安装 |
| `OPSLET_INSTALL_SKIP_VERIFY` | `--skip-verify` | `-SkipVerify` | `0`；跳过远端 `SHA256SUMS.txt` 校验 |
| `OPSLET_INSTALL_INSECURE` | `--insecure` | `-Insecure` | `0`；跳过安装脚本下载阶段的 HTTPS 证书校验（不会写入 `opslet.conf` 的 `tls_insecure`） |
| `OPSLET_INSTALL_ADD_PATH` | — | `-AddPath` / `-NoPath` | `1`（仅 Windows）；是否将安装目录加入系统 `PATH` |
| `OPSLET_INSTALL_UNINSTALL` | `--uninstall` | `-Uninstall` | `0`；停止并删除服务及已安装二进制 |
| `OPSLET_INSTALL_PURGE` | `--purge` | `-Purge` | `0`；配合卸载一并删除配置文件、`<config>.bak.*` 备份及空配置目录 |
| `OPSLET_INSTALL_DRY_RUN` | `--dry-run` | `-DryRun` | `0`；仅打印执行计划，不修改系统 |

### 4.2 受控端运行配置项（复用 `OPSLET_*`）

安装脚本直接复用 `opslet` 标准的 `OPSLET_*` 环境变量及对应命令行选项写入 `opslet.conf`：

| 环境变量 | `install.sh` 参数 | `install.ps1` 参数 | 配置文件键 |
| :--- | :--- | :--- | :--- |
| `OPSLET_TOKEN` | `--token <str>` | `-Token <str>` | `token`（未指定时自动生成 64 位随机密钥） |
| `OPSLET_NODE_ID` | `--id`、`--node-id <str>` | `-NodeId <str>` | `node_id` |
| `OPSLET_LISTEN` | `--listen <url>` | `-Listen <url>` | `listen`（三类传输均未指定时默认写入 `http://0.0.0.0:8380`） |
| `OPSLET_CONSOLE` | `--console <url>` | `-Console <url>` | `console` |
| `OPSLET_MQTT` | `--mqtt <url>` | `-Mqtt <url>` | `mqtt` |
| `OPSLET_MQTT_USER` | `--mqtt-user <str>` | `-MqttUser <str>` | `mqtt_user` |
| `OPSLET_MQTT_PASS` | `--mqtt-pass <str>` | `-MqttPass <str>` | `mqtt_pass` |
| `OPSLET_MQTT_PREFIX` | `--mqtt-prefix <str>` | `-MqttPrefix <str>` | `mqtt_prefix` |
| `OPSLET_ROOT_DIR` | `--root-dir <dir>` | `-RootDir <dir>` | `root_dir` |
| `OPSLET_DNS` | `--dns <addr>` | `-Dns <addr>` | `dns` |
| `OPSLET_LOG_LEVEL` | `--log-level <level>` | `-LogLevel <level>` | `log_level` |
| `OPSLET_CORS_ORIGIN` | `--cors-origin <str>` | `-CorsOrigin <str>` | `cors_origin` |
| `OPSLET_TLS_SERVER_CERT` | `--tls-server-cert <path>` | `-TlsServerCert <path>` | `tls_server_cert` |
| `OPSLET_TLS_SERVER_KEY` | `--tls-server-key <path>` | `-TlsServerKey <path>` | `tls_server_key` |
| `OPSLET_TLS_SERVER_CA` | `--tls-server-ca <path>` | `-TlsServerCa <path>` | `tls_server_ca` |
| `OPSLET_TLS_CLIENT_CA` | `--tls-client-ca <path>` | `-TlsClientCa <path>` | `tls_client_ca` |
| `OPSLET_TLS_CLIENT_CERT` | `--tls-client-cert <path>` | `-TlsClientCert <path>` | `tls_client_cert` |
| `OPSLET_TLS_CLIENT_KEY` | `--tls-client-key <path>` | `-TlsClientKey <path>` | `tls_client_key` |
| `OPSLET_TLS_INSECURE` | `--tls-insecure` / `--no-tls-insecure` | `-TlsInsecure` / `-NoTlsInsecure` | `tls_insecure` |
| `OPSLET_ENCRYPT` | `--encrypt` / `--no-encrypt` | `-Encrypt` / `-NoEncrypt` | `encrypt` |

全部配置键含义与校验约束见 [../reference/cli-and-config.zh-CN.md](../reference/cli-and-config.zh-CN.md)。

---

## 5. 服务管理命令

- **Linux（`systemd`）**：
  ```sh
  sudo systemctl status opslet
  sudo systemctl reload opslet    # 进程内 SIGHUP 热重载（保持 PID，预检防失联）
  sudo systemctl restart opslet   # 完整重启进程（升级二进制后使用）
  sudo journalctl -u opslet -f
  ```
- **OpenWrt（`procd`）**：
  ```sh
  /etc/init.d/opslet status
  /etc/init.d/opslet reload       # 通过 procd_send_signal 发送 SIGHUP 进程内热重载
  /etc/init.d/opslet restart      # 完整重启进程
  logread -e opslet
  ```
- **跨平台统一远程热重载与远程重启（Linux / OpenWrt / Windows / 容器）**：
  ```sh
  # 仅修改配置（进程内热重载，PID 不变，带 60 秒自动回滚保护）：
  opsctl -H <host> -t <old_token> reload --confirm-timeout 60
  opsctl -H <host> -t <new_token> --encrypt reload --confirm

  # 替换磁盘上的二进制后，触发带预检的远程重启：
  opsctl -H <host> -t <token> restart
  ```
  完整跨平台二进制升级编排（Linux 原地替换与软链切换、Windows 同卷重命名与 SCM 恢复、升程序 + 开加密两步法，以及为何不内置自升级）详见 [远程升级指南](./upgrade.zh-CN.md)。
- **Windows（Windows 服务）**：
  ```powershell
  Get-Service -Name opslet
  Start-Service -Name opslet
  Stop-Service -Name opslet
  Restart-Service -Name opslet
  # 查看服务启动失败或运行期致命错误（写入 Windows Application 事件日志）：
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'opslet' } -MaxEvents 20
  ```
  如需在 Windows 前台查看实时日志排障，可先停止服务后手动启动：
  ```powershell
  & "$env:ProgramFiles\opslet\opslet.exe" -c "$env:ProgramData\opslet\opslet.conf"
  ```

---

## 6. 修改配置、升级、自定义镜像与离线安装

- **增量修改配置（免重新下载）**：传入 `--update-config`（`-UpdateConfig` / `OPSLET_INSTALL_UPDATE_CONFIG=1`），仅更新或删除指定配置键，保留注释及其他已有配置（包括原 `token`），自动在同目录备份旧文件（`<配置文件>.bak.<年月日时分秒>`）并重启服务：
  ```sh
  # Linux：保留原 token，移除默认 listen 并切换为反向 WebSocket
  curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
    | sudo sh -s -- --update-config --unset listen --console wss://console.example.com:8443/v1/agent/ws

  # OpenWrt
  uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
    | sh -s -- --update-config --unset listen --console wss://console.example.com:8443/v1/agent/ws
  ```
  ```powershell
  # Windows（管理员 PowerShell）：仅调整日志级别并重启服务
  $env:OPSLET_INSTALL_UPDATE_CONFIG = '1'
  $env:OPSLET_LOG_LEVEL = 'debug'
  irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
  Remove-Item Env:OPSLET_INSTALL_UPDATE_CONFIG, Env:OPSLET_LOG_LEVEL -ErrorAction SilentlyContinue
  ```
  命令行下也可通过传空值清除单键（如 `--listen ""`），或用 `--unset listen,cors_origin`（`OPSLET_INSTALL_UNSET=listen,cors_origin`）一次清除多个键。
- **整文件重写配置**：安装时传入 `--force-config`（`-ForceConfig`）会先备份旧配置再重写整个 `opslet.conf`；若未显式传入 `--token` / `OPSLET_TOKEN`，脚本自动继承旧 `key=value` 配置中的 `token`，避免误重置密钥。
- **原地升级**：重新执行安装脚本（可配合 `--version <tag>` 指定版本或 `--tls mbedtls` 切换 TLS 变体）。脚本会自动替换二进制文件（Windows 会先停止已有服务及占用进程、自动清理同名旧版计划任务，并就地更新服务配置且保留自定义服务账号）、保留现有 `opslet.conf` 并重启服务。
- **自定义镜像 / 内网源**：传入 `--base-url <url>`（或 `OPSLET_INSTALL_BASE_URL`），目标地址按 `<base-url>/download/<version>/opslet-<version>-<os>-<arch>.<ext>` 与 `SHA256SUMS.txt` 提供文件即可。若静态镜像不支持 `/latest` 重定向，需同时指定 `--version <tag>`。
- **自签证书内网源 / 缺少 CA 根证书的精简设备**：仅建议在可信内网且不便安装 CA 证书时使用，传入 `--insecure`（`-Insecure` / `OPSLET_INSTALL_INSECURE=1`）跳过安装脚本下载阶段的 HTTPS 校验（外层拉取脚本本身需配合 `-k` / `--no-check-certificate` / `-SkipCertificateCheck`）。该选项不会影响 `opslet.conf` 中的 `tls_insecure`：
  ```sh
  # Linux（curl）
  curl -fsSLk https://mirror.internal/opslet/releases/latest/download/install.sh \
    | sudo sh -s -- --insecure --base-url https://mirror.internal/opslet/releases

  # OpenWrt（uclient-fetch）
  uclient-fetch --no-check-certificate -qO- https://mirror.internal/opslet/releases/latest/download/install.sh \
    | sh -s -- --insecure --base-url https://mirror.internal/opslet/releases

  # 精简 Linux（wget）
  wget --no-check-certificate -qO- https://mirror.internal/opslet/releases/latest/download/install.sh \
    | sh -s -- --insecure --base-url https://mirror.internal/opslet/releases
  ```
  ```powershell
  # Windows（PowerShell 7+）
  $env:OPSLET_INSTALL_INSECURE = '1'
  $env:OPSLET_INSTALL_BASE_URL = 'https://mirror.internal/opslet/releases'
  irm -SkipCertificateCheck https://mirror.internal/opslet/releases/latest/download/install.ps1 | iex
  Remove-Item Env:OPSLET_INSTALL_INSECURE, Env:OPSLET_INSTALL_BASE_URL -ErrorAction SilentlyContinue
  ```
  在 Windows PowerShell 5.1 下（`Invoke-RestMethod` 不支持 `-SkipCertificateCheck`），可先下载脚本到本地（如 `curl.exe -fsSLk -o install.ps1 https://mirror.internal/opslet/releases/latest/download/install.ps1`），再执行 `.\install.ps1 -Insecure -BaseUrl https://mirror.internal/opslet/releases`。
- **离线归档安装**：将发布压缩包拷贝至目标主机后，通过 `--archive <path>`（或 `OPSLET_INSTALL_ARCHIVE`）直接安装（OpenWrt 默认以 `root` 运行，无需 `sudo`）：
  ```sh
  sh install.sh --archive ./opslet-v0.1.0-linux-mipsle.tar.gz --tls builtin
  ```

---

## 7. 卸载

卸载服务与已安装二进制文件（默认保留 `opslet.conf`）：

```sh
# Linux / macOS
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh -s -- --uninstall

# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh | sh -s -- --uninstall
```

```powershell
# Windows（管理员 PowerShell）
$env:OPSLET_INSTALL_UNINSTALL = '1'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
Remove-Item Env:OPSLET_INSTALL_UNINSTALL -ErrorAction SilentlyContinue
```

如需连同配置文件、`<config>.bak.*` 备份及空配置目录一并清理，额外传入 `--purge`（`OPSLET_INSTALL_PURGE=1`）：

```sh
# Linux / macOS
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh -s -- --uninstall --purge

# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh | sh -s -- --uninstall --purge
```

```powershell
# Windows（管理员 PowerShell）
$env:OPSLET_INSTALL_UNINSTALL = '1'
$env:OPSLET_INSTALL_PURGE = '1'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
Remove-Item Env:OPSLET_INSTALL_UNINSTALL, Env:OPSLET_INSTALL_PURGE -ErrorAction SilentlyContinue
```

### 卸载自定义路径安装与仅 `opsctl` 安装

若安装时自定义了 `--bin-dir`、`--service-name` 或 `--config`，卸载时传入相同参数即可。仅在用户目录安装 `opsctl`（无系统服务）时，卸载同样无需 `root` 或管理员权限：

```sh
# Linux / macOS（移除 ~/.local/bin 中的 opsctl）
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --uninstall --bin-dir "$HOME/.local/bin"
```

```powershell
# Windows（移除 %LOCALAPPDATA%\opslet\bin 中的 opsctl.exe）
$env:OPSLET_INSTALL_UNINSTALL = '1'
$env:OPSLET_INSTALL_BIN_DIR = "$env:LOCALAPPDATA\opslet\bin"
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
Remove-Item Env:OPSLET_INSTALL_UNINSTALL, Env:OPSLET_INSTALL_BIN_DIR -ErrorAction SilentlyContinue
```

若是手动解压发布压缩包运行（未通过安装脚本注册系统服务），停止进程后直接删除解压目录及自行创建的配置文件即可。

---

## 8. 发布资产与二进制程序说明

每次 GitHub Release 发布以下顶层资产：

| 发布资产 | 说明 |
| :--- | :--- |
| `install.sh` | Linux / OpenWrt / macOS 一键安装与卸载脚本（POSIX `sh`） |
| `install.ps1` | Windows 一键安装与卸载脚本（PowerShell） |
| `SHA256SUMS.txt` | 同版本所有发布压缩包与安装脚本的 SHA-256 校验清单 |
| `opslet-<version>-<os>-<arch>.tar.gz` | Linux 静态 musl（`amd64` / `386` / `arm64` / `armv7` / `mipsle` / `mips` / `riscv64`）与 macOS（`darwin-arm64` / `darwin-amd64`）独立发布压缩包 |
| `opslet-<version>-windows-<arch>.zip` | Windows（`amd64` / `386` / `arm64`）独立发布压缩包 |

每个发布压缩包平铺包含 4 个独立可执行文件（另附许可与第三方声明文件；Linux musl 为全静态二进制，Windows 与 macOS 仅依赖操作系统库并静态链接 Mbed TLS）：

| 压缩包内文件（Windows 带 `.exe`） | 用途与适用场景 |
| :--- | :--- |
| `opsctl` | 全功能命令行控制端（静态链接 Mbed TLS + mTLS）；按 URL 协议自动适配明文与加密受控端，可对接下方全部 `opslet` 变体 |
| `opslet-<os>-<arch>-tls-none` | 全协议受控端（无 TLS）；体积最小，适合内网、隧道或由反向代理终结 TLS 的场景 |
| `opslet-<os>-<arch>-tls-builtin` | 全协议受控端（内置轻量 TLS 1.3，零外部依赖）；仅加密，不做 CA 证书链校验或 mTLS（支持 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 与 RSA 私钥） |
| `opslet-<os>-<arch>-tls-mbedtls` | 全协议受控端（完整 Mbed TLS + mTLS）；支持 CA / SAN 校验与双向认证，适合公网与生产环境 |

如需更小体积的单协议裁剪版本（如 `direct` / `edge-http` / `edge-ws` / `iot-mqtt`），见[编译与裁剪](./build-and-profiles.zh-CN.md)。
