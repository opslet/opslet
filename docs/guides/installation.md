# One-Click Installation Guide

English | [简体中文](installation.zh-CN.md)

`opslet` provides zero-dependency installation scripts for Linux (`systemd`, 7 architectures), OpenWrt (`procd`), init-less containers, macOS (`darwin-arm64` / `darwin-amd64`, binaries & config only), and Windows (`amd64` / `386` / `arm64`, with native Windows Service supervision). Both scripts are published as top-level assets alongside each GitHub Release and included in `SHA256SUMS.txt`.

---

## 1. Quick Installation

### Linux / OpenWrt / macOS (POSIX `sh`)

```sh
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh
```

On minimal Linux or OpenWrt, use `uclient-fetch` (default on OpenWrt; requires HTTPS support in firmware, i.e., `libustream` + `ca-bundle`—for minimal firmware without HTTPS, see Section 6 offline installation) or `wget`:

```sh
# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh | sh

# Minimal Linux / environments with full wget
wget -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh | sh
```

### Windows (Elevated PowerShell)

```powershell
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

---

## 2. Default Behavior

Running either installer without extra options performs the following steps:

- **Components**: Installs the `opslet` agent only (`opsctl` is not installed by default; enable with `--install-cli` / `OPSLET_INSTALL_CLI=1`).
- **TLS variant**: Installs the `tls-builtin` variant as `opslet` (or `opslet.exe` on Windows). Switch with `--tls none|builtin|mbedtls` or `OPSLET_INSTALL_TLS`.
  > `tls-builtin` provides lightweight TLS 1.3 encryption without CA chain verification or mTLS (supports `secp256r1` EC and RSA keys in SEC1 / PKCS#1 / PKCS#8; `secp256r1` EC is recommended on constrained devices). For public networks that require CA verification or mTLS, install the `mbedtls` variant (`OPSLET_INSTALL_TLS=mbedtls`).
- **Integrity check**: Downloads the release archive and `SHA256SUMS.txt` and verifies the SHA-256 digest before extracting.
- **Configuration file**:
  - Path: `/etc/opslet/opslet.conf` on Linux/OpenWrt/macOS, `%ProgramData%\opslet\opslet.conf` on Windows (created with the system's default file permissions).
  - If `token` is not supplied, generates a random 64-character hex token, writes it to `opslet.conf`, and prints it once at the end of installation.
  - If none of `listen`, `console`, or `mqtt` is supplied, writes `listen = http://0.0.0.0:8380`.
  - On re-runs or upgrades, existing `opslet.conf` is preserved unless `--update-config` / `-UpdateConfig` or `--force-config` / `-ForceConfig` is passed.
  - Whenever an existing `opslet.conf` is modified (`--update-config` or `--force-config`), the previous file is backed up in the same directory as `<config>.bak.<YYYYMMDDHHMMSS>`.
- **Binary path**: `/usr/local/bin` on standard Linux/macOS, `/usr/bin` on OpenWrt, and `%ProgramFiles%\opslet` on Windows (added to system `PATH` by default).
- **Service supervision**:
  - **Linux (`systemd`)**: Registers and starts `opslet.service`, running as `root` by default (override with `--user` / `OPSLET_INSTALL_USER`; non-existent accounts are created automatically as system users).
  - **OpenWrt (`procd`)**: Installs, enables, and restarts `/etc/init.d/opslet`.
  - **Windows**: Registers and starts a native Windows Service named `opslet` (`--win-service`, `Automatic` startup, `LocalSystem` on initial creation, `Tcpip` dependency, automatic restart on failure and non-zero exit). If a legacy root Scheduled Task with the same name exists from an older installation, the installer automatically stops and removes it during migration.
  - **macOS (`darwin-arm64` / `darwin-amd64`)**: Installs binaries and config file without registering a `launchd` service (`INIT_SYSTEM=none`), then prints the manual startup command.
  - **Containers / init-less hosts**: Installs the binary and config file, then prints the manual startup command.

---

## 3. Common Installation Examples

### Install `opslet` + `opsctl` with Mbed TLS and Reverse WebSocket / MQTT

Linux (environment variables, Reverse WebSocket):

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

Linux (CLI options via `sh -s --`, dedicated `systemd` low-privilege user and MQTT):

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

OpenWrt (runs as `root` by default using `uclient-fetch`, no `sudo`; installs agent only—add `--install-cli` if `opsctl` is also needed; `--user` is ignored under `procd`, and online download requires HTTPS support in firmware—otherwise see Section 6 offline installation):

```sh
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- \
    --tls mbedtls \
    --node-id router-01 \
    --mqtt mqtts://broker.example.com:8883 \
    --tls-client-ca /etc/opslet/ca.pem \
    --token replace-with-strong-token
```

Windows (environment variables with `irm | iex`):

```powershell
$env:OPSLET_INSTALL_TLS = 'mbedtls'
$env:OPSLET_INSTALL_CLI = '1'
$env:OPSLET_NODE_ID = 'win-node-01'
$env:OPSLET_CONSOLE = 'wss://console.example.com:8443/v1/agent/ws'
$env:OPSLET_TLS_CLIENT_CA = 'C:\ProgramData\opslet\ca.pem'
$env:OPSLET_TOKEN = 'replace-with-strong-token'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

### Install `opsctl` Only (No Agent, No Root Required)

Linux / macOS (into `~/.local/bin`):

```sh
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --no-agent --install-cli --bin-dir "$HOME/.local/bin"
```

Windows (into `%LOCALAPPDATA%\opslet\bin`, no elevation required):

```powershell
$env:OPSLET_INSTALL_AGENT = '0'
$env:OPSLET_INSTALL_CLI = '1'
$env:OPSLET_INSTALL_ADD_PATH = '0'
$env:OPSLET_INSTALL_BIN_DIR = "$env:LOCALAPPDATA\opslet\bin"
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

### Preview Changes (`--dry-run`)

```sh
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --dry-run --tls mbedtls --install-cli
```

---

## 4. Options & Environment Variables

Every option can be controlled via environment variables or CLI flags. Precedence is: **built-in defaults < environment variables < CLI flags**. Boolean environment variables accept `1`/`0`/`true`/`false`/`yes`/`no`/`on`/`off` (case-insensitive).

### 4.1 Installer Control Options (`OPSLET_INSTALL_*`)

| Environment Variable | `install.sh` Option | `install.ps1` Parameter | Default & Description |
| :--- | :--- | :--- | :--- |
| `OPSLET_INSTALL_VERSION` | `--version <ver>` | `-Version <ver>` | `latest`; release tag such as `v0.1.0` |
| `OPSLET_INSTALL_TLS` | `--tls <variant>` | `-Tls <variant>` | `builtin`; allowed values: `none`, `builtin`, `mbedtls` |
| `OPSLET_INSTALL_AGENT` | `--install-agent` / `--no-agent` | `-InstallAgent` / `-NoAgent` | `1`; install `opslet` agent |
| `OPSLET_INSTALL_CLI` | `--install-cli` / `--no-cli` | `-InstallCli` / `-NoCli` | `0`; install `opsctl` CLI |
| `OPSLET_INSTALL_BIN_DIR` | `--bin-dir <dir>` | `-BinDir <dir>` | `/usr/local/bin` (Linux/macOS), `/usr/bin` (OpenWrt), `%ProgramFiles%\opslet` (Windows) |
| `OPSLET_INSTALL_CONFIG` | `--config <path>` | `-Config <path>` | `/etc/opslet/opslet.conf` (Linux/OpenWrt/macOS), `%ProgramData%\opslet\opslet.conf` (Windows) |
| `OPSLET_INSTALL_UPDATE_CONFIG` | `--update-config` | `-UpdateConfig` | `0`; skip download, incrementally update existing `key=value` config (with timestamped backup), and restart service |
| `OPSLET_INSTALL_UNSET` | `--unset <keys>` | `-Unset <keys>` | Empty; with `--update-config`, remove comma-separated `snake_case` keys (`install.sh` `--unset` is repeatable; `install.ps1` takes `-Unset a,b`) |
| `OPSLET_INSTALL_FORCE_CONFIG` | `--force-config` | `-ForceConfig` | `0`; back up and overwrite existing config (reuses existing `token` if `--token`/`OPSLET_TOKEN` is omitted) |
| `OPSLET_INSTALL_SERVICE` | `--service` / `--no-service` | `-Service` / `-NoService` | `1` when installing agent or running `--update-config` (controls service restart on Linux/OpenWrt/Windows; skipped on macOS), `0` otherwise |
| `OPSLET_INSTALL_SERVICE_NAME` | `--service-name <name>` | `-ServiceName <name>` | `opslet`; `systemd` unit, `procd` script, or Windows Service name |
| `OPSLET_INSTALL_USER` | `--user <name>` | — | `root`; `systemd` service user (auto-created if missing) |
| `OPSLET_INSTALL_BASE_URL` | `--base-url <url>` | `-BaseUrl <url>` | `https://github.com/opslet/opslet/releases`; custom mirror or internal release host |
| `OPSLET_INSTALL_ARCHIVE` | `--archive <path>` | `-Archive <path>` | Empty; offline installation from a local `.tar.gz` / `.zip` archive |
| `OPSLET_INSTALL_SKIP_VERIFY` | `--skip-verify` | `-SkipVerify` | `0`; skip remote `SHA256SUMS.txt` verification |
| `OPSLET_INSTALL_INSECURE` | `--insecure` | `-Insecure` | `0`; skip HTTPS certificate verification when downloading release files (does not set agent `tls_insecure` in `opslet.conf`) |
| `OPSLET_INSTALL_ADD_PATH` | — | `-AddPath` / `-NoPath` | `1` (Windows only); add `BinDir` to system `PATH` |
| `OPSLET_INSTALL_UNINSTALL` | `--uninstall` | `-Uninstall` | `0`; stop/remove service and installed binaries |
| `OPSLET_INSTALL_PURGE` | `--purge` | `-Purge` | `0`; with uninstall, also remove config file, `<config>.bak.*` backups, and empty config dir |
| `OPSLET_INSTALL_DRY_RUN` | `--dry-run` | `-DryRun` | `0`; print planned actions without changing the system |

### 4.2 Agent Configuration Options (`OPSLET_*`)

The installer reuses `opslet`'s standard `OPSLET_*` environment variables (and matching CLI flags) to populate `opslet.conf`:

| Environment Variable | `install.sh` Option | `install.ps1` Parameter | Config Key |
| :--- | :--- | :--- | :--- |
| `OPSLET_TOKEN` | `--token <str>` | `-Token <str>` | `token` (random 64-hex if unset) |
| `OPSLET_NODE_ID` | `--id`, `--node-id <str>` | `-NodeId <str>` | `node_id` |
| `OPSLET_LISTEN` | `--listen <url>` | `-Listen <url>` | `listen` (defaults to `http://0.0.0.0:8380` when all transports are unset) |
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

For full configuration semantics and validation rules, see [../reference/cli-and-config.md](../reference/cli-and-config.md).

---

## 5. Service Management

- **Linux (`systemd`)**:
  ```sh
  sudo systemctl status opslet
  sudo systemctl reload opslet    # in-process SIGHUP reload (keeps PID, pre-validates config)
  sudo systemctl restart opslet   # full process restart (use after binary upgrade)
  sudo journalctl -u opslet -f
  ```
- **OpenWrt (`procd`)**:
  ```sh
  /etc/init.d/opslet status
  /etc/init.d/opslet reload       # in-process SIGHUP reload via procd_send_signal
  /etc/init.d/opslet restart      # full process restart
  logread -e opslet
  ```
- **Cross-platform remote reload & restart (Linux / OpenWrt / Windows / Docker)**:
  ```sh
  # Config-only change (in-process, PID unchanged, 60s auto-rollback safety net):
  opsctl -H <host> -t <old_token> reload --confirm-timeout 60
  opsctl -H <host> -t <new_token> --encrypt reload --confirm

  # After replacing the binary on disk, trigger a preflighted remote restart:
  opsctl -H <host> -t <token> restart
  ```
  For full cross-platform binary upgrade steps (Linux `mv`/symlink switch, Windows same-volume rename + SCM recovery, two-step encryption migration, and why self-upgrade is not built in), see [Remote Upgrade Guide](./upgrade.md).
- **Windows (Windows Service)**:
  ```powershell
  Get-Service -Name opslet
  Start-Service -Name opslet
  Stop-Service -Name opslet
  Restart-Service -Name opslet
  # Inspect startup or fatal service errors recorded in the Application Event Log:
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'opslet' } -MaxEvents 20
  ```
  To inspect live foreground logs on Windows, stop the service and run:
  ```powershell
  & "$env:ProgramFiles\opslet\opslet.exe" -c "$env:ProgramData\opslet\opslet.conf"
  ```

---

## 6. Updating Configuration, Upgrades, Mirrors & Offline Installation

- **Incremental config update (no download)**: Pass `--update-config` (`-UpdateConfig` / `OPSLET_INSTALL_UPDATE_CONFIG=1`) to update specific keys in an existing `key=value` `opslet.conf`, keep all other settings (including your `token` and comments), automatically save a timestamped backup (`<config>.bak.<YYYYMMDDHHMMSS>`), and restart the service:
  ```sh
  # Linux: keep existing token, switch from default listen to reverse WebSocket
  curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
    | sudo sh -s -- --update-config --unset listen --console wss://console.example.com:8443/v1/agent/ws

  # OpenWrt
  uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
    | sh -s -- --update-config --unset listen --console wss://console.example.com:8443/v1/agent/ws
  ```
  ```powershell
  # Windows (elevated PowerShell): update log level only
  $env:OPSLET_INSTALL_UPDATE_CONFIG = '1'
  $env:OPSLET_LOG_LEVEL = 'debug'
  irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
  Remove-Item Env:OPSLET_INSTALL_UPDATE_CONFIG, Env:OPSLET_LOG_LEVEL -ErrorAction SilentlyContinue
  ```
  On CLI you can also clear a single key by passing an empty value (e.g. `--listen ""`) or remove multiple keys via `--unset listen,cors_origin` (`OPSLET_INSTALL_UNSET=listen,cors_origin`).
- **Full config rewrite**: Pass `--force-config` (`-ForceConfig`) during installation to back up and rewrite `opslet.conf` from scratch; if `--token` / `OPSLET_TOKEN` is omitted, the existing `token` from the previous `key=value` config is preserved automatically.
- **Upgrade in place**: Re-run the installer (optionally pinning `--version <tag>` or switching `--tls mbedtls`). Binaries are replaced cleanly (on Windows the existing service and `opslet.exe` process are stopped first, any legacy Scheduled Task with the same name is removed, and the service configuration is updated in place while preserving any custom service account), the existing `opslet.conf` is preserved, and the service is restarted.
- **Custom mirror / internal server**: Pass `--base-url <url>` (or `OPSLET_INSTALL_BASE_URL`) pointing to a host mirroring `<base-url>/download/<version>/opslet-<version>-<os>-<arch>.<ext>` and `SHA256SUMS.txt`. When using a static mirror without `/latest` redirect support, pass `--version <tag>` explicitly.
- **Self-signed HTTPS mirrors / minimal hosts without CA bundles**: Only in trusted networks where installing CA certificates is impractical, pass `--insecure` (`-Insecure` / `OPSLET_INSTALL_INSECURE=1`) to skip HTTPS certificate verification during installer downloads (and add `-k` / `--no-check-certificate` / `-SkipCertificateCheck` to the outer command fetching the script itself). This does not modify `tls_insecure` in `opslet.conf`:
  ```sh
  # Linux (curl)
  curl -fsSLk https://mirror.internal/opslet/releases/latest/download/install.sh \
    | sudo sh -s -- --insecure --base-url https://mirror.internal/opslet/releases

  # OpenWrt (uclient-fetch)
  uclient-fetch --no-check-certificate -qO- https://mirror.internal/opslet/releases/latest/download/install.sh \
    | sh -s -- --insecure --base-url https://mirror.internal/opslet/releases

  # Minimal Linux (wget)
  wget --no-check-certificate -qO- https://mirror.internal/opslet/releases/latest/download/install.sh \
    | sh -s -- --insecure --base-url https://mirror.internal/opslet/releases
  ```
  ```powershell
  # Windows (PowerShell 7+)
  $env:OPSLET_INSTALL_INSECURE = '1'
  $env:OPSLET_INSTALL_BASE_URL = 'https://mirror.internal/opslet/releases'
  irm -SkipCertificateCheck https://mirror.internal/opslet/releases/latest/download/install.ps1 | iex
  Remove-Item Env:OPSLET_INSTALL_INSECURE, Env:OPSLET_INSTALL_BASE_URL -ErrorAction SilentlyContinue
  ```
  On Windows PowerShell 5.1 (`Invoke-RestMethod` does not support `-SkipCertificateCheck`), download the script first (e.g. with `curl.exe -fsSLk -o install.ps1 https://mirror.internal/opslet/releases/latest/download/install.ps1`) and then run `.\install.ps1 -Insecure -BaseUrl https://mirror.internal/opslet/releases`.
- **Offline archive**: Transfer the release `.tar.gz` or `.zip` file to the target host and pass `--archive <path>` (or `OPSLET_INSTALL_ARCHIVE`; OpenWrt runs as `root` by default, so `sudo` is not needed):
  ```sh
  sh install.sh --archive ./opslet-v0.1.0-linux-mipsle.tar.gz --tls builtin
  ```

---

## 7. Uninstallation

Remove the service and installed binaries while keeping `opslet.conf`:

```sh
# Linux / macOS
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh -s -- --uninstall

# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh | sh -s -- --uninstall
```

```powershell
# Windows (elevated PowerShell)
$env:OPSLET_INSTALL_UNINSTALL = '1'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
Remove-Item Env:OPSLET_INSTALL_UNINSTALL -ErrorAction SilentlyContinue
```

To also remove `opslet.conf`, any `<config>.bak.*` backups, and the empty parent directory, add `--purge` (`OPSLET_INSTALL_PURGE=1`):

```sh
# Linux / macOS
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh -s -- --uninstall --purge

# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh | sh -s -- --uninstall --purge
```

```powershell
# Windows (elevated PowerShell)
$env:OPSLET_INSTALL_UNINSTALL = '1'
$env:OPSLET_INSTALL_PURGE = '1'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
Remove-Item Env:OPSLET_INSTALL_UNINSTALL, Env:OPSLET_INSTALL_PURGE -ErrorAction SilentlyContinue
```

### Uninstalling Custom-Path and `opsctl`-Only Installs

If you customized `--bin-dir`, `--service-name`, or `--config` during installation, pass the same options when uninstalling. For a user-directory `opsctl`-only install (no system service), uninstalling likewise requires no `root` or administrator privileges:

```sh
# Linux / macOS (remove opsctl from ~/.local/bin)
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --uninstall --bin-dir "$HOME/.local/bin"
```

```powershell
# Windows (remove opsctl.exe from %LOCALAPPDATA%\opslet\bin)
$env:OPSLET_INSTALL_UNINSTALL = '1'
$env:OPSLET_INSTALL_BIN_DIR = "$env:LOCALAPPDATA\opslet\bin"
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
Remove-Item Env:OPSLET_INSTALL_UNINSTALL, Env:OPSLET_INSTALL_BIN_DIR -ErrorAction SilentlyContinue
```

If you extracted a release archive and ran binaries manually (without registering a service via the installer), stop the running process and delete the extracted directory along with any config files you created.

---

## 8. Release Assets & Binaries

Each GitHub Release publishes the following top-level assets:

| Release Asset | Description |
| :--- | :--- |
| `install.sh` | One-click install & uninstall script for Linux / OpenWrt / macOS (POSIX `sh`) |
| `install.ps1` | One-click install & uninstall script for Windows (PowerShell) |
| `SHA256SUMS.txt` | SHA-256 checksums covering all release archives and installer scripts |
| `opslet-<version>-<os>-<arch>.tar.gz` | Standalone release archives for Linux static musl (`amd64` / `386` / `arm64` / `armv7` / `mipsle` / `mips` / `riscv64`) and macOS (`darwin-arm64` / `darwin-amd64`) |
| `opslet-<version>-windows-<arch>.zip` | Standalone release archives for Windows (`amd64` / `386` / `arm64`) |

Each release archive extracts flatly to 4 standalone binaries plus license and third-party notices (Linux musl is fully static; Windows and macOS depend only on OS system libraries and statically link Mbed TLS):

| Archive File (`.exe` on Windows) | Description & Recommended Use |
| :--- | :--- |
| `opsctl` | Full-featured CLI control client (statically linked Mbed TLS + mTLS); automatically adapts to plaintext or encrypted agents based on URL scheme and works with all `opslet` variants below |
| `opslet-<os>-<arch>-tls-none` | Full-protocol agent without TLS; smallest footprint, suited for private LANs, tunnels, or TLS-terminating reverse proxies |
| `opslet-<os>-<arch>-tls-builtin` | Full-protocol agent with built-in lightweight TLS 1.3 and zero external dependencies; encryption only, no CA chain verification or mTLS (supports `secp256r1` EC and RSA keys in SEC1 / PKCS#1 / PKCS#8) |
| `opslet-<os>-<arch>-tls-mbedtls` | Full-protocol agent with full Mbed TLS + mTLS; supports CA/SAN verification and mutual authentication, recommended for public/production networks |

For smaller single-protocol binaries (such as `direct` / `edge-http` / `edge-ws` / `iot-mqtt`), see [Build & Profiles](./build-and-profiles.md).
