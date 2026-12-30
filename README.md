<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">opslet</h1>

<p align="center">
  <strong>Manage Linux, Windows &amp; OpenWrt devices behind double NAT — via MQTT, with a zero-dependency C11 agent and no server to deploy.</strong>
</p>

<p align="center">English | <a href="README.zh-CN.md">简体中文</a></p>

`opslet` is a lightweight C11 remote operations agent (`opslet`) and CLI (`opsctl`) for servers, edge gateways, and embedded devices (including MIPS / OpenWrt). Run streaming commands and transfer large files with resumable SHA-256 verification directly from a **single-file Web Console**, the **`opsctl` CLI**, or embeddable **Python / Node.js SDKs** — over MQTT, reverse outbound connections, or direct HTTP/WebSocket.

## Highlights

- **Double-NAT management with zero backend**: Point both `opslet` and the browser-based single-file Web Console (or `opsctl`) at any MQTT broker to manage devices across separate private networks — no public IP, port forwarding, VPN, or control server required. Direct HTTP/WS and Reverse Console modes are also built in.
- **Zero-dependency C11 single binary**: Pure C11 with compile-time protocol and TLS pruning (`none` / built-in TLS 1.3 / Mbed TLS / OpenSSL). Ships prebuilt release archives across 12 platforms: Linux static musl (`amd64`, `386`, `arm64`, `armv7`, `mipsle`, `mips`, `riscv64`), Windows (`amd64`, `386`, `arm64`), and macOS (`darwin-arm64`, `darwin-amd64`).
- **Reliable remote exec & large-file transfer**: Streaming stdout/stderr, interactive `stdin`, and full process-tree termination; chunked SHA-256 verification, atomic writes, and resumable transfers (`--resume`) across every transport — including MQTT.
- **Secure over untrusted networks by default**: Built-in cross-protocol AK/SK (`HMAC-SHA256`) mutual authentication and anti-replay protection out of the box, plus TLS / mTLS and `--root-dir` filesystem isolation.
- **Standalone or embeddable**: Use immediately with `opsctl` or the offline single-file Web Console, or integrate fleet management into your own platform via the Python (`opslet-sdk`) and Node.js (`@opslet/sdk`) SDKs.

## Try It in 30 Seconds (Double-NAT via MQTT)

No public IP, no port forwarding, and no server to deploy — install the agent on any target host and pair the public EMQX test broker with the hosted single-file Web Console to manage machines behind double NAT right away:

### 1. Install and start the agent, then get a prefilled console link

Run the command for your target platform. The installer automatically generates a random token, prints it at the end, and outputs a prefilled Web Console link (the link does not include the token):

**Linux**

```sh
PREFIX="opslet-demo-$(openssl rand -hex 4)"
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sudo sh -s -- \
    --id demo-node \
    --mqtt mqtts://broker.emqx.io:8883 \
    --mqtt-prefix "$PREFIX" \
    --encrypt \
  && printf '\nWeb Console prefill link:\nhttps://opslet.github.io/web-console/#add?transport=mqtt&endpoint=wss://broker.emqx.io:8084/mqtt&node=demo-node&prefix=%s&encrypt=1&name=demo-node\n' "$PREFIX"
```

**OpenWrt** (requires HTTPS support in firmware, i.e., `libustream` + `ca-bundle`; for minimal firmware, install offline with `--archive`)

```sh
PREFIX="opslet-demo-$(dd if=/dev/urandom bs=4 count=1 2>/dev/null | hexdump -ve '1/1 "%02x"')"
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- \
    --id demo-node \
    --mqtt mqtts://broker.emqx.io:8883 \
    --mqtt-prefix "$PREFIX" \
    --encrypt \
  && printf '\nWeb Console prefill link:\nhttps://opslet.github.io/web-console/#add?transport=mqtt&endpoint=wss://broker.emqx.io:8084/mqtt&node=demo-node&prefix=%s&encrypt=1&name=demo-node\n' "$PREFIX"
```

**Windows** (run in elevated PowerShell)

```powershell
$env:OPSLET_NODE_ID = 'demo-node'
$env:OPSLET_MQTT = 'mqtts://broker.emqx.io:8883'
$env:OPSLET_MQTT_PREFIX = "opslet-demo-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
$env:OPSLET_ENCRYPT = 'true'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
Write-Host "`nWeb Console prefill link:"
Write-Host "https://opslet.github.io/web-console/#add?transport=mqtt&endpoint=wss://broker.emqx.io:8084/mqtt&node=demo-node&prefix=${env:OPSLET_MQTT_PREFIX}&encrypt=1&name=demo-node"
```

### 2. Open the link, paste the Token, and connect

1. Open the prefilled link from step 1 in your browser. The "Add Node" dialog opens automatically with the connection settings and node name prefilled.
2. Paste the random **Token** printed in step 1, click **Save**, and connect to the node.
3. Once connected, run streaming commands, send interactive `stdin`, or drag-and-drop large file transfers right from your browser.

### 3. Clean up — or switch to your own broker

Uninstall completely and purge configuration:

```sh
# Linux
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sudo sh -s -- --uninstall --purge

# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --uninstall --purge
```

```powershell
# Windows (elevated PowerShell)
$env:OPSLET_INSTALL_UNINSTALL = '1'; $env:OPSLET_INSTALL_PURGE = '1'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

Or keep your existing token and `encrypt = true` setting and switch to a self-hosted Mosquitto / EMQX broker for production (append `--no-encrypt` or PowerShell `-NoEncrypt` if you want to disable payload encryption, and keep controllers matched):

```sh
# Linux
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sudo sh -s -- --update-config --mqtt mqtts://your-broker.example.com:8883 --unset mqtt_prefix

# OpenWrt
uclient-fetch -qO- https://github.com/opslet/opslet/releases/latest/download/install.sh \
  | sh -s -- --update-config --mqtt mqtts://your-broker.example.com:8883 --unset mqtt_prefix
```

```powershell
# Windows (elevated PowerShell)
$env:OPSLET_INSTALL_UPDATE_CONFIG = '1'
$env:OPSLET_MQTT = 'mqtts://your-broker.example.com:8883'
$env:OPSLET_INSTALL_UNSET = 'mqtt_prefix'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

> **Public MQTT broker notice**
>
> - **Transport, auth & payload encryption**: Uses `mqtts://` (8883) and `wss://` (8084) encryption, built-in cross-protocol AK/SK (`HMAC-SHA256`) mutual authentication and anti-replay protection, and optional end-to-end payload encryption (`--encrypt`, RFC 8439 `ChaCha20-Poly1305` hiding commands, output, file payloads, and MQTT `status`/LWT). Together with a random `--mqtt-prefix` and `client_id` prefix isolation, other users on the shared broker cannot collide with or inject commands into your node.
> - **Scope**: `broker.emqx.io` is a shared public test broker without ACL isolation, and the broker can still observe transport metadata (source address, topic prefix/`node_id`, message timing, and packet sizes). **For quick evaluation only — do not use for production workloads or sensitive data.** Switch to a self-hosted Mosquitto / EMQX or private MQTT broker for production.

## Why opslet

| Capability | opslet | SSH + frp | Tailscale | rtty | Ansible |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Double-NAT traversal (no custom relay server) | ✅ | ❌ | ✅ | ❌ | ❌ |
| Tiny C single binary (OpenWrt / embedded friendly) | ✅ | ❌ | ❌ | ✅ | ❌ |
| Cross-platform (Linux / Windows / macOS / OpenWrt) | ✅ | ⚠️ | ⚠️ | ❌ | ❌ |
| Resumable large-file transfer (chunked SHA-256) | ✅ | ⚠️ | ❌ | ❌ | ❌ |
| Zero-backend single-file Web Console | ✅ | ❌ | ❌ | ❌ | ❌ |
| Embeddable platform SDKs (Python / Node.js) | ✅ | ❌ | ❌ | ❌ | ⚠️ |
| Full interactive PTY terminal (`vim` / `htop`) | ❌ | ✅ | ✅ | ✅ | ❌ |
| L3 mesh VPN / arbitrary port forwarding | ❌ | ✅ | ✅ | ❌ | ❌ |
| Declarative configuration orchestration | ❌ | ❌ | ❌ | ❌ | ✅ |

> ✅ Native support · ⚠️ Partial support or extra setup/tools required · ❌ Unsupported or out of scope (`opslet` reuses any standard MQTT broker for double-NAT traversal, with no custom relay server to deploy)

## Architecture & Communication Modes

### Mode 1: Direct Connection

For local/LAN troubleshooting, script automation, and direct platform integration. The control side actively connects to `opslet` over `HTTP / WebSocket`. No backend service is required when operating nodes directly with `opsctl` or the single-file Web Console; you can also embed control capabilities into your own services via `DirectClient` in the Python / Node.js SDK (`opslet-sdk` / `@opslet/sdk`).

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

### Mode 2: Reverse Console Connection

For centralized platform management when agents sit across networks or behind NAT. `opslet` actively connects outbound to the control hub over `HTTP / WebSocket`, allowing your services to manage nodes via `ConsoleHub` in the Python / Node.js SDK (`opslet-sdk` / `@opslet/sdk`).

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

### Mode 3: MQTT Connection

For scenarios where both control side and agents reside in separate private networks, or for large-scale IoT / edge fleet management. Both sides connect to an `MQTT Broker` for remote control—directly via `opsctl` or the single-file Web Console, or concurrently across multiple hub instances via `MqttBridge` in the SDKs.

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

## Installation

Install the `opslet` agent (default `tls-builtin`, auto-generated token, and automatic system service supervision on Linux/OpenWrt/Windows; macOS installs binaries and config only) with a single command:

```sh
# Linux / OpenWrt / macOS (POSIX sh)
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh
```

```powershell
# Windows (elevated PowerShell)
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

To also install `opsctl`, choose another TLS variant (`none` / `mbedtls`), pass `OPSLET_*` config options, or uninstall, see [docs/guides/installation.md](docs/guides/installation.md).

**AI Agent Skill**: To let coding agents deploy, operate, and clean up released `opslet` / `opsctl` instances, install the bundled skill (`skills/opslet/SKILL.md`):

```sh
npx skills add opslet/opslet
```

## Quick Start

### 1. Direct Connection (`opsctl` -> `opslet`)

Use when the control side can directly reach the managed node.

**Network requirement: `opsctl` must be able to reach the listen address and port of `opslet`.**

Start the `opslet` agent:

```bash
opslet \
  --id dev-node-1 \
  --listen http://127.0.0.1:8380 \
  --token my-secret-token
```

Connect and operate the node with `opsctl`:

```bash
export OPSLET_HOST=http://127.0.0.1:8380
export OPSLET_TOKEN=my-secret-token

# Inspect node info and probe latency
opsctl info
opsctl ping

# Run a remote command (automatically prefers WebSocket streaming output)
opsctl exec "uname -a"

# Upload and download files (chunked verification, atomic write, supports --resume)
opsctl put ./local.txt /tmp/remote.txt --mode 0644
opsctl get /tmp/remote.txt ./downloaded.txt

# Start a simulated continuous session (tracks cwd and local exports)
opsctl shell
```

### 2. Reverse Console Connection (`opslet` -> Control Hub)

Use when the agent sits in a private network or behind NAT and the control side cannot dial in directly.

**Network requirement: `opslet` must be able to reach the console (`ConsoleHub` from the Control Hub SDK) outbound**; the console does not need direct inbound access to `opslet`.

Start `opslet` to connect outbound to the console (supports WebSocket `ws://` / `wss://` or HTTP polling `http://` / `https://`):

```bash
opslet \
  --id edge-node-1 \
  --console ws://console.example.com:8443/v1/agent/ws \
  --token my-secret-token
```

Once connected, the console (Python / Node.js Control Hub SDK) can dispatch commands and transfer files to `edge-node-1`.

### 3. MQTT Connection (`opsctl` and `opslet` -> MQTT Broker)

Use when both the control side and the agent are in separate private networks and cannot connect directly.

**Network requirement: both `opsctl` and `opslet` must be able to reach the same MQTT Broker.**

```bash
# Connect the agent to the MQTT Broker
opslet \
  --id gw-node-1 \
  --mqtt mqtt://127.0.0.1:1883 \
  --token my-secret-token

# Probe the node through the same broker using opsctl
opsctl \
  -H mqtt://127.0.0.1:1883 \
  -n gw-node-1 \
  -t my-secret-token \
  ping
```

### 4. Binaries & Release Archives

- **`opslet`**: Agent binary deployed on managed servers, edge gateways, or embedded devices to provide remote command execution and file transfer.
- **`opsctl`**: CLI control client run on an operator workstation or bastion host to control `opslet` nodes directly or through an MQTT Broker.

Download prebuilt standalone release archives for your target platform from GitHub Releases (`opslet-<version>-<os>-<arch>.tar.gz` / `.zip`; Linux musl is fully static, while Windows and macOS depend only on OS system libraries and statically link Mbed TLS). Each archive contains a flat layout with 1 full-featured `opsctl` binary (compatible with all 3 TLS variants below) and 3 full-protocol `opslet` binaries (for smaller single-protocol binaries using `direct` / `edge-http` / `edge-ws` / `iot-mqtt` build profiles, see [docs/guides/build-and-profiles.md](docs/guides/build-and-profiles.md)):

| Archive file (`.exe` on Windows) | Description & recommended use |
| :--- | :--- |
| `opsctl` | Full-featured standalone CLI client (statically linked Mbed TLS + mTLS); automatically adapts to plaintext or encrypted agents based on URL scheme |
| `opslet-<os>-<arch>-tls-none` | Full-protocol without TLS; smallest footprint, suited for private LANs, tunnels, or TLS-terminating reverse proxies |
| `opslet-<os>-<arch>-tls-builtin` | Full-protocol with built-in lightweight TLS 1.3 and zero external dependencies; encryption only, no CA chain verification or mTLS (supports `secp256r1` EC and RSA keys in SEC1 / PKCS#1 / PKCS#8) |
| `opslet-<os>-<arch>-tls-mbedtls` | Full-protocol with full Mbed TLS + mTLS; supports CA/SAN verification and mutual authentication, recommended for public/production networks |

## Ecosystem

Companion clients and SDKs for `opslet` are maintained in separate repositories sharing the same wire protocol and security specification:

- **Python SDK (`opslet-sdk`)**: [github.com/opslet/sdk-python](https://github.com/opslet/sdk-python)
- **Node.js SDK (`@opslet/sdk`)**: [github.com/opslet/sdk-js](https://github.com/opslet/sdk-js)
- **Single-file Web Console (`web-console`)**: [github.com/opslet/web-console](https://github.com/opslet/web-console)

## Directory Layout

```text
.
├── core/                  # Shared static library (wire codec, SHA-256, security layer, DNS, cross-platform PAL)
├── agent/                 # opslet agent (event loop, command execution, file transfer, 5 transport adapters)
├── cli/                   # opsctl CLI control client (adaptive multi-protocol, resumable transfer, simulated shell)
├── cmake/                 # CMake build options, compiler flags, and Linux musl / Windows MinGW / macOS toolchains
├── scripts/               # One-click install scripts (POSIX sh for Linux/OpenWrt/macOS, PowerShell for Windows)
├── skills/                # Agent Skill for deploying, operating, and cleaning up released binaries
├── tests/                 # C unit tests (security layer, logging, Windows UTF-8 normalization, config parsing)
├── third_party/           # Third-party dependencies (Mongoose)
├── docs/                  # User guides, module internals, protocol and API reference docs
├── CMakeLists.txt
├── Makefile
├── COPYRIGHT
├── LICENSE
├── SECURITY.md
└── THIRD_PARTY_NOTICES.md
```

## Documentation

- Documentation overview: [docs/README.md](docs/README.md)
- One-click installation guide: [docs/guides/installation.md](docs/guides/installation.md)
- Quick start guide: [docs/guides/quick-start.md](docs/guides/quick-start.md)
- Build & profile pruning guide: [docs/guides/build-and-profiles.md](docs/guides/build-and-profiles.md)
- Deployment & communication modes: [docs/guides/deployment-modes.md](docs/guides/deployment-modes.md)
- Security & hardening guide: [docs/guides/security.md](docs/guides/security.md)
- Module architecture: [docs/modules/README.md](docs/modules/README.md)
- Protocol, API & configuration reference: [docs/reference/README.md](docs/reference/README.md)
- SDK overview & selection: [docs/sdks/README.md](docs/sdks/README.md)

## License & Security

- Copyright (C) 2026 ZhangTianJie `<ztj1993@gmail.com>`; see [COPYRIGHT](COPYRIGHT).
- This project is licensed under `GPL-2.0-only`; see [LICENSE](LICENSE). For third-party components and optional TLS backend (Mbed TLS / OpenSSL) licenses, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Do not disclose security vulnerabilities via public issues; follow [SECURITY.md](SECURITY.md) for private reporting.
