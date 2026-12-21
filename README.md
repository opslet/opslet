<p align="center">
  <img src="https://raw.githubusercontent.com/opslet/.github/main/assets/opslet-icon.svg" alt="opslet" width="72" height="72" />
</p>

<h1 align="center">opslet</h1>

<p align="center">English | <a href="README.zh-CN.md">简体中文</a></p>

Lightweight C11-based remote operations agent (`opslet`) and CLI control client (`opsctl`) with zero external runtime dependencies. Built for servers, edge gateways, embedded devices (such as MIPS / OpenWrt), and Linux / Windows hosts, providing remote command execution, streaming interactive I/O, and large-file transfer.

## Problems Solved

- **Complex networks & NAT traversal**: In addition to Direct Connection (HTTP/WebSocket), the agent supports outbound Reverse Console Connection (HTTP/WebSocket) to a control hub as well as management over an MQTT Broker.
- **Resource-constrained edge & embedded targets**: Pure C11 implementation with compile-time transport and TLS backend pruning via CMake options and built-in profiles. Supports single-binary cross-compilation for static Linux musl (`amd64` / `mipsle`) and Windows MinGW-w64 (`amd64`).
- **Unreliable remote execution & large-file transfer**: Non-PTY remote command and script execution, streaming output, `stdin` interaction, and process-tree termination; chunked SHA-256 verification across all transports, atomic write, and resumable transfer (`--resume`).
- **Cross-network transport & access security**: Mandatory cross-protocol AK/SK (`HMAC-SHA256`) mutual authentication and anti-replay by default; supports system OpenSSL / Mbed TLS / built-in lightweight TLS 1.3 and mTLS, plus `--root-dir` directory isolation.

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

Install the `opslet` agent (default `tls-builtin`, auto-generated token, and system service supervision) with a single command:

```sh
# Linux / OpenWrt (POSIX sh)
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh
```

```powershell
# Windows (elevated PowerShell)
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

To also install `opsctl`, choose another TLS variant (`none` / `mbedtls`), pass `OPSLET_*` config options, or uninstall, see [docs/guides/installation.md](docs/guides/installation.md).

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

Download static release archives for your target platform from GitHub Releases (`opslet-<version>-<os>-<arch>.tar.gz` / `.zip`). Each archive contains a flat layout with 1 full-featured `opsctl` binary (compatible with all 3 TLS variants below) and 3 full-protocol `opslet` binaries (for smaller single-protocol binaries using `direct` / `edge-http` / `edge-ws` / `iot-mqtt` build profiles, see [docs/guides/build-and-profiles.md](docs/guides/build-and-profiles.md)):

| Archive file (`.exe` on Windows) | Description & recommended use |
| :--- | :--- |
| `opsctl` | Full-featured static CLI client (built-in Mbed TLS + mTLS); automatically adapts to plaintext or encrypted agents based on URL scheme |
| `opslet-<os>-<arch>-tls-none` | Full-protocol without TLS; smallest footprint, suited for private LANs, tunnels, or TLS-terminating reverse proxies |
| `opslet-<os>-<arch>-tls-builtin` | Full-protocol with built-in lightweight TLS 1.3 and zero external dependencies; encryption only, no CA chain verification or mTLS (private keys limited to SEC1 `secp256r1`) |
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
├── cmake/                 # CMake build options, compiler flags, and musl / MinGW-w64 cross-compile toolchains
├── scripts/               # One-click install scripts (POSIX sh for Linux/OpenWrt, PowerShell for Windows)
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
