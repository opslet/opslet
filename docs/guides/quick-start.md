# Quick Start Guide

English | [简体中文](quick-start.zh-CN.md)

This guide walks operators and developers through downloading `opslet` binaries from GitHub Releases and completing an initial deployment and connectivity check: starting the `opslet` agent, running remote commands and file transfers over Direct Connection with `opsctl`, configuring via environment variables and config files, testing cross-network control over a public MQTT Broker, and operating nodes via the single-file Web Console.

---

## 1. Install or Download Binaries

### Option A: One-Click Installer (Recommended)

Install the `opslet` agent and `opsctl` CLI with SHA-256 verification and automatic service setup on Linux/OpenWrt/Windows (macOS installs binaries and config only):

```sh
# Linux / OpenWrt / macOS (POSIX sh)
curl -fsSL https://github.com/opslet/opslet/releases/latest/download/install.sh | sudo sh -s -- --install-cli
```

```powershell
# Windows (elevated PowerShell)
$env:OPSLET_INSTALL_CLI = '1'
irm https://github.com/opslet/opslet/releases/latest/download/install.ps1 | iex
```

For full options, environment variables (`OPSLET_INSTALL_*` and `OPSLET_*`), TLS variant selection, upgrades, and uninstallation, see [installation.md](./installation.md).

### Option B: Manual Release Archive Download

Download the release archive for your platform from GitHub Releases (`.tar.gz` for Linux `amd64` / `386` / `arm64` / `armv7` / `mipsle` / `mips` / `riscv64` and macOS `darwin-arm64` / `darwin-amd64`; `.zip` for Windows `amd64` / `386` / `arm64`). Extract and run directly with no runtime dependencies to install:

```bash
tar -xzf opslet-<version>-linux-amd64.tar.gz
```

The archive contains the `opsctl` CLI control client and 3 full-protocol `opslet` agent binaries with different TLS configurations (filenames end in `.exe` on Windows):

- `opslet-<os>-<arch>-tls-none`: No TLS; smallest footprint, suited for private LANs, tunnels, or local Direct Connection tests
- `opslet-<os>-<arch>-tls-builtin`: Built-in lightweight TLS 1.3; encryption only, no CA chain verification or mTLS
- `opslet-<os>-<arch>-tls-mbedtls`: Full Mbed TLS + mTLS; supports CA verification and mutual authentication, recommended for public and production networks

To build from source, cross-compile, or prune single-protocol binaries, see [build-and-profiles.md](./build-and-profiles.md).

---

## 2. Start the `opslet` Agent (Direct Connection)

This example uses local Direct Connection. Start the no-TLS binary with a node ID, listen address, and auth token:

```bash
./opslet-linux-amd64-tls-none \
  --id dev-node-1 \
  --listen http://127.0.0.1:8380 \
  --token my-secret-token
```

> A non-empty `--token` is required at startup (can also be supplied via `OPSLET_TOKEN` or the `token` key in a config file).

---

## 3. Control the Node with `opsctl`

`opsctl` prefers the WebSocket endpoint on the same listening port for real-time streaming I/O. File transfers perform chunked SHA-256 verification by default and support resumable transfer (`--resume`). Set the host and token environment variables to begin:

```bash
export OPSLET_HOST=http://127.0.0.1:8380
export OPSLET_TOKEN=my-secret-token

# 1. Inspect node info and probe latency
./opsctl info
./opsctl ping

# 2. Run remote commands
./opsctl exec "uname -a"
./opsctl exec -C /tmp -e FOO=bar "echo \$FOO && pwd"

# 3. Upload and download files
echo "hello opslet" > /tmp/demo-src.txt
./opsctl put /tmp/demo-src.txt /tmp/demo-dst.txt --mode 0644
./opsctl get /tmp/demo-dst.txt /tmp/demo-back.txt

# 4. Enter simulated continuous session (non-PTY, tracks cwd and local exports)
./opsctl shell
```

All subcommands except `shell` support `-j` / `--json` for structured JSON output in scripts. For full command and option references, see [../modules/cli.md](../modules/cli.md) and [../reference/cli-and-config.md](../reference/cli-and-config.md).

---

## 4. Quick Test via Public MQTT Broker (Optional)

When the control side and agent are on separate networks and you do not have a private MQTT Broker ready, you can test temporarily against EMQX's public test server (`broker.emqx.io:1883`). The example below uses `OPSLET_*` environment variables, generates a random `--mqtt-prefix` to avoid colliding with other users, and enables `OPSLET_ENCRYPT=true` for end-to-end payload encryption (both sides must match):

```bash
# Terminal 1: generate a random prefix, export env vars, and start the agent
export OPSLET_NODE_ID=demo-node-01
export OPSLET_MQTT_PREFIX="opslet-demo-$(openssl rand -hex 4)"
export OPSLET_TOKEN=my-strong-secret-token
export OPSLET_ENCRYPT=true
echo "Active mqtt-prefix: $OPSLET_MQTT_PREFIX"

./opslet-linux-amd64-tls-none --mqtt mqtt://broker.emqx.io:1883
```

In a second terminal, use the same `OPSLET_NODE_ID`, `OPSLET_MQTT_PREFIX`, `OPSLET_TOKEN`, and `OPSLET_ENCRYPT` to probe and execute commands with `opsctl`:

```bash
# Terminal 2: replace <mqtt-prefix from Terminal 1> with the printed value
export OPSLET_HOST=mqtt://broker.emqx.io:1883
export OPSLET_NODE_ID=demo-node-01
export OPSLET_MQTT_PREFIX=<mqtt-prefix from Terminal 1>
export OPSLET_TOKEN=my-strong-secret-token
export OPSLET_ENCRYPT=true

./opsctl ping
./opsctl exec "uname -a"
```

> **Note**: `broker.emqx.io` is a shared public test environment—**never use it in production** or transmit sensitive data over it. Always use a random `--mqtt-prefix` and a strong `--token` during testing. `OPSLET_ENCRYPT=true` (`ChaCha20-Poly1305`) hides commands, output, and file payloads, while the broker can still observe transport metadata (source address, topic, timing, and packet sizes). For `mqtts://` transport encryption, CA certificate verification, or self-hosted brokers, see [deployment-modes.md](./deployment-modes.md).

---

## 5. Configuration Files & Environment Variables (Optional)

Both `opslet` and `opsctl` support `-c` / `--config <path>` (auto-detecting JSON or `key=value` format with `snake_case` keys) as well as matching `OPSLET_*` environment variables. Precedence order is: **built-in defaults < config file < environment variables < CLI flags**.

In production, store tokens and common options in a config file instead of exposing secrets in command-line arguments:

```ini
# opslet.conf (key=value format)
node_id = dev-node-1
listen = http://127.0.0.1:8380
token = my-secret-token
```

```ini
# opsctl.conf (key=value format)
host = http://127.0.0.1:8380
token = my-secret-token
```

Start with the config files:

```bash
./opslet-linux-amd64-tls-none -c ./opslet.conf
./opsctl -c ./opsctl.conf info
```

Override individual parameters at runtime with environment variables or CLI flags (for example, `./opsctl -c ./opsctl.conf --timeout 10 ping`). See [../reference/cli-and-config.md](../reference/cli-and-config.md) for the complete table of config keys and environment variables.

---

## 6. Single-File Web Console (Optional)

To manage multiple nodes through a browser UI, pair `opslet` with the single-file Web Console from `https://github.com/opslet/web-console`:

1. Open the bundled single-file HTML page `opslet-console.html` directly in your browser.
2. Add a node in the left sidebar using `http://127.0.0.1:8380` and token `my-secret-token`.
3. Once connected, manage the node across the **Command Terminal**, **File Transfer**, and **Node Overview** panels.

> Cross-origin browser access to the agent's HTTP endpoints is enabled by default (`--cors-origin` defaults to `*`).

---

## 7. Next Steps

- Reverse Console Connection, self-hosted MQTT Broker, or multi-transport coexistence: [deployment-modes.md](./deployment-modes.md).
- Production TLS / mTLS authentication and `--root-dir` directory isolation: [security.md](./security.md).
- Building from source, cross-compiling, or pruning single-protocol binaries: [build-and-profiles.md](./build-and-profiles.md).
- Integrating with your services via the Python / Node.js SDKs: [../sdks/README.md](../sdks/README.md).
