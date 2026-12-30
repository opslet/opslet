# Deployment & Communication Modes Guide

English | [简体中文](deployment-modes.zh-CN.md)

`opslet` enables transports directly via `--listen`, `--console`, and `--mqtt` and their URL schemes. A **single `opslet` process can run multiple transports concurrently** (at most 1 listener + 1 console client + 1 MQTT client at the same time). All transports share the same `node_id`, `token`, and concurrent task/transfer limits, while each control channel operates independently without interfering with others.

---

## 1. Transports & Activation Rules

| Startup flag & URL scheme | Capability tag (`caps`) | Connection direction | Typical control clients | Real-time output stream | Target network environment |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--listen http(s)://...` | `http_srv` + `ws_srv` (when `WS_SERVER` is compiled in) | Direct (shared port) | `opsctl`, Web Console, `DirectClient` | Prefers WS, falls back to HTTP | **Recommended for Direct Connection**; large files use native HTTP streaming |
| `--listen ws(s)://...` | `ws_srv` only | Direct (WS-only listener) | `opsctl`, Web Console, `DirectClient` | Native bidirectional binary frames | Low-latency direct access while rejecting plain HTTP APIs (`426`) |
| `--console http(s)://...` | `http_cli` | Reverse (agent polls console) | `ConsoleHub` + ASGI / `nodeHttp` | Batched `POST /v1/agent/frames` | Agent behind NAT/firewall where proxies forbid persistent connections |
| `--console ws(s)://...` | `ws_cli` | Reverse (agent persistent WS) | `ConsoleHub` + ASGI / `nodeHttp` | Native bidirectional binary frames | **Recommended for Reverse Console Connection**; NAT traversal + low-latency interactive I/O |
| `--mqtt <url>` | `mqtt` | Relayed via MQTT Broker | `ConsoleHub` + `MqttBridge`, `opsctl`, Web Console | `stream/up` & `stream/down` frames | Existing MQTT infrastructure or large-scale IoT fleets |

### Defaults & Validation Rules

- **Default listener when no transport flags are provided**: Applies only when `--listen`, `--console`, and `--mqtt` are **all omitted**:
  - If `OPSLET_ENABLE_HTTP_SERVER` is compiled in: defaults to `--listen http://0.0.0.0:8380`;
  - Otherwise, if only `OPSLET_ENABLE_WS_SERVER` is compiled in: defaults to `--listen ws://0.0.0.0:8380`;
  - Otherwise (pruned builds with only reverse clients or MQTT, such as `edge-http`, `edge-ws`, `iot-mqtt`): **no listener is started automatically**; the process exits with an error instructing you to pass `--console` or `--mqtt` supported by the binary.
- **Strict URL scheme matching**: `--console` selects the adapter solely by URL prefix (`http(s)://` uses reverse HTTP; `ws(s)://` uses reverse WebSocket) without implicit probing.
- **Compile-time pruning checks**: Passing a transport flag or scheme not compiled into the binary (e.g. `--listen ws://...` on a build with `WS_SERVER` disabled) fails immediately at startup.

---

## 2. Transport Setup & Multi-Transport Coexistence

### 2.1 Direct Connection Listener (`--listen`)

Use when the control side can directly reach the agent's IP and port (LAN, VPN, bastion host):

```bash
opslet \
  --id edge-01 \
  --listen http://0.0.0.0:8380 \
  --token "$OPSLET_TOKEN" \
  --root-dir /srv/app
```

- `--listen http://...` (when `WS_SERVER` is also compiled in) serves both HTTP (`/v1/rpc`, `/v1/file`, `/v1/tasks/{id}/log`) and WebSocket (`/v1/ws`) on the same port. For a WebSocket-only listener that rejects plain HTTP API calls with `426 Upgrade Required`, use `--listen ws://0.0.0.0:8380`.
- To enable TLS, change `--listen` to `https://0.0.0.0:8443` (or `wss://0.0.0.0:8443`) and supply `--tls-server-cert` and `--tls-server-key` as a pair (requires a non-`NONE` TLS backend at build time). To require client certificates on the server (mTLS), also pass `--tls-server-ca` (requires `OPSLET_ENABLE_MTLS=ON`).

### 2.2 Reverse WebSocket Connection (`--console ws(s)://`)

Use when the agent is in a private network or behind NAT without a public IP, but can make outbound connections to the console:

1. Start the console (for example, Python SDK + uvicorn listening on `8443` with `/v1/agent/ws` mounted):
   - Create `ConsoleHub(token="secret")` and expose it with `create_asgi_app(hub)` (or `attachToServer(server, hub)` in Node.js).
2. Start the agent to connect outbound:

```bash
opslet \
  --id branch-router-01 \
  --console wss://console.example.com:8443/v1/agent/ws \
  --token "$OPSLET_TOKEN" \
  --tls-client-ca /etc/opslet/ca.pem
```

> Note: `--tls-client-ca` in this example and in the reverse HTTP / MQTT examples below applies to `OPENSSL` / `MBEDTLS` builds. For `BUILTIN` builds (such as `opslet-<os>-<arch>-tls-builtin` from release archives), `--tls-client-ca` is unsupported—omit it (if passed, it is skipped with a `WARN` log; outbound TLS connections automatically skip server certificate verification and log a `WARN` without needing `--tls-insecure`).

Connection behavior:
- Automatically reports node metadata and active transport capabilities upon connecting.
- Sends a WebSocket Ping after `25s` of idle time and reconnects if no reply arrives within `10s`.
- Reconnects with exponential backoff (`1s` initial, `60s` cap, with random jitter).

### 2.3 Reverse HTTP Polling (`--console http(s)://`)

Use when outbound traffic passes through strict HTTP proxies or gateways that do not permit persistent WebSocket connections:

```bash
opslet \
  --id branch-http-01 \
  --console https://console.example.com:8443 \
  --token "$OPSLET_TOKEN" \
  --poll-sec 30 \
  --tls-client-ca /etc/opslet/ca.pem
```

Polling and adaptive scheduling behavior:
- Pass the base URL to `--console`; the agent automatically calls `{console_url}/v1/agent/poll`, `/reply`, `/frames`, and `/file/{xfer_id}`.
- The idle poll interval defaults to `60s` (configurable via `--poll-sec`, and also honors `interval_ms` returned by the console down to a `100ms` floor). When commands arrive, polling immediately accelerates to `<= 200ms`, and stays at `<= 500ms` while tasks or file transfers are active.
- Configure `long_poll_ms` (e.g. `10000`–`20000` ms) on `ConsoleHub` to lower command dispatch latency while avoiding high-frequency empty polls.

### 2.4 MQTT Connection (`--mqtt`)

Use for IoT or edge fleets backed by an existing MQTT Broker such as EMQX or Mosquitto:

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

Operational characteristics:
- **Multi-controller concurrency**: Uses MQTT 3.1.1 (`clean_session=true`, Client ID `opslet-<safe_prefix>-<safe_node_id>`, normalized to `[A-Za-z0-9_-]`, max `262` bytes). A single agent connection supports up to `16` concurrent controllers; multiple `MqttBridge` instances, `opsctl`, and the Web Console can operate the same node simultaneously without interfering.
- **Presence & reconnect recovery**: Publishes a retained online status message to `<prefix>/<node_id>/status` and registers a Last Will and Testament (LWT). After an agent restart or session expiration, controllers automatically re-handshake and recover.
- **Two-layer security boundary**: Beyond broker-level username/password, TLS/mTLS, and Topic ACLs, the application layer always performs a handshake and bidirectional `HMAC-SHA256` verification using `--token`.

#### Public MQTT Test Broker (EMQX Public Broker)

If you do not have a private broker yet, you can use EMQX's public test server for quick integration testing:

| Item | Value | `opslet` ecosystem usage |
| :--- | :--- | :--- |
| Broker | `broker.emqx.io` | — |
| TCP port | `1883` | `opslet` / `opsctl` / `MqttBridge` via `mqtt://broker.emqx.io:1883` |
| WebSocket port | `8083` | `opslet` / `opsctl --proto mqtt` / `web-console` / `MqttBridge` via `ws://broker.emqx.io:8083/mqtt` |
| SSL/TLS port | `8883` | `opslet` / `opsctl` / `MqttBridge` via `mqtts://broker.emqx.io:8883` (with the CA cert below) |
| WebSocket Secure port | `8084` | `opslet` / `opsctl --proto mqtt` / `web-console` / `MqttBridge` via `wss://broker.emqx.io:8084/mqtt` |
| QUIC port | `14567` | MQTT over QUIC is not currently supported by `opslet` or its control clients |
| CA certificate | [broker.emqx.io-ca.crt](https://assets.emqx.com/data/broker.emqx.io-ca.crt) | Download and pass via `opslet --tls-client-ca` / `opsctl --tls-ca` (`OPENSSL` / `MBEDTLS` builds) |

Public broker test example (TLS-encrypted):

```bash
# Download the public broker CA certificate
curl -fsSLO https://assets.emqx.com/data/broker.emqx.io-ca.crt

# Start the agent (always use a unique --mqtt-prefix and strong --token; --encrypt enables E2E payload encryption)
opslet \
  --id demo-node-01 \
  --mqtt mqtts://broker.emqx.io:8883 \
  --mqtt-prefix opslet-demo-unique \
  --token "$OPSLET_TOKEN" \
  --tls-client-ca ./broker.emqx.io-ca.crt \
  --encrypt

# Probe the node using opsctl (pass --encrypt on both sides)
opsctl -H mqtts://broker.emqx.io:8883 \
  -n demo-node-01 \
  --mqtt-prefix opslet-demo-unique \
  -t "$OPSLET_TOKEN" \
  --tls-ca ./broker.emqx.io-ca.crt \
  --encrypt \
  ping
```

> **Public broker security notice**:
> - `broker.emqx.io` is a shared public test environment. **Never use it in production**, and never transmit sensitive commands, credentials, or business data over it.
> - Because the public broker has no tenant isolation or ACLs, other users may subscribe to or publish on the same topic prefix: always use a strong `--token` along with a unique `--mqtt-prefix` and `--id` to avoid collisions.
> - Enable `--encrypt` (`ChaCha20-Poly1305`) on both sides to hide commands, output, file payloads, and `status`/LWT contents; the broker can still observe transport metadata (source address, topic prefix/`node_id`, message timing, and packet sizes).
> - When using a TLS-enabled build (`OPENSSL` / `MBEDTLS`), prefer `mqtts://broker.emqx.io:8883` or `wss://broker.emqx.io:8084/mqtt` to avoid sending traffic in plaintext over the public internet.

### 2.5 Multi-Transport Coexistence & Independent TLS Config

A single `opslet` process can run a direct listener, reverse console connection, and MQTT connection simultaneously, with completely independent server-side and client-side TLS credentials (for example, one-way HTTPS on the LAN listener while strictly verifying upstream console and MQTT CA certificates; a single `--tls-client-ca` PEM file can concatenate multiple root CAs):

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

- With this configuration, the agent reports active capabilities: `["exec","file","http_srv","ws_srv","ws_cli","mqtt"]`.
- Without `--tls-server-ca`, the `https://` listener uses one-way TLS (direct clients do not need client certs) while outbound `--console` and `--mqtt` still verify upstream certificates with `--tls-client-ca`. To require client certificates on the listener as well, add `--tls-server-ca` (requires `OPSLET_ENABLE_MTLS=ON`).

---

## 3. Configuration File Deployment (JSON & `key=value`)

In production, load settings via `-c` / `--config <path>` to avoid exposing secrets on the command line. Both formats below are auto-detected (max file size `1 MiB`):

**JSON format (`opslet.json`, canonical `snake_case` keys)**:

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

**`key=value` format (`opslet.conf`, showing multi-transport coexistence)**:

```ini
# Lines starting with # are ignored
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

Every configuration key also maps to an `OPSLET_*` environment variable (precedence: `built-in defaults < config file < environment variables < CLI flags`). See [../reference/cli-and-config.md](../reference/cli-and-config.md) for the complete key table and format constraints.

---

## 4. Production Service Supervision & Reverse Proxy Examples

> Tip: The one-click installers ([installation.md](./installation.md)) automatically set up `systemd`, OpenWrt `procd`, or a native Windows Service. Note that `install.sh` defaults `systemd` services to `root` (pass `--user opslet` / `OPSLET_INSTALL_USER=opslet` to run under a dedicated low-privilege account as shown in the manual example below).

### 4.1 Linux `systemd` Service

In production, run `opslet` under a dedicated low-privilege system account (e.g. `opslet`) with a `0600` config file:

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

### 4.2 OpenWrt `procd` Init Script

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

### 4.3 Nginx Reverse Proxy (WebSocket & Streaming Large Files)

When placing Nginx in front of `opslet` or a Control Hub, forward WebSocket `Upgrade` headers, extend read/send timeouts appropriately, and disable request buffering on file transfer and batched frame endpoints:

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

    # 1. When proxying a direct opslet listener: disable body size limit and buffering for large file transfers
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

    # 2. When proxying a reverse ConsoleHub: /v1/agent/frames should match the SDK default 8 MiB limit
    # location = /v1/agent/frames {
    #     client_max_body_size 8m;
    #     ...
    # }

    # Remaining RPC and WebSocket routes (/v1/ws or /v1/agent/ws)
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
