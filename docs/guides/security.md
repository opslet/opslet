# Security & Hardening Guide

English | [简体中文](security.zh-CN.md)

`opslet` provides remote command execution and file read/write capabilities, making it a high-privilege operations agent. This guide summarizes essential production deployment and hardening practices; for full header definitions, security frame formats, parameter ranges, and error codes, see [../reference/protocol.md](../reference/protocol.md), [../reference/api.md](../reference/api.md), and [../reference/cli-and-config.md](../reference/cli-and-config.md).

---

## 1. Authentication & Key Management

### 1.1 Mandatory Token Authentication Across All Protocols
- `opslet` requires a non-empty `--token` at startup (acting as the node's shared secret `SK`, with `node_id` as `AK`); startup is refused if omitted.
- Secret and digest comparisons run in constant time to prevent timing side-channel leaks.

### 1.2 Protecting Credentials & Key Rotation
- **Prefer config files or environment variables over CLI flags**: Passing `--token` / `--mqtt-pass` on the command line exposes them in `ps` output. In production, read secrets via `-c` / `--config` from a `0600` config file or inject them via `OPSLET_TOKEN` / `OPSLET_MQTT_PASS`.
- **Per-node secret isolation**: In addition to a static `token`, `ConsoleHub` accepts a `secret_provider(node_id)` / `secretProvider(nodeId)` callback that resolves an independent `SK` per node, enabling per-node revocation and rotation.
- **End-to-end anti-replay, integrity & optional payload encryption**:
  - HTTP endpoints enforce mutual `HMAC-SHA256` signatures, request/response body digest checks, and an anti-replay time window. When `--encrypt` / `encrypt=true` is enabled on both peers, HTTP bodies are additionally encrypted with `ChaCha20` under `OPSLET-HMAC-SHA256-ENC` (per-request/response HKDF keys).
  - WebSocket and MQTT connections derive session keys during handshake; all control messages and stream frames carry integrity verification and anti-replay protection. When `--encrypt` / `encrypt=true` is enabled, session records and MQTT `status`/LWT messages are encrypted with RFC 8439 `ChaCha20-Poly1305` AEAD, and peers reject protocol-mode mismatches without downgrade (see [../reference/protocol.md](../reference/protocol.md) for protocol details).

---

## 2. TLS & mTLS Deployment Practices

TLS support is determined at compile time by `OPSLET_TLS_BACKEND` (see [../reference/build-options.md](../reference/build-options.md) for full options and constraints):

> **Plaintext transport risk**: The default build uses `OPSLET_TLS_BACKEND=NONE` (no transport-layer encryption) and payload encryption defaults to `encrypt=false`. In plaintext mode, application-layer `HMAC-SHA256` provides authentication, integrity, and anti-replay, **not confidentiality**—command arguments, output logs, and file contents remain visible on plaintext links. You can enable optional application-layer payload encryption (`--encrypt` / `encrypt=true`, RFC 8439 `ChaCha20-Poly1305` & `ChaCha20`) for end-to-end confidentiality even over plaintext links or untrusted MQTT brokers, and in production (especially across untrusted or public networks) strongly prefer combining it with `OPENSSL` or `MBEDTLS` TLS 1.2+ (e.g. `make build TLS_BACKEND=OPENSSL MTLS=ON` or `opslet-<os>-<arch>-tls-mbedtls`) for transport metadata protection and server identity verification.

| Deployment requirement | Recommended `OPSLET_TLS_BACKEND` | Notes |
| :--- | :--- | :--- |
| Private LAN / VPN tunnel only | `NONE` (default) | Smallest binary; plaintext transport, rejects `https://` / `wss://` / `mqtts://` URLs at startup |
| Constrained edge devices needing encryption only | `BUILTIN` | Built-in lightweight TLS 1.3; no CA verification, mTLS, or outbound SNI; requires synced system clock and valid peer certificates; local private keys support `secp256r1` EC and RSA (up to 4096-bit) in SEC1 / PKCS#1 / PKCS#8 |
| Production public / cross-network requiring CA verification or mTLS | `OPENSSL` / `MBEDTLS` | Full TLS 1.2+ certificate chain verification, SNI/IP SAN, and optional mTLS (recommended for production; `OPENSSL` is common for Linux source builds, `MBEDTLS` for OpenWrt and official release archives) |

### Deployment Recommendations & Caveats
1. **Never use `--tls-insecure` in production**: With `OPENSSL` / `MBEDTLS` builds, clients connecting to TLS endpoints must verify server certificates—specify the CA via `--tls-client-ca <ca.pem>` for outbound `opslet` connections (`--console` / `--mqtt`; multiple root CAs can be concatenated in one file) and `--tls-ca <ca.pem>` for `opsctl`. Reserve `--tls-insecure` strictly for temporary diagnostics. `BUILTIN` builds do not support CA verification or mTLS (`--tls-server-ca` is rejected; `--tls-client-ca` / `opsctl --tls-ca` are skipped with a `WARN` log); outbound connections skip server verification automatically with a `WARN` log, making them unsuitable for public networks requiring MITM protection.
2. **Independent server & client TLS configs (including mTLS)**:
   - Enabling server-side mTLS at compile time requires `OPSLET_ENABLE_MTLS=ON` (e.g. `make build TLS_BACKEND=OPENSSL MTLS=ON` or `TLS_BACKEND=MBEDTLS MTLS=ON`).
   - Server and client TLS credentials in `opslet` are completely independent, allowing a single process to run a one-way HTTPS/WSS listener alongside outbound MQTTS/WSS connections that verify upstream CAs:
     - Direct listener (`--listen https://...` / `wss://...`): supply `--tls-server-cert` and `--tls-server-key` as a pair; to enforce client certificate verification (server mTLS), also pass `--tls-server-ca` (requires `OPSLET_ENABLE_MTLS=ON`).
     - Outbound connections (`--console` / `--mqtt`): pass `--tls-client-ca` to verify upstream certificates; if the upstream requires client certificates, also supply `--tls-client-cert` and `--tls-client-key` as a pair.
   - `opsctl` acts only as a client and uses `--tls-ca`, `--tls-cert`, and `--tls-key`.
3. **Private key format & file size limits**: Each PEM file is capped at `2 MiB`. With the `BUILTIN` backend, private keys support `secp256r1` EC and RSA (1024–4096 bits) in unencrypted SEC1 / PKCS#1 / PKCS#8 PEM format (`secp256r1` EC is recommended on low-CPU embedded devices because software RSA handshakes are slower).

### 2.1 Production MQTT Broker Topic ACL Example (Mosquitto)

In production, enable topic-level ACLs on the broker to isolate read/write access by `<node_id>` and `<ctrl_id>`. Example Mosquitto `acl_file` (use alongside `password_file` and `allow_anonymous false`):

```conf
# Agent account node-gw-01: publish only its own status/uplink topics; subscribe only to its own downlink wildcards
user node-gw-01
topic write opslet/gw-01/status
topic write opslet/gw-01/c/+/ctrl/up
topic write opslet/gw-01/c/+/stream/up
topic read opslet/gw-01/c/+/ctrl/down
topic read opslet/gw-01/c/+/stream/down

# Central console account hub-backend: read all node status and uplink; write all node downlink
user hub-backend
topic read opslet/+/status
topic read opslet/+/c/+/ctrl/up
topic read opslet/+/c/+/stream/up
topic write opslet/+/c/+/ctrl/down
topic write opslet/+/c/+/stream/down

# Single-node operator account ops-gw-01 (for clients generating random ctrl_id per run such as opsctl / Web Console):
# Restrict to target node gw-01 and use single-level wildcard + for ctrl_id;
# For backend SDKs (MqttBridge) with an explicit fixed controller_id / controllerId, tighten + to that <ctrl_id>
user ops-gw-01
topic read opslet/gw-01/c/+/ctrl/up
topic read opslet/gw-01/c/+/stream/up
topic write opslet/gw-01/c/+/ctrl/down
topic write opslet/gw-01/c/+/stream/down
```

- `opsctl` and the Web Console generate a random `ctrl_id` on every run, so single-node ACLs must use `+` in the `ctrl_id` segment. Only tighten `+` to a fixed value when using the SDK (`MqttBridge`) with an explicit `controller_id` / `controllerId` (ensuring uniqueness across instances).
- Agents and single-node clients should be scoped to `<prefix>/<node_id>/c/+/...` (`opsctl` and the Web Console do not need to subscribe to `status`); central consoles need read access to `<prefix>/+/status` for node discovery.

---

## 3. Filesystem Isolation & Least Privilege

Use `--root-dir <dir>` to confine operations within a specified root directory:

- **Scope**: Enforced on the default working directory for remote commands, `-C/--cwd` bounds checks, and all file upload/download paths.
- **Traversal defense & atomic write**: The agent resolves symlinks component by component (including parent symlinks when the target file does not yet exist) to block directory escapes. Uploaded files are staged to a `0600` temp file in the same directory and atomically renamed only after verification succeeds.
- **Important boundary**: `--root-dir` only restricts paths and working directories resolved by the agent—**it is not an OS container or `chroot` sandbox**. Executed commands still inherit the privileges of the OS user running `opslet`. Always run `opslet` under a dedicated low-privilege system account in production rather than `root`.

---

## 4. CORS & Web Console Security

- Direct HTTP enables CORS by default (`OPSLET_ENABLE_CORS=ON`) with `--cors-origin` defaulting to `*`.
- If nodes are only accessed by `opsctl` or backend SDKs, disable CORS at build time with `-DOPSLET_ENABLE_CORS=OFF`. If cross-origin Web Console access is required, narrow `--cors-origin` to the trusted frontend origin (e.g. `https://ops.example.com`).
- By default, the Web Console does not persist tokens or MQTT passwords to browser storage and strips sensitive credentials when exporting node configs. Credentials are stored in `localStorage` only if the user explicitly opts in to remember them; review exported configs before sharing.

---

## 5. Resource & Concurrency Limits

- Tighten `--max-tasks` and `--max-xfers` according to host capacity and workload to prevent concurrent commands or large transfers from exhausting CPU, memory, or disk I/O (see [../reference/cli-and-config.md](../reference/cli-and-config.md) for value ranges and default timeouts).
- Set appropriate timeouts for long-running commands (on timeout, the agent performs process-tree / process-group termination to avoid orphaned child processes).
