# SDK Overview

English | [简体中文](README.zh-CN.md)

`opslet` provides asynchronous control-side SDKs for Python and Node.js, encapsulating wire protocol codecs, Direct Connection client (`DirectClient`), Reverse Console Hub (`ConsoleHub`), web server adapters, and MQTT bridge (`MqttBridge`).

## Standalone Repositories & Documentation

- **Python SDK (`opslet-sdk`)**: Standalone repository `https://github.com/opslet/sdk-python` (see `docs/python.md` in that repository); supports Direct Connection, Reverse `ConsoleHub`, ASGI adapter, and MQTT bridge.
- **Node.js SDK (`@opslet/sdk`)**: Standalone repository `https://github.com/opslet/sdk-js` (see `docs/nodejs.md` in that repository); supports Direct Connection, Reverse `ConsoleHub`, `node:http` adapter, and MQTT bridge.

## Core Abstractions & Connection Mode Selection

Both SDKs support the same three connection modes as `opslet` (a single agent process can simultaneously connect to multiple control endpoints via `--listen`, `--console`, and `--mqtt`):

| Connection mode | Core classes | Agent enable flag | Connection direction |
| :--- | :--- | :--- | :--- |
| Direct Connection | `DirectClient` | `--listen http(s)://` or `ws(s)://` | Control side -> `opslet` |
| Reverse Console Connection | `ConsoleHub` + HTTP/WS adapter | `--console http(s)://` or `ws(s)://` | `opslet` -> Control Hub |
| MQTT Connection | `ConsoleHub` + `MqttBridge` (multi-instance concurrent) | `--mqtt <url>` | Both control side and `opslet` connect to MQTT Broker |

- **Unified control & data plane**: Regardless of whether the transport is direct, reverse, or MQTT, application-level methods remain consistent: `info` / `ping` / `rpc` / `exec_log` (`execLog`) / `exec` / `spawn` / file transfer APIs. Minimal runnable examples live under `examples/` in `sdk-python` and `sdk-js`.
- **Generic RPC**: Both SDKs expose `rpc(op, data)` to invoke any other control-plane operation directly.

## Python vs. Node.js SDK Comparison

| Aspect | Python (`opslet-sdk`) | Node.js (`@opslet/sdk`) |
| :--- | :--- | :--- |
| Repository | `opslet/sdk-python` | `opslet/sdk-js` |
| Runtime requirement | Python >= 3.10 | Node.js >= 20.0.0 (ESM only) |
| Core dependencies | `httpx>=0.27.0`, `websockets>=12.0` | `ws^8.18.0` (uses built-in `node:http` / `node:https` for HTTP) |
| Optional MQTT dependency | `paho-mqtt>=2.0.0` (`opslet-sdk[mqtt]`) | `mqtt>=5.0.0` (optional `peerDependencies`) |
| Server adapter | `create_asgi_app(hub)` (ASGI 3.0 / FastAPI / Starlette / uvicorn) | `attachToServer(httpServer, hub)` (`node:http` / Express / Fastify) |
| Naming & timeout units | `snake_case`; client/hub timeouts in **seconds** (`float`), `timeout_ms` on `exec`/`put_file`/`get_file` in milliseconds | `camelCase` (some options accept `snake_case` aliases); all timeouts uniformly in **milliseconds** (`number`) |
| Resource cleanup | `DirectClient` / `ConsoleHub` / `MqttBridge` all support `async with`; ASGI `lifespan.shutdown` auto-closes `hub` | Explicit `close()` / `stop()` / `detach()` plus `Symbol.asyncDispose` (`await using`) |
| Error object fields | `OpsletError.name` holds the error code name (e.g. `"TIMEOUT"`) | `OpsletError.name` is always `"OpsletError"`; the error code name is in `OpsletError.errorName` |
| Wait timeout / hub close errors | `wait_for_node` timeout raises `OpsletError(ErrorCode.TIMEOUT)`; `hub.close()` raises `OpsletError(ErrorCode.INTERNAL_ERROR)` | `waitForNode` timeout throws `OpsletError(ErrorCode.TIMEOUT)`; `hub.close()` throws `OpsletError(ErrorCode.INTERNAL_ERROR)` |

## Related Reference Docs

- Protocol frames & control envelope specification: [../reference/protocol.md](../reference/protocol.md)
- HTTP / WebSocket / MQTT API contracts & error codes: [../reference/api.md](../reference/api.md)
