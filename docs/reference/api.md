# API, Channels, and Error Codes Reference

English | [简体中文](api.zh-CN.md)

This reference summarizes all `opslet` control-plane operations (`op`), Direct and Reverse HTTP/WebSocket endpoints, MQTT Topic contracts, and unified error code tables.

---

## 1. Control-Plane Operations (JSON Envelope `op`)

### 1.1 System Operations (`sys.*`)

| `op` | `type` | Request / Event `data` | Response `data` |
| :--- | :---: | :--- | :--- |
| `sys.ping` | `req` -> `resp` | `{}` | `{"uptime_sec": u64, "active_tasks": u32, "active_xfers": u32}` |
| `sys.info` | `req` -> `resp` | `{}` | `node_id`, `hostname`, `os`, `arch`, `version`, `caps[]`, `limits: {max_tasks, max_xfers, chunk_size, window}`, `uptime_sec`, `active_tasks`, `active_xfers`, `cwd`, `reload_count`, `last_reload_status`, `reload_pending_confirm`, `reload_rollback_in_sec` |
| `sys.hello` | `event` (agent uplink) | `node_id`, `hostname`, `os`, `arch`, `version`, `caps[]`, `limits`, `reload_pending_confirm`, `reload_rollback_in_sec` | — (pushed on Reverse WS connect and embedded in Reverse HTTP `poll`; under MQTT, fetched by controller's initial `sys.info`) |
| `sys.reload` | `req` -> `resp` | `{"force"?: bool, "confirm_timeout_sec"?: u32}` (defaults: `force=false`, `confirm_timeout_sec=60`, range `0..3600`, `0` disables auto-rollback) | `{"ok": true, "reloading": true, "config_path": string, "confirm_timeout_sec": u32, "forced": bool, "active_tasks": u32, "active_xfers": u32}` (`4000` on validation/TLS PEM error, `4009` if confirmation pending, `4029` if active tasks/uploads exist and `force=false`) |
| `sys.reload.confirm` | `req` -> `resp` | `{}` | `{"ok": true, "confirmed": bool, "reload_count": u64}` (explicitly confirms pending reload and cancels auto-rollback; idempotent `confirmed=false` if no reload is pending) |
| `sys.restart` | `req` -> `resp` | `{"force"?: bool}` (default: `force=false`) | `{"ok": true, "restarting": true, "mode": "execv"\|"win_service"\|"win_spawn", "executable": string, "forced": bool, "active_tasks": u32, "active_xfers": u32}` (runs async shell-free `--check-config` preflight and Windows SCM policy check before draining; `4000` on preflight failure, `4009` if reload confirmation pending, `4029` if busy and `force=false`) |

- Possible `caps` entries (determined by enabled transport bitmask and compile-time switches): `"exec"`, `"file"`, `"http_srv"`, `"ws_srv"`, `"http_cli"`, `"ws_cli"`, `"mqtt"`.
- In `limits`, `chunk_size` is always reported as `65536`, and `window` reports the agent's configured `xfer_max_window` (default `16`).
- Possible `last_reload_status` values in `sys.info`: `"none"`, `"pending_confirm"`, `"ok"`, `"rolled_back"`.

### 1.2 Command and Script Execution (`exec.*`)

| `op` | `type` | Request / Event `data` | Response `data` |
| :--- | :---: | :--- | :--- |
| `exec.run` | `req` -> `resp` | `cmd` or `script` (at least one required); optional `shell`, `cwd`, `env` (up to 128 `string:string` pairs), `stdin`, `stdin_eof` (default `true`), `stream` (default `false` on Direct HTTP server, `true` otherwise), `timeout_ms` (default `60000`, max `3600000`) | **Streaming (`stream=true`)**: `{"task_id", "stream_id", "status": "running"}`<br>**Sync (`stream=false`)**: `{"task_id", "status": "exited", "exit_code", "reason", "stdout", "stderr", "truncated"}` |
| `exec.stdin` | `req` -> `resp` | `{"task_id", "data"?: string, "eof"?: bool}` | `{"ok": true}` (returns `4009 CONFLICT` if task is not running) |
| `exec.kill` | `req` -> `resp` | `{"task_id"}` | `{"ok": true, "status": "killed"}` |
| `exec.status` | `req` -> `resp` | `{"task_id"}` | `{"task_id", "stream_id", "status": "running"\|"exited", "exit_code": int\|null, "reason", "log_size": u64}` |
| `exec.log` | `req` -> `resp` | `{"task_id", "offset"?: u64, "limit"?: u32}` (default `limit=32768`, max `65536`) | `{"task_id", "offset", "next_offset", "eof": bool, "status", "exit_code": int\|null, "data": string}` |
| `exec.exit` | `event` (agent uplink) | `{"task_id", "stream_id", "exit_code", "reason", "duration_ms"}` | — (sent only when a streaming task exits, immediately after the `STDOUT` EOF frame) |

- `reason` values: `"ok"`, `"timeout"`, `"killed"`, `"error"` (`""` while running).
- Synchronous `stdout`/`stderr` are capped at `64 KiB` each; the merged ring log buffer is capped at `64 KiB`; exited tasks are retained for `120s`.

### 1.3 File Transfer (`file.*`)

The agent provides only the following file transfer control operations and events (no `file.stat` / `file.ls` / `file.rm`):

| `op` | `type` | Request / Event `data` | Response `data` |
| :--- | :---: | :--- | :--- |
| `file.put.init` | `req` -> `resp` | `path` (required); optional `size`, `mtime_ms`, `mode`, `chunk_size`, `segment_size`, `window`, `overwrite` (default `true`), `resume_id` | `{"xfer_id", "resume_id", "stream_id", "offset", "chunk_size", "segment_size", "window", "ack_interval"}` |
| `file.get.init` | `req` -> `resp` | `path` (required, must be a regular file); optional `offset` (u64, resume start offset), `expected_size` (u64, required when resuming), `expected_mtime_ms` (u64), `chunk_size`, `segment_size`, `window` | `{"xfer_id", "stream_id", "size", "mtime_ms", "mode", "offset", "chunk_size", "segment_size", "window", "ack_interval"}` |
| `file.seg.hash` | `event` (sender -> receiver) | `{"xfer_id", "stream_id", "seg_idx", "offset", "len", "sha256", "eof"}` | — (sent at the end of a logical segment so the peer verifies segment SHA-256 and advances the checkpoint) |
| `file.seg.ack` | `event` (receiver -> sender) | `{"xfer_id", "stream_id", "seg_idx", "confirmed_offset"}` | — (sent back after segment verification and flush succeed, confirming checkpoint advancement) |
| `file.abort` | `req` or `event` | `{"xfer_id"?: string, "stream_id"?: u32, "resume_id"?: string, "code"?: int, "reason"?: string}` | Returns `{"ok": true}` for `type="req"` (`4004 NOT_FOUND` if session not found); no response for `type="event"` |
| `file.done` | `event` (agent uplink) | `{"xfer_id", "stream_id", "size", "mtime_ms"?: u64}` | — (pushed after all segments pass verification and atomic write / sending completes) |

- `file.put.init` constraints: `size` and `mtime_ms` (u64) verify that the source did not change; `mode` range is `1..4095` (capped at `0777` / `511` when `OPSLET_ENABLE_EXEC=OFF`; `0` means unset).

---

## 2. Direct Server Endpoints (`--listen http(s)://` and `ws(s)://`)

| Method & Path | Authentication | Request / Response Notes |
| :--- | :--- | :--- |
| `POST /v1/rpc` | `OPSLET-HMAC-SHA256` mutual signing | Request body is a `type="req"` JSON control envelope; response `200 application/json` is a `type="resp"` envelope (`503` if channel table is full, `401` if unauthorized) |
| `GET /v1/tasks/{task_id}/log` | `OPSLET-HMAC-SHA256` mutual signing | Query params: `offset` (default `0`), `limit` (default `32768`, max `65536`); response `200` / `404` JSON `exec.log` envelope (`501` if exec is disabled) |
| `POST /v1/file/upload/init` | `OPSLET-HMAC-SHA256` mutual signing | Initializes or resumes a segmented upload session; `200` returns `{"v":1,"upload_id","resume_id","offset","segment_size"}` |
| `PUT /v1/file/upload/{upload_id}` | `OPSLET-HMAC-SHA256` mutual signing | Query param `offset`; streams a single segment and verifies its segment hash; `200` returns `{"v":1,"offset":u64}` |
| `POST /v1/file/upload/{upload_id}/commit` | `OPSLET-HMAC-SHA256` mutual signing | Commits the segmented upload session with atomic write. JSON body: `size` (required), optional `mtime_ms` (verifies source unchanged). `200`: `{"v":1,"size":u64}` |
| `DELETE /v1/file/upload/{upload_id}` | `OPSLET-HMAC-SHA256` mutual signing | Explicitly aborts the segmented upload session and removes the `.tmp` file. `200`: `{"v":1,"ok":true}` |
| `GET /v1/file` | `OPSLET-HMAC-SHA256` mutual signing | Downloads a file by query param `path`; supports single-range `Range`, returning mtime and segment hash headers |
| `GET /v1/ws` | Binary 2-step handshake + outer security record layer | Upgrades to WebSocket (accepts Binary frames only); plain HTTP requests on a standalone WS listener return `426 Upgrade Required` |
| `OPTIONS *` | None | Returns `204` CORS preflight response when `OPSLET_ENABLE_CORS=ON` and `cors_origin` is non-empty |

Detailed endpoint constraints:
- **`POST /v1/file/upload/init`**: JSON body takes `path` (required), optional `size`, `mtime_ms`, `mode` (decimal `<=4095`, or `<=511` when `OPSLET_ENABLE_EXEC=OFF`), `overwrite` (default `true`), `segment_size` (default `16 MiB`, range `1..32 MiB`), `resume_id`.
- **`PUT /v1/file/upload/{upload_id}`**: `offset` is required and must equal the server's current `confirmed_offset` (otherwise returns `409` with the server's `offset`); requires `Content-Length` or `Transfer-Encoding: chunked` (otherwise `411`); supports `Expect: 100-continue`; verifies segment hash against `X-Opslet-Content-Sha256`, truncating back and returning `422` on mismatch.
- **`GET /v1/file`**: Supports single-range `Range: bytes=start-end / start- / -suffix` (returns `206` or `416` with `Content-Range`); all `200`/`206` responses include `X-File-Mtime` and non-blocking precomputed range SHA-256 (`X-Opslet-Content-Sha256`, hard limit `64 MiB` per request; exceeding returns `413` to indicate segmented `Range` download is required).
- **`GET /v1/ws`**: Available when `ws_srv` is enabled (multiplexed on the same port under `--listen http(s)://`, or standalone under `--listen ws(s)://`). `AUTH_INIT`/`AUTH_RESP` handshake must complete within 5s (otherwise closed with `4401`). Both control envelopes and 16B stream frames are wrapped in the 20B security record header + 16B MAC.
- **`OPTIONS *`**: Allows methods `GET, POST, PUT, DELETE, OPTIONS`, request headers `Authorization, Content-Type, Range, X-Opslet-Ts, X-Opslet-Nonce, X-Opslet-Content-Sha256`, and exposes response headers `Content-Range, X-File-Mtime, X-Opslet-Ts, X-Opslet-Nonce, X-Opslet-Content-Sha256, X-Opslet-Sig, X-Opslet-Server-Ts`.

---

## 3. Reverse Console Endpoints (`--console http(s)://` and `ws(s)://`)

Both the agent and Control Hub (SDK) adapters (Python `create_asgi_app` / Node.js `attachToServer`) default to the `/v1/agent` prefix. All outbound Reverse HTTP requests from the agent carry `X-Node-Id: <node_id>` and `OPSLET-HMAC-SHA256` mutual signature headers, and verify the console's response signatures.

### 3.1 Reverse HTTP Endpoints (`--console http(s)://`)

| Method & Path | Direction & Contract |
| :--- | :--- |
| `POST /v1/agent/poll` | Agent uplink: `{"node": <hello_data>, "active_tasks": u32, "active_xfers": u32}`<br>Console `200` response: `{"interval_ms"?: u32, "messages": [<req/event envelope>, ...]}` |
| `POST /v1/agent/reply` | Agent uplink: `{"node_id": "...", "messages": [<resp/event envelope>, ...]}` (up to 64 messages per batch)<br>Console `200` response: `{"ok": true}` |
| `POST /v1/agent/frames` | Agent uplink: `Content-Type: application/octet-stream`, containing concatenated 16B+payload binary stream frames<br>Console `200` response: `{"ok": true}` |
| `GET /v1/agent/file/{xfer_id}` | After receiving `file.put.init`, the agent pulls staged files from the console in segments via `Range: bytes=S-E` |

Additional Reverse streaming and file endpoint constraints:
- **`POST /v1/agent/frames`**: Uses HTTP/1.1 Keep-Alive with `15s` reuse. Command output frames use a `512 KiB` buffer cap flushed on `16 KiB` / `200ms` / `EOF`; file GET frames are batched by `http_pull_chunk_size` (default `512 KiB`). SDK adapters enforce a default `8 MiB` request body cap.
- **`GET /v1/agent/file/{xfer_id}`**: Pulls segments by `http_pull_chunk_size` (default `512 KiB`, configurable `64 KiB..1 MiB`) over Keep-Alive. SDK adapters enforce `node_id` ownership (`403` on cross-node access), attach `X-File-Mtime`, and verify per-segment SHA-256 via `X-Opslet-Content-Sha256`.

### 3.2 Reverse WebSocket Endpoint (`--console ws(s)://`)

- Path: `GET /v1/agent/ws` (agent connects to the full WS URL specified in `--console`).
- Authentication: Within 5s after upgrade, the agent sends binary `AUTH_INIT` (carrying `node_id`). The console looks up the secret via `secret_provider`, validates it, and replies with `AUTH_RESP`. The first business frame with `seq >= 1` promotes the session and registers the node online. Failure or timeout closes the connection with `4401`.
- After connecting, the agent sends `sys.hello` first (if its `node_id` mismatches the authenticated `node_id`, the console responds with `4003 FORBIDDEN` and closes with `4403`).

---

## 4. MQTT Topic Contract (`--mqtt`)

Let `<pfx>` be `--mqtt-prefix` (default `"opslet"`), `<id>` be `node_id`, and `<ctrl_id>` be the controller instance identifier:

- **`<ctrl_id>` format**: `1..64` bytes, charset `[A-Za-z0-9._-]` (single-level topic-safe chars; no `/`, `+`, `#`, `:`, whitespace, or control chars). When not explicitly configured, controllers generate `c-` + `24` lowercase hex digits (e.g., `c-4f8a9c01e2b37d6510aa98ef`). Concurrent controllers sharing the same Broker + `<pfx>` must use distinct `<ctrl_id>` values.
- **`<pfx>` format**: `1..127` bytes of printable ASCII (`0x21..0x7E`), disallowing leading/trailing `/`, consecutive `//`, and MQTT wildcards `+`, `#` (single internal `/` allowed).
- **`<id>` format**: `1..127` bytes, charset `[A-Za-z0-9._:-]`.
- **Agent concurrency slots**: Up to `16` concurrent controller session slots per Broker connection, each with an independent transport channel and independent `HMAC-SHA256` security session state.
- **Handshake direction**: Controller initiates `AUTH_INIT` (payload carries target `node_id`) → agent replies `AUTH_RESP` (stored as `pending`) → controller sends initial `sys.info` (`DATA_CTRL`, `seq = 1`) to promote the session and retrieve node metadata.
- **Self-healing**: If the agent restarts or recycles a slot and receives a valid record with an unknown `sid`, it sends a rate-limited `SK`-signed `AUTH_RESET` (`flags = 0x03, sid = sid_old, seq = 0, payload = 16B random`). After verifying the signature, the controller clears stale pending calls and re-handshakes automatically without re-discovery.

| Topic | Publisher | Subscriber | QoS | Retain | Payload Format |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `<pfx>/<id>/status` | Agent | Console | `1` | `true` | Online: `{"node_id":"<id>","online":true,"ts":<wall_ms>}`<br>LWT/graceful offline: `{"node_id":"<id>","online":false}` |
| `<pfx>/<id>/c/<ctrl_id>/ctrl/down` | Controller | Agent | `1` | `false` | Outer security record (`AUTH_INIT` (initial, `sid = 0, seq = 0`) / `DATA_CTRL` wrapping a single JSON envelope) |
| `<pfx>/<id>/c/<ctrl_id>/ctrl/up` | Agent | Controller | `1` | `false` | Outer security record (`AUTH_RESP` / `AUTH_RESET` / `DATA_CTRL` wrapping a single JSON envelope; controller's first business request is `sys.info`) |
| `<pfx>/<id>/c/<ctrl_id>/stream/down` | Controller | Agent | `1` | `false` | Outer security record (`DATA_FRAME` wrapping 16B+payload stream frame) |
| `<pfx>/<id>/c/<ctrl_id>/stream/up` | Agent | Controller | File frames `1`<br>Output frames `0` | `false` | Outer security record (`DATA_FRAME` wrapping 16B+payload stream frame) |

### 4.1 Subscription and Acknowledgment Rules

All `SUBSCRIBE` packets use `QoS 1`, and `SUBACK` return codes must be checked to ensure none are `0x80` (failure):

- **Agent (`agent`)**:
  1. `<pfx>/<id>/c/+/ctrl/down`
  2. `<pfx>/<id>/c/+/stream/down`
  - Ordering constraint: The agent must receive `CONNACK(0)` and valid `SUBACK` for both wildcard downlink subscriptions before publishing the retained `online: true` `status` message. If `SUBACK` contains `0x80`, the agent closes the connection immediately and enters reconnect backoff.
- **Multi-node bridge (`MqttBridge`)**:
  1. `<pfx>/+/status`
  2. `<pfx>/+/c/<ctrl_id>/ctrl/up`
  3. `<pfx>/+/c/<ctrl_id>/stream/up`
- **Single-node direct client (`opsctl` / `web-console`)**:
  1. `<pfx>/<id>/c/<ctrl_id>/ctrl/up`
  2. `<pfx>/<id>/c/<ctrl_id>/stream/up`
  - Does not subscribe to `<pfx>/+/status` to avoid waking terminals on fleet-wide broadcasts.

### 4.2 `status` Probing and Non-Authoritative Semantics

Because `status` messages carry no dynamic MAC, controllers treat them as **non-authoritative trigger signals**:

- On `online: true`: If no active authenticated session exists locally, initiates `AUTH_INIT`→`AUTH_RESP`→`sys.info`. If an active session already exists, never resets it; instead triggers a rate-limited (`>= 3s` interval) signed `sys.ping` probe. If the agent actually restarted, it replies with a signed `AUTH_RESET` to trigger a seamless re-handshake.
- On `online: false`: Triggers the same rate-limited signed `sys.ping` probe (`5s` timeout) for registered nodes. Marks the node offline only if the probe fails and `activeSid` did not change during the probe.

---

## 5. Unified Error Code Tables

### 5.1 Control-Plane Error Codes (`opslet_err_code_t` / `ErrorCode`)

| Code | Symbol | Common HTTP Mapping | Description |
| :---: | :--- | :---: | :--- |
| `0` | `OK` | `200` | Success (no error) |
| `4000` | `BAD_REQUEST` | `400` | Malformed request, missing/invalid parameters, or protocol validation failure |
| `4001` | `UNAUTHORIZED` | `401` | Missing or invalid authentication token |
| `4003` | `FORBIDDEN` | `403` | Permission denied (e.g., escaping `--root-dir`, cross-node staged file pull, WS node identity mismatch) |
| `4004` | `NOT_FOUND` | `404` | Unknown `op`, unknown route, or task/file not found |
| `4008` | `TIMEOUT` | `408` | RPC, command execution, or transfer wait timeout |
| `4009` | `CONFLICT` | `409` | State conflict (e.g., target exists with `overwrite=false`, writing stdin to an exited task) |
| `4029` | `BUSY` | `429` / `503` | Concurrency limit reached (`max_tasks`, `max_xfers`, channel table full, or Reverse HTTP queue full) |
| `4220` | `CHECKSUM_MISMATCH` | `422` | File SHA-256 hash or byte length verification mismatch |
| `5000` | `INTERNAL_ERROR` | `500` | Unexpected internal I/O, process spawn, or memory allocation error |
| `5001` | `NOT_SUPPORTED` | `501` | Feature compiled out (e.g., `EXEC` or `FILE_XFER` disabled) or unsupported in current mode |

### 5.2 Console Adapter WebSocket Close Codes

| Close Code | Trigger Condition |
| :---: | :--- |
| `4401` | Authentication failure, handshake timeout (5s), or security record verification failure |
| `4403` | Node identity mismatch (`FORBIDDEN`) |
| `4404` | WebSocket path mismatch |
| `1002` | Other protocol error (`OpsletError`) |
| `1009` | Single WebSocket message exceeds size limit (default `2 MiB`) |
