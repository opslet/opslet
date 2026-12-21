# `agent` Managed Node (`opslet`)

English | [简体中文](agent.zh-CN.md)

`agent` implements the lightweight managed node `opslet` (CMake target `opslet_agent`), targeting Linux servers, embedded MIPS/ARM routers, and edge nodes. It provides remote command execution, streaming file transfer, and 5 configurable transport adapters with low memory footprint.

---

## 1. Runtime Architecture and Concurrency Model

`opslet` uses a **single-threaded network event loop + bounded worker threads + wakeup backpressure bridge** architecture:

```text
  [Transport Adapters: http_srv / ws_srv / http_cli / ws_cli / mqtt]
                           │  (single-threaded network event loop)
                           ▼
             [Dispatcher: Auth / Control Plane / Stream Frames]
               ├──▶ [Exec Manager] ◀──(wakeup queue + backpressure)── [Exec Worker Threads]
               └──▶ [File Transfer Engine] (event-driven streaming I/O on main thread)
```

- **Main loop**: Polls network events periodically (`50ms` when idle, `5ms` when events are pending), draining the wakeup queue, running transport periodic maintenance, checking command timeouts, and cleaning up expired resumable transfers in sequence. If outgoing data remains pending after draining, it performs an additional zero-wait poll to flush send buffers immediately.
- **Cross-thread wakeup and backpressure (initialized only when `OPSLET_ENABLE_EXEC=ON`)**:
  - Uses a socketpair to wake the main thread, with a queue capacity of `128`. Output events can occupy at most `96` slots, reserving `32` slots by count for process exit events so output bursts cannot block exit notifications from being enqueued.
  - The main thread processes at most `32` events per tick, preserving strict FIFO order per `stream_id`, and checks the send watermark before consuming output. When the peer consumes slowly, dequeuing pauses to apply backpressure to the child process pipe.
- **Graceful shutdown**: Upon catching `SIGINT` / `SIGTERM`, marks shutdown state, performs process-tree termination on all child processes, cleans up incomplete temporary files, gracefully disconnects active transports (MQTT proactively publishes an offline retained message), and releases TLS resources.

---

## 2. Configuration, Authentication, and Dispatching

- **Configuration loading**:
  - Precedence: `built-in defaults < config file (-c/--config) < environment variables (OPSLET_*) < CLI flags`.
  - The config file auto-detects JSON objects (first non-whitespace byte `{`) or `key=value` format (`#` comments), up to `1 MiB`, accepting only canonical `snake_case` keys. Boolean values (`tls_insecure` / `OPSLET_TLS_INSECURE`) are strictly validated.
  - Supports `OPSLET_*` environment variables for all configuration keys, as well as the temporary directory environment variable used when writing temporary scripts (`TMPDIR` on POSIX, defaulting to `/tmp`; system temp directory on Windows).
  - If `--id` / `--node-id` is omitted, defaults to `hostname` (valid charset `[A-Za-z0-9._:-]`, max 127 bytes), falling back to `opslet-node`.
- **Authentication and routing**:
  - Enables mutual `HMAC-SHA256` verification across all protocols using `--token` (SK) and `node_id` (AK): HTTP endpoints use `OPSLET-HMAC-SHA256` mutual request/response signing with a bounded nonce cache (supporting `401` `X-Opslet-Server-Ts` clock-skew calibration); WS and MQTT use a 2-step binary handshake (`AUTH_INIT`/`AUTH_RESP`) + 20-byte security record header + 16-byte MAC + 64-bit anti-replay window.
  - Supported control operations: `sys.ping`, `sys.info`, `exec.run`, `exec.stdin`, `exec.kill`, `exec.status`, `exec.log`, `file.put.init`, `file.get.init`, `file.seg.hash`, `file.seg.ack`, `file.abort`. Features compiled out return `5001 NOT_SUPPORTED`; unknown operations return `4004 NOT_FOUND`.
  - Stream IDs (`stream_id`) are allocated sequentially starting from `1001`. Events pushed by the agent (`sys.hello`, `exec.exit`, `file.seg.hash`, `file.seg.ack`, `file.done`, `file.abort`) use `ev-<seq>` as their message ID.

For complete CLI flags, config keys, and defaults, see [../reference/cli-and-config.md](../reference/cli-and-config.md).

---

## 3. Command and Script Execution

Controlled by build option `OPSLET_ENABLE_EXEC`, providing PTY-less asynchronous and synchronous command/script execution:

- **Concurrency and slots**: Maximum concurrent running tasks is controlled by `--max-tasks` (default `4`, range `1..16`). The internal slot pool holds `32` slots; exited tasks are retained for `120s` for subsequent `exec.status` / `exec.log` queries (when full, the oldest exited task is evicted).
- **Command vs. script**:
  - `cmd` spawns the child process directly.
  - `script` generates a 16-character random hex suffix via CSPRNG and exclusively creates a `0600` temporary file (retrying up to `8` times on collision; `.sh` by default on POSIX; on Windows, `.cmd` with leading UTF-8 BOM stripped for `cmd.exe`, `.ps1` with leading UTF-8 BOM prepended for PowerShell), and automatically removes it when the task finishes.
- **Dual-channel concurrent reading and async `stdin`**: Each task has a primary worker reading `stdout` and a helper thread reading `stderr` concurrently (max `8192` bytes per chunk) to avoid pipe deadlocks. An independent `stdin` writer thread with a `128 KiB` bounded async queue prevents a child process blocking on stdin from stalling the main event loop.
- **Synchronous vs. streaming mode and output sanitization**:
  - `stream=true` (default for WS / Reverse HTTP / MQTT): responds immediately with `running`, streams `STDOUT`/`STDERR` binary frames in real time, and on exit sends a 0-byte `STDOUT` frame (with `EOF` flag) followed by an `exec.exit` event.
  - `stream=false` (default for Direct HTTP): defers the response until process exit and returns `stdout` / `stderr` in one payload (capped at `64 KiB` each; sets `truncated: true` if exceeded).
  - Output returned inside JSON control envelopes (synchronous `stdout`/`stderr` and `exec.log`) automatically replaces embedded NUL (`0x00`) and invalid/truncated UTF-8 byte sequences with `U+FFFD` to avoid strict JSON/WS UTF-8 validation failures. On Windows agents, the pipe read layer adaptively normalizes non-UTF-8 local code-page output to UTF-8 line by line (Linux passes raw bytes through unchanged).
- **Merged ring log buffer**: All tasks retain the latest `64 KiB` of merged output for retrieval via `exec.log` or `GET /v1/tasks/{task_id}/log`.
- **Timeout and process-tree termination**: Deadlines are checked every `200ms` (default timeout `60s`, max `3600s`). On timeout or `exec.kill`, the entire process tree is forcibly terminated and `stdin` is closed. Network disconnects do not terminate running tasks; they only unbind the channel, and tasks remain queryable via `exec.status`/`exec.log`.

---

## 4. Low-Memory Streaming File Transfer

Controlled by build option `OPSLET_ENABLE_FILE_XFER`. Direct HTTP transfers and protocol chunked transfers **share** the `--max-xfers` concurrency quota (default `2`, range `1..8`) and a unified suspended resumable-transfer session table (default capacity `8`, TTL `3600s`, periodically purging expired entries and `.tmp` files):

- **Atomic write, segment verification, and resumable transfer**:
  - Uploads are always written to an exclusive `0600` temporary file in the target directory (`.<basename>.opslet.<tag>.tmp`), with SHA-256 computed and verified independently per logical segment. After each segment passes verification and `fflush`, the confirmed offset advances. On disconnect or interruption, `.tmp` is truncated back to the confirmed offset and suspended for resumption via `resume_id`.
  - Once all segments pass verification and final size and source `mtime_ms` match, optional `chmod` is applied (capped at `0777` when `OPSLET_ENABLE_EXEC=OFF`) followed by atomic publication (when `overwrite=false`, Linux prefers `renameat2(RENAME_NOREPLACE)` to prevent overwrite races). Single-file uploads are bounded by `--max-file-size` (default `1 GiB`; `0` disables the limit).
- **Direct HTTP streaming channel**:
  - **Unified segmented upload**: `POST /v1/file/upload/init` creates or resumes a session (default segment `16 MiB`, range `1..32 MiB`); `PUT /v1/file/upload/{upload_id}?offset=<u64>` streams data directly to disk during header handling and verifies segment SHA-256 (supporting `Content-Length`, `Transfer-Encoding: chunked`, and `Expect: 100-continue`); `POST /v1/file/upload/{upload_id}/commit` validates final state and performs atomic write publication; `DELETE /v1/file/upload/{upload_id}` explicitly aborts and cleans up.
  - **Enhanced Range download (`GET /v1/file`)**: Reads in `16 KiB` chunks with `32 KiB` send-watermark backpressure; supports single-range `Range` requests (`206 Partial Content` / `416`); responses include `X-File-Mtime` and non-blocking precomputed range SHA-256 (`X-Opslet-Content-Sha256`, capped at `64 MiB` per request; exceeding returns `413` to guide segmented downloads).
- **Protocol chunked channel**:
  - Implements `file.put.init`, `file.get.init`, `file.seg.hash`, `file.seg.ack`, and `file.abort` control flows (no built-in directory listing or file deletion).
  - Negotiates `chunk_size` (default `64 KiB`, range `4..64 KiB`), logical segment size `segment_size` (default `4 MiB`, range `256 KiB..32 MiB`), and sliding window `window` (default max `16`, range `1..32`), using cumulative `FILE_ACK` (sent every `max(1, window / 2)` frames, `200ms`, segment boundary, or EOF) with a `30s` idle timeout before suspending.
  - Over Reverse HTTP (`--console http(s)://...`), bridges `file.put.init` to `GET /v1/agent/file/{xfer_id}` Keep-Alive segmented pulls (default `512 KiB`) and `file.get.init` to `POST /v1/agent/frames` batched uploads with segment hash verification.

---

## 5. Multi-Transport Management

The transport manager mounts and drives multiple transport links in the same process according to enabled options (at most 1 listener + 1 Reverse Console Connection + 1 MQTT Connection concurrently; partial startup failure atomically rolls back initialized links). It manages up to `64` active logical channels (isolating output and disconnect cleanup by `channel_id`) and keeps separate preloaded server and client TLS PEM buffers (`2 MiB` per file max):

| Transport | Enable Option & `caps` Tag | Role & Responsibility |
| :--- | :--- | :--- |
| Direct HTTP Server | `--listen http(s)://...` (`http_srv`, plus `ws_srv` when `WS_SERVER` is compiled in) | Serves `/v1/rpc`, `/v1/tasks/{id}/log`, `/v1/file`, `/v1/file/upload/*` and multiplexes `/v1/ws` on the same port (returns `501` for `/v1/ws` if WS is compiled out); supports connection limits, timeouts, and optional CORS |
| Direct WS Server | `--listen ws(s)://...` (WS-only `ws_srv`) or same-port multiplexing | Handles `GET /v1/ws` upgrades, max `32` concurrent connections, `5s` handshake timeout, `512 KiB` stream send high-watermark (`256 KiB` control frame buffer cap); standalone WS listener returns `426 Upgrade Required` for plain HTTP requests |
| Reverse HTTP Client | `--console http(s)://...` (`http_cli`) | 4 sub-connections coordinate outbound polling to the console for async commands, frame uploads, and file pulls |
| Reverse WS Client | `--console ws(s)://...` (`ws_cli`) | Connects outbound to the console with `X-Node-Id`, performing 2-step handshake, security record framing, and reconnect |
| MQTT Client | `--mqtt <url>` (`mqtt`) | Supports concurrent multi-controller management and streaming over an MQTT Broker |

Key runtime details:

- **Reverse HTTP 4-sub-connection design**: `poll` (short-lived connection, adaptive backoff, `35s` hang timeout), `reply` (short-lived connection, queue cap `64`, `1s..30s` exponential backoff retry on failure), `frames` (HTTP/1.1 Keep-Alive `15s` reuse; `512 KiB` command output buffer cap flushed on `16 KiB` / `200ms` / EOF; file downloads batched by `http_pull_chunk_size`; up to `3` retries), `file` (HTTP/1.1 Keep-Alive `15s` reuse; Range pulls by `http_pull_chunk_size` default `512 KiB` with per-segment SHA-256 and `X-File-Mtime` verification; up to `3` retries per segment; queue cap `8`).
- **Reverse WS heartbeat and reconnect**: `15s` connect timeout; sends `sys.hello` after handshake; sends Ping after `25s` idle with `10s` Pong timeout; reconnect backoff `1s..60s` (`±20%` jitter).
- **MQTT concurrency, QoS, and flood protection**: Uses MQTT 3.1.1 (`client_id=opslet-<safe_prefix>-<safe_node_id>`, characters outside `[A-Za-z0-9_-]` replaced with `-`, max `262` bytes; `keepalive=30s`, `20s` idle Ping / `10s` timeout). Control and file frames use QoS 1; `STDOUT`/`STDERR` frames use QoS 0. Retained `status` message pairs with LWT. A single connection maintains `16` concurrent controller slots and publishes `online:true` only after subscribing and verifying `SUBACK`. Incoming `AUTH_INIT` verifies the `SK` MAC before allocating a slot; idle slots are evicted in tiers (`15s` pending / `60s` active protection window / `300s` idle). Unknown `sid` triggers rate-limited `AUTH_RESET` (per-slot `>=1s`, global `4/s`).
- **Outbound DNS resolution**: When `--dns` / `OPSLET_DNS` is not configured, outbound links default to async host OS resolution while preserving original `Host:` headers and TLS SNI—Reverse WS and MQTT re-resolve on every reconnect, while Reverse HTTP's 4 sub-connections share a `30s` short-TTL cache that invalidates immediately on any sub-connection connect failure. When `--dns` is specified, the configured UDP DNS server is used instead.

For all endpoint paths, payloads, and topic specifications, see [../reference/api.md](../reference/api.md).
