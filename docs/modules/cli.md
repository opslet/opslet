# `cli` Control Client (`opsctl`)

English | [简体中文](cli.zh-CN.md)

`cli` implements the zero-external-runtime-dependency C11 CLI control client `opsctl` (CMake target `opslet_cli`). It supports Direct Connection to `opslet` agents listening via `--listen` (HTTP / WebSocket), as well as MQTT Connection via `mqtt://` / `mqtts://` to an MQTT Broker for managing agents running with `--mqtt`.

---

## 1. Capabilities and Scope

- **CLI and configuration parsing**: Supports CLI flags, `-c` / `--config` config files (JSON / `key=value`), and `OPSLET_*` environment variables (precedence: `defaults < config file < environment variables < CLI flags`).
- **Multi-protocol transport and interaction**: Supports HTTP, WebSocket, and MQTT, covering node probing, async/sync command execution, large-file resumable transfer, and simulated continuous `shell` sessions.
- **Cross-platform terminal I/O**: Supports UTF-8 stdin/stdout and non-blocking `stdin` forwarding on both POSIX and Windows consoles, with human-readable text and `--json` structured output modes.

> `opsctl` can connect directly to an MQTT Broker via `-H mqtt://... -n <node_id>` to manage agents enabled with `--mqtt` (without going through `ConsoleHub`). If agents connect outbound via `--console` (Reverse Console Connection), use `ConsoleHub` in [../sdks/README.md](../sdks/README.md).

---

## 2. Multi-Protocol Auto-Selection and Connection Strategy (`--proto auto`)

### 2.1 Direct HTTP / WebSocket Auto-Selection

When the target URL uses `http(s)://` or `ws(s)://`, `opsctl` selects the protocol based on the URL and operation type:

- **URL normalization**:
  - `http(s)://host:port`: HTTP base URL remains as given; WebSocket URL maps automatically to `ws(s)://host:port/v1/ws`.
  - `ws(s)://host:port[/v1/ws]`: Treated as an explicit WS target; does not fall back to HTTP.
- **Per-operation routing**:
  - **Standard control commands** (`info`, `ping`, `status`, `kill`, `log`, `exec --no-stream`): Prefers HTTP (unless a WS URL was explicitly specified, WS is already open, or HTTP was already detected unavailable). Automatically switches to WS if HTTP returns `426 Upgrade Required`.
  - **Streaming commands and `shell`**: Prefers WebSocket for real-time separated `stdout`/`stderr` and low-latency `stdin`. If the WS handshake returns `400`/`404`/`405`/`501` (HTTP-only agent), automatically falls back to HTTP `exec.run` + adaptive polling of `GET /v1/tasks/{id}/log` (`40ms..200ms` idle, `20ms` after writing stdin or killing; under HTTP fallback, remote `stdout`/`stderr` are merged into local `stdout`).
  - **File transfer (`put` / `get`)**: Prefers native HTTP segmented upload (`put` starts with a lightweight `POST /v1/file/upload/init`) and download (`GET /v1/file` attempts a single download first, automatically switching to `16 MiB` segmented `Range` download on `413` or when `--resume` hits a checkpoint). Automatically falls back to WS sliding-window chunked transfer (default `4 MiB` logical segment, `window = 16`, cumulative ACK) on `426`.
- **Explicit lock and auth failure**: `--proto http` or `--proto ws` enforces a single protocol without fallback. HTTP `401` authentication failure exits immediately with an error without fallback.

### 2.2 MQTT Connection

- When `-H` is `mqtt://` / `mqtts://`, `--proto auto` automatically selects MQTT (explicit `--proto http|ws` reports a protocol/URL mismatch). With explicit `--proto mqtt`, `tcp://`, `tcps://`, `ssl://`, `tls://`, `ws://`, and `wss://` (MQTT-over-WebSocket) are also accepted. `-n/--node-id` is required; `--mqtt-prefix`, `--mqtt-user`, `--mqtt-pass`, and their corresponding environment variables are supported.
- **Connect and handshake flow**: DNS resolution → MQTT 3.1.1 connect (`clean_session=true`, `keepalive=30s`) → subscribe to `{prefix}/{node_id}/c/{ctrl_id}/ctrl/up` and `stream/up` and verify `SUBACK` contains no `0x80` → send `AUTH_INIT` with a randomly generated `ctrl_id` (`1.5s` retry interval; returns timeout error on expiration) → activate security session upon receiving a valid `AUTH_RESP`.
- **Subcommands and self-healing**: All subcommands (`info`, `ping`, `exec`, `put`, `get`, `status`, `log`, `kill`, `shell`) reuse the same streaming frame and sliding-window chunked logic as WS; `put`/`get` report `proto` as `mqtt`. Upon receiving a rate-limited, `SK`-verified `AUTH_RESET` from the agent, `opsctl` automatically re-handshakes and transparently resends the current idempotent request.

### 2.3 DNS Resolution Strategy

When `--dns` / `OPSLET_DNS` is unset, `opsctl` defaults to asynchronous host OS resolution for `--host` before first connect (governed by `--timeout` and `Ctrl+C`), preserving the original hostname in HTTP/WS `Host:` headers and TLS SNI. The cache is invalidated on connect failure or timeout so long-running sessions like `shell` or `log --follow` re-resolve on reconnect. When `--dns` / `OPSLET_DNS` is set, resolution uses the specified UDP DNS server.

---

## 3. Common Commands and Usage

For full flags, environment variables, and exit codes, see [../reference/cli-and-config.md](../reference/cli-and-config.md).

### 3.1 Node Probing and Info

```bash
opsctl -H http://127.0.0.1:8380 -t "$OPSLET_TOKEN" info
opsctl ping
opsctl info --json
```

### 3.2 Command and Script Execution (`exec`)

```bash
# Single argument preserves raw shell syntax (pipes, redirects, variable expansion)
opsctl exec "ps aux | head -n 5"

# Multiple arguments are safely joined (arguments with special chars are single-quote escaped)
opsctl exec echo "hello world"

# Set working directory and environment variables (-e may be repeated up to 128 times)
opsctl exec -C /var/log -e LANG=C "ls -la"

# Execute a local script file, or read a script from stdin (max 4 MiB)
opsctl exec -f ./deploy.sh
cat ./check.sh | opsctl exec -f -

# Forward local stdin (cannot be combined with -f -)
echo "line1" | opsctl exec -i "cat"

# Disable streaming and wait synchronously (--no-stream)
opsctl exec --no-stream --json "uname -sr"
```

- Pressing `Ctrl+C` during interactive or streaming execution sends `exec.kill` to the agent and waits for process-tree termination (up to `2s`).
- Asynchronous or long-running tasks can be managed with `opsctl status <task_id>`, `opsctl log <task_id> [-f]`, and `opsctl kill <task_id>`.

### 3.3 File Upload and Download (`put` / `get`)

```bash
# Upload a file (overwrites by default; --no-overwrite refuses overwrite; --resume enables cross-process resumable transfer)
opsctl put ./app.bin /opt/app/app.bin --mode 0755
opsctl put ./config.json /etc/app/config.json --no-overwrite
opsctl put ./large.iso /data/large.iso --resume

# Download a file (writes to an exclusive temp file in the same directory, verifies each segment, then atomically replaces; --resume enables resumable transfer)
opsctl get /var/log/app.log ./app.log
opsctl get /data/large.iso ./large.iso --resume
```

- **Streaming segment verification**: All protocols uniformly use per-segment independent SHA-256 verification + final total size check + source `(size, mtime_ms)` consistency check. Uploads do not require pre-reading the entire local file, enabling low-memory streaming for very large files.
- **Automatic disconnect recovery and `--resume`**: On transient drops within a single transfer, HTTP attempts each segment up to 3 times (2 retries after failure), while WS/MQTT automatically rebuilds the stream from the last segment checkpoint (up to 10 consecutive failures). Passing `--resume` writes a lightweight sidecar state file (`.<filename>.opslet.resume.json`) in the same local directory; re-running the same command after interruption resumes from the last confirmed segment and cleans up the sidecar upon completion.
- **Progress display**: When `stderr` is a TTY and `--json` is off, refreshes a single-line progress and rate indicator every `100ms`.

---

## 4. Simulated `shell` Session Mechanism and Limitations

`opsctl shell [-C <dir>]` provides a continuous terminal experience via a client-side state machine without a PTY or a persistent remote shell process:

### 4.1 Local State Management
1. **Initialization**: Calls `sys.info` on startup to retrieve `node_id` and the initial working directory (overridable via `-C`), displaying the prompt `opslet(<node_id>):<cwd>$ ` on TTYs.
2. **Automatic directory tracking (`cd`)**: Does not parse `cd` locally. Every command submitted to the remote node is wrapped with a POSIX `EXIT` trap that prints an internal marker carrying a per-command random nonce `\n__OPSLET_PWD_<nonce>__:<pwd>\n` before exiting (preventing remote output from spoofing directory changes). The client streaming filter strips this marker in real time and updates the local `cwd`.
3. **Exit code chaining (`$?`)**: If the previous command exited with a non-zero code, `(exit <N>)` is prepended to the next script so `$?` remains continuous.
4. **Local environment variables**: Tracks up to `64` environment variables, sent in the `env` field of each `exec.run` request.

### 4.2 Built-in Directives

| Directive | Description |
| :--- | :--- |
| `exit [N]` / `quit [N]` | Exits the session with exit code `N & 0xFF` (defaults to the last command's exit code) |
| `export KEY=VAL ...` | Intercepted locally and persisted to subsequent commands when valid identifiers and no unquoted shell metacharacters are present; otherwise forwarded to the remote node |
| `unset KEY ...` | Follows the same rule; removes variables from the local environment table |
| `:put <local> <remote> [--mode <octal>] [--no-overwrite] [--resume]` | Uploads a file within the session; relative `<remote>` paths resolve against the current `cwd` |
| `:get <remote> <local> [--resume]` | Downloads a file within the session; relative `<remote>` paths resolve against the current `cwd` |

### 4.3 Known Limitations
- **No PTY**: Full-screen or raw-key interactive programs such as `vim`, `top`, `less`, and `ssh` are not supported, nor are Tab completion or readline history editing.
- **No interactive stdin forwarding**: Commands executed inside `shell` mode always use `use_stdin=false`.
- **Only `cwd` and `export` variables persist**: Unexported shell local variables, functions, and aliases do not persist across commands.
- **POSIX `trap EXIT` dependency**: The target node's default shell must support POSIX `trap ... EXIT` for automatic `cwd` tracking.
- **Single-line input limit**: `256 KiB`.
- **Signal behavior**: `Ctrl+C` at the prompt prints a newline and redraws the prompt; `Ctrl+C` during command execution triggers `exec.kill` (waiting up to `2s`); `Ctrl+C` during `:put`/`:get` aborts the current transfer and returns to the prompt.
