# CLI and Configuration Reference

English | [简体中文](cli-and-config.zh-CN.md)

## 1. Managed Node `opslet`

### 1.1 Startup and Configuration Precedence

- Precedence: **Built-in defaults < Config file (`-c` / `--config`) < Environment variables (`OPSLET_*`) < CLI flags**.
- All long options taking a value accept both `--opt <val>` and `--opt=<val>` forms (short option `-c <path>` uses space separation).
- Config files have a `1 MiB` size limit (supporting wide-character paths and stripping optional leading UTF-8 BOM): if the first non-whitespace byte is `{`, parsed as a JSON object; otherwise parsed as `key=value` (ignoring `#` comment lines and stripping matching single/double quotes).
  - **Canonical keys only**: Both JSON and `key=value` recognize only canonical `snake_case` key names.
  - **JSON config files** ignore unknown keys (a `null` field value is treated as omitted), but exit immediately with code `2` on JSON syntax errors, type mismatches, overlong strings, or out-of-range numbers (e.g., `poll_sec` outside `1..86400`, `max_tasks`/`max_xfers` out of range).
  - **`key=value` config files** exit immediately with code `2` on unknown keys, invalid booleans (only `1`/`0`/`true`/`false`/`yes`/`no`/`on`/`off`, case-insensitive), or invalid values.
- **Environment variables**: Supports `OPSLET_<UPPER_SNAKE_KEY>` corresponding one-to-one with every config key (plus `TMPDIR` for temporary script storage on POSIX; Windows uses the system temp directory). Boolean env vars (`OPSLET_TLS_INSECURE`, `OPSLET_ENCRYPT`) strictly validate literals and exit on invalid values.

### 1.2 Full Table of Flags, Config Keys, and Environment Variables

| CLI Flag | Config Key (JSON / `key=value`) | Environment Variable | Default | Range & Validation |
| :--- | :--- | :--- | :--- | :--- |
| `-c, --config <path>` | — | — | None | Config file path (max `1 MiB`) |
| `--id <str>`, `--node-id <str>` | `node_id` | `OPSLET_NODE_ID` | Hostname or `"opslet-node"` | Length `1..127`, charset `[A-Za-z0-9._:-]` only |
| `--token <str>` | `token` | `OPSLET_TOKEN` | Empty | Required; CR/LF forbidden |
| `--listen <url>` | `listen` | `OPSLET_LISTEN` | Empty (if `listen`/`console`/`mqtt` are all empty, auto-fills `http://0.0.0.0:8380` or `ws://0.0.0.0:8380` based on compiled capabilities; client-only builds exit with error) | Direct Connection server listener URL (`http://` / `https://` / `ws://` / `wss://`). `http(s)://` enables `http_srv` (and `/v1/ws` on the same port if `WS_SERVER` is compiled in); `ws(s)://` starts a standalone WS-only listener (`ws_srv`, plain HTTP requests return `426`). May coexist with `--console` and `--mqtt` |
| `--console <url>` | `console` | `OPSLET_CONSOLE` | Empty | Reverse Console Connection URL (`http(s)://` enables Reverse HTTP `http_cli`; `ws(s)://` enables Reverse WS `ws_cli`). May coexist with `--listen` and `--mqtt` |
| `--mqtt <url>` | `mqtt` | `OPSLET_MQTT` | Empty | MQTT Broker URL (`mqtt://` / `mqtts://` / `tcp://` / `tcps://` / `ssl://` / `tls://` / `ws://` / `wss://`). May coexist with `--listen` and `--console` |
| `--mqtt-user <str>` | `mqtt_user` | `OPSLET_MQTT_USER` | Empty | MQTT Broker username |
| `--mqtt-pass <str>` | `mqtt_pass` | `OPSLET_MQTT_PASS` | Empty | MQTT Broker password |
| `--mqtt-prefix <str>` | `mqtt_prefix` | `OPSLET_MQTT_PREFIX` | `"opslet"` | Printable ASCII; leading/trailing `/`, `//`, `+`, `#` forbidden |
| `--poll-sec <n>` | `poll_sec` | `OPSLET_POLL_SEC` | `60` s | Reverse HTTP idle poll interval (seconds), range `1..86400` |
| `--root-dir <dir>` | `root_dir` | `OPSLET_ROOT_DIR` | Empty (unrestricted) | Must be an existing directory, canonicalized via `realpath` at startup; serves as base for relative paths, default `exec` working directory, and `sys.info` `cwd` |
| `--max-tasks <n>` | `max_tasks` | `OPSLET_MAX_TASKS` | `4` | Max concurrent exec tasks, range `1..16` |
| `--max-xfers <n>` | `max_xfers` | `OPSLET_MAX_XFERS` | `2` | Max concurrent file transfers (shared by HTTP and chunked), range `1..8` |
| `--max-file-size <bytes>` | `max_file_size` | `OPSLET_MAX_FILE_SIZE` | `1073741824` (`1 GiB`) | Single-file upload size limit in bytes (applies to HTTP segmented upload and `file.put.init`); `0` means unlimited; uploads exceeding the limit are rejected |
| `--xfer-resume-ttl-sec <n>` | `xfer_resume_ttl_sec` | `OPSLET_XFER_RESUME_TTL_SEC` | `3600` | Retention duration (seconds) for suspended upload resume sessions and `.tmp` files, range `60..86400` |
| `--xfer-resume-cap <n>` | `xfer_resume_cap` | `OPSLET_XFER_RESUME_CAP` | `8` | Max slots in suspended upload resume table, range `1..32` (evicts oldest suspended session and removes `.tmp` when full) |
| `--xfer-max-window <n>` | `xfer_max_window` | `OPSLET_XFER_MAX_WINDOW` | `16` | Sliding-window negotiation cap for streaming file transfers, range `1..32` (also reported in `sys.info` `limits.window`) |
| `--http-pull-chunk-size <bytes>` | `http_pull_chunk_size` | `OPSLET_HTTP_PULL_CHUNK_SIZE` | `524288` (`512 KiB`) | Per-slice byte size for Reverse HTTP (`--console http(s)://...`) file pulls/pushes, range `65536..1048576` (`64 KiB..1 MiB`) |
| `--tls-server-cert <path>` | `tls_server_cert` | `OPSLET_TLS_SERVER_CERT` | Empty | Server TLS certificate PEM path (max `2 MiB`); applies only to `--listen https://` / `wss://`; must be paired with `--tls-server-key` |
| `--tls-server-key <path>` | `tls_server_key` | `OPSLET_TLS_SERVER_KEY` | Empty | Server TLS private key PEM path (max `2 MiB`); applies only to `--listen https://` / `wss://`; must be paired with `--tls-server-cert`; `BUILTIN` builds support unencrypted `secp256r1` EC and RSA (1024–4096 bits) keys in SEC1 / PKCS#1 / PKCS#8 PEM format |
| `--tls-server-ca <path>` | `tls_server_ca` | `OPSLET_TLS_SERVER_CA` | Empty | Server mTLS client CA PEM path (max `2 MiB`); providing it enforces client certificate verification (requires `OPSLET_ENABLE_MTLS=ON` and a non-`BUILTIN` backend) |
| `--tls-client-ca <path>` | `tls_client_ca` | `OPSLET_TLS_CLIENT_CA` | Empty | Outbound client CA PEM path (max `2 MiB`) for verifying upstream server certs on `--console` and `--mqtt` encrypted links (required for `OPENSSL` / `MBEDTLS` outbound TLS unless `--tls-insecure` is set; skipped with a `WARN` log on `BUILTIN` builds; single file may concatenate multiple root certs) |
| `--tls-client-cert <path>` | `tls_client_cert` | `OPSLET_TLS_CLIENT_CERT` | Empty | Outbound client mTLS certificate PEM path (max `2 MiB`) for `--console` and `--mqtt`; must be paired with `--tls-client-key` |
| `--tls-client-key <path>` | `tls_client_key` | `OPSLET_TLS_CLIENT_KEY` | Empty | Outbound client mTLS private key PEM path (max `2 MiB`) for `--console` and `--mqtt`; must be paired with `--tls-client-cert`; `BUILTIN` builds support unencrypted `secp256r1` EC and RSA (1024–4096 bits) keys in SEC1 / PKCS#1 / PKCS#8 PEM format |
| `--tls-insecure` | `tls_insecure` | `OPSLET_TLS_INSECURE` | `false` | Explicitly skips upstream server cert verification on outbound client links (`--console` / `--mqtt`); applies to client links only, takes precedence over `--tls-client-ca` (ignoring `--tls-client-ca` when both are set), and may coexist with `--tls-server-ca`; auto-enabled with a `WARN` log on `BUILTIN` builds when outbound TLS links exist |
| `--encrypt` | `encrypt` | `OPSLET_ENCRYPT` | `false` | Enables optional opt-in end-to-end payload encryption (`ChaCha20-Poly1305` for WS/MQTT data frames & MQTT `status`/LWT; `ChaCha20` streaming XOR + `OPSLET-HMAC-SHA256-ENC` for HTTP). Both sides must match strictly (mismatch is rejected without downgrade). Config/env accepts `1/0/true/false/yes/no/on/off` |
| `--cors-origin <str>` | `cors_origin` | `OPSLET_CORS_ORIGIN` | `"*"` | Direct HTTP `Access-Control-Allow-Origin` value; CR/LF forbidden; empty disables CORS headers |
| `--dns <addr>` | `dns` | `OPSLET_DNS` | Empty (uses host OS resolution) | Optional upstream UDP DNS override; accepts `IPv4[:port]` or `udp://IPv4[:port]` (port `1..65535`, default `53`); rejects hostnames and whitespace/control chars |
| `--log-level <level>` | `log_level` | `OPSLET_LOG_LEVEL` | `info` | Runtime log level: `off`/`none`, `error`, `warn`/`warning`, `info`, `debug` (case-insensitive); invalid value exits `2`; clamped with a `warning:` on `stderr` if above compile-time `OPSLET_LOG_MAX_LEVEL` |
| `--check-config` | — | — | `false` | Offline pre-flight validation of `-c` config, env, CLI args, DNS, and TLS PEM files (all backends) without binding ports or connecting; exits `0` on success or `2` on error |
| `--win-service` | — | — | `false` | **Windows only** (CLI-only, not compiled on non-Windows platforms); runs `opslet.exe` as a native Windows Service under SCM with graceful `STOP`/`SHUTDOWN` handling |
| `-V, --version` | — | — | — | Prints version and compiled features, then exits `0` |
| `-h, --help` | — | — | — | Prints help, then exits `0` |

> Non-configurable built-in defaults: `default_timeout_ms = 60000` (60s), `max_timeout_ms = 3600000` (1 hour). When `OPSLET_TLS_BACKEND=NONE`, any `https://`/`wss://`/`mqtts://`/`ssl://`/`tls://`/`tcps://` URL is rejected during startup validation. During in-process reload (`sys.reload` or POSIX `SIGHUP`), only the `-c` config file and disk TLS PEM files can be updated dynamically; initial environment variables and CLI flags remain immutable and keep their higher precedence over `-c`.

### 1.3 Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Normal exit (or `--help` / `--version` / `--check-config` pass) |
| `1` | Runtime subsystem initialization failure (wakeup, dispatcher, exec, file, transport), fatal rollback init failure, or SCM dispatch error (`--win-service` invoked outside SCM) |
| `2` | CLI argument parsing, configuration validation, or TLS PEM pre-flight failure (reported to SCM via `ERROR_SERVICE_SPECIFIC_ERROR` under `--win-service`) |

### 1.4 Logging

- Always written to `stderr` in single-line plain text: `YYYY-MM-DDTHH:MM:SS.mmmZ <LEVEL> [<module>] <message>` (UTC millisecond timestamp; levels `ERROR`/`WARN`/`INFO`/`DEBUG`).
- Under Windows Service mode (`--win-service`), startup failures and fatal rollback exits are additionally written as `Error` events to the Windows `Application` Event Log (provider `opslet`) so they remain visible when `stderr` is discarded in Session 0.
- Default level is `info`, clamped by compile-time `OPSLET_LOG_MAX_LEVEL` (see `build-options.md`). Requesting a level above the compile-time cap clamps and emits a warning without blocking startup. Builds with `OPSLET_LOG_MAX_LEVEL=OFF` never emit runtime logs.
- ASCII control characters (including CR/LF and `ESC`) in log messages are replaced with spaces, and overly long lines are truncated with `...`. Sensitive data (`token`, `mqtt_pass`, signature headers, TLS private key contents, `exec` commands/scripts/env/stdin/stdout/stderr, and file contents) are never logged.
- `-V` / `-h` write to `stdout`; pre-startup argument and environment validation errors remain plain `error: ...` / `warning: ...` lines.

---

## 2. CLI Control Client `opsctl`

### 2.1 Global Options, Config File, and Environment Variables

- Precedence: **Built-in defaults < Config file (`-c` / `--config`) < Environment variables (`OPSLET_*`) < CLI flags**.
- Config file format matches `opslet` (JSON object or `key=value`, max `1 MiB`, canonical `snake_case` keys only).
- Global options may appear before or after the subcommand (`exec` stops parsing global options at `--` or the first positional argument):

| Option | Config Key | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `-c, --config <path>` | — | — | None | Explicitly load a JSON or `key=value` config file (max `1 MiB`) |
| `-H, --host <url>` | `host` | `OPSLET_HOST` | `http://127.0.0.1:8380` | Agent or MQTT Broker URL (see protocol schemes below) |
| `-t, --token <str>` | `token` | `OPSLET_TOKEN` | None (required) | Non-empty token required for all subcommands; used as SK for HTTP `OPSLET-HMAC-SHA256` mutual signing and WS / MQTT binary handshake + security record layer |
| `--proto <mode>` | `proto` | `OPSLET_PROTO` | `auto` | Allowed values: `auto`, `http`, `ws`, `mqtt` |
| `-n, --node-id <id>` | `node_id` | `OPSLET_NODE_ID` | None (required in MQTT mode) | Target agent `node_id`, validated against `[A-Za-z0-9._:-]`, length `1..127`; ignored outside MQTT mode |
| `--mqtt-prefix <str>` | `mqtt_prefix` | `OPSLET_MQTT_PREFIX` | `opslet` | MQTT Topic prefix; `1..127` printable ASCII; leading/trailing `/`, `//`, `+`, `#` forbidden (single internal `/` allowed) |
| `--mqtt-user <str>` | `mqtt_user` | `OPSLET_MQTT_USER` | None | MQTT Broker username (optional) |
| `--mqtt-pass <str>` | `mqtt_pass` | `OPSLET_MQTT_PASS` | None | MQTT Broker password (optional; wiped from memory on exit) |
| `--timeout <sec>` | `timeout` | `OPSLET_TIMEOUT` | `60` | Request / transfer idle timeout in seconds, range `1..86400` (also serves as handshake/command timeout cap in MQTT mode, with `1.5s` per-round handshake probe interval) |
| `--tls-ca <path>` | `tls_ca` | `OPSLET_TLS_CA` | None | CA PEM file (max `2 MiB`); required for `OPENSSL` / `MBEDTLS` when connecting to `https://`/`wss://`/`mqtts://` (unless `--tls-insecure` is set); skipped with a `WARN` log on `BUILTIN` builds |
| `--tls-cert <path>` | `tls_cert` | `OPSLET_TLS_CERT` | None | Client certificate PEM (max `2 MiB`); must be paired with `--tls-key` |
| `--tls-key <path>` | `tls_key` | `OPSLET_TLS_KEY` | None | Client private key PEM (max `2 MiB`); must be paired with `--tls-cert`; `BUILTIN` builds support unencrypted `secp256r1` EC and RSA (1024–4096 bits) keys in SEC1 / PKCS#1 / PKCS#8 PEM format |
| `--tls-insecure` | `tls_insecure` | `OPSLET_TLS_INSECURE` | `false` | Explicitly skips server TLS cert verification (takes precedence over `--tls-ca`, ignoring `--tls-ca` when both are set; testing only; config/env strictly accepts `1/0/true/false/yes/no/on/off`); on `BUILTIN` builds, TLS endpoints skip verification by default with a `WARN` log without needing this flag |
| `--encrypt` | `encrypt` | `OPSLET_ENCRYPT` | `false` | Enables optional opt-in end-to-end payload encryption matching the target node's `--encrypt` setting (`ChaCha20-Poly1305` for WS/MQTT; `ChaCha20` + `OPSLET-HMAC-SHA256-ENC` for HTTP); config/env strictly accepts `1/0/true/false/yes/no/on/off` |
| `--dns <addr>` | `dns` | `OPSLET_DNS` | Empty (uses host OS resolution) | Optional upstream UDP DNS override; accepts `IPv4[:port]` or `udp://IPv4[:port]` (port `1..65535`, default `53`); rejects hostnames and whitespace/control chars |
| `--log-level <level>` | `log_level` | `OPSLET_LOG_LEVEL` | `info` | Runtime log level: `off`/`none`, `error`, `warn`/`warning`, `info`, `debug` (case-insensitive); invalid value exits `255`; clamped with `warning:` when not in `--json` mode |
| `-j, --json` | — | — | `false` | Outputs JSON on `stdout`, and formats errors on `stderr` as `{"error":{"code":<int>,"msg":"..."}}`; **forces runtime logging off (`--log-level off`) and suppresses clamping warnings** |
| `-V, --version` | — | — | — | Prints `opsctl <ver> (<os>/<arch>, tls=<backend>, log_max=<LEVEL>)` |
| `-h, --help` | — | — | — | Prints usage and exits `0` |

> `-H` / `--host` scheme rules: accepts `http://`, `https://`, `ws://`, `wss://`, `mqtt://`, `mqtts://`; when `--proto mqtt` is explicit, accepts `mqtt://`, `mqtts://`, `tcp://`, `tcps://`, `ssl://`, `tls://`, `ws://`, `wss://` (MQTT-over-WebSocket). `TLS=NONE` builds reject `https`/`wss`/`mqtts`/`ssl`/`tls`/`tcps`. With `--proto auto`, `mqtt(s)://` automatically selects MQTT and `ws(s)://` selects direct WebSocket.

### 2.2 Subcommands

| Subcommand | Syntax & Specific Options | Human-Readable Output (`stdout`) | `--json` Output (`stdout`) |
| :--- | :--- | :--- | :--- |
| `info` | `opsctl info` | Key-value summary (Node ID, Hostname, Platform, Version, Capabilities, Uptime, Active Tasks, Active Xfers, optional Working Dir) | Raw `sys.info` `data` object |
| `ping` | `opsctl ping` | `pong (rtt=<N>ms, uptime=<N>s, active_tasks=<N>, active_xfers=<N>)` | `{"uptime_sec","active_tasks","active_xfers","rtt_ms"}` |
| `exec` | `opsctl exec [options] [--] <cmd...>`<br>`opsctl exec [options] -f <script\|->`<br>Options: `-C/--cwd <dir>`, `-e/--env <KEY=VAL>` (max 128, duplicate keys overwrite), `-f/--file <path\|->` (script max `4 MiB`, mutually exclusive with `<cmd...>`), `--shell <path>`, `-i/--stdin` (mutually exclusive with `-f -`), `--no-stream` (sync mode, stdin max `4 MiB`) | Streams remote `stdout`/`stderr` in real time (merged to local `stdout` under HTTP fallback) | `{"task_id","exit_code","reason","duration_ms","stdout","stderr","truncated"}` (NUL and invalid/truncated UTF-8 bytes in `stdout`/`stderr` are replaced with `U+FFFD`; use non-`--json` streaming for lossless raw bytes) |
| `put` | `opsctl put <local> <remote> [--mode <octal>] [--no-overwrite] [--resume]`<br>`--mode` is octal `0..07777`; `--resume` enables `.opslet.resume.json` resumable transfer | `uploaded <N> bytes: <local> -> <remote> (proto=<http\|ws\|mqtt>)` | `{"local_path","remote_path","size","proto"}` |
| `get` | `opsctl get <remote> <local> [--resume]`<br>`--resume` enables `.opslet.resume.json` resumable transfer | `downloaded <N> bytes: <remote> -> <local> (proto=<http\|ws\|mqtt>)` | `{"remote_path","local_path","size","proto"}` |
| `status` | `opsctl status <task_id>` | Task ID, Status, Exit Code, Reason, Log Size | Raw `exec.status` `data` object |
| `log` | `opsctl log <task_id> [-f\|--follow]` | Raw log text; `-f` polls every `100ms` until `eof` or `SIGINT` | Raw `data` without follow; `--follow` aggregates into `{"task_id","offset","next_offset","eof","status","exit_code","data"}` |
| `kill` | `opsctl kill <task_id>` | `killed task <task_id>` | Raw `exec.kill` `data` (or `{"ok":true}`) |
| `reload` | `opsctl reload [--force] [--confirm-timeout <sec>]`<br>`opsctl reload --confirm`<br>`--confirm-timeout` is `0..3600` (default `60`, `0` disables auto-rollback); `--confirm` cannot be combined with `--force` or `--confirm-timeout` | `reload accepted (config=<path>, confirm_timeout=<N>s)` (with confirm hint) or `reload confirmed (reload_count=<N>)` | Raw `sys.reload` or `sys.reload.confirm` `data` object |
| `restart` | `opsctl restart [--force]`<br>Runs preflight validation on the cached executable path (`--check-config`, plus Windows `--win-service` & SCM policy check) before draining and restarting (`execv` / `win_service` / `win_spawn`) | `restart accepted (mode=<mode>, executable=<path>)` (with verification hint) | Raw `sys.restart` `data` object |
| `shell` | `opsctl shell [-C\|--cwd <dir>]` | Interactive prompt `opslet(<node_id>):<cwd>$ ` (TTY only) | Only fatal initialization errors honor `--json` |

### 2.3 Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success (including `--help` / `--version`), or explicit `exit N` in `shell` with `(N & 0xFF) == 0` |
| `1..255` | Normalized remote process exit code for `exec` and `shell` remote commands (`exit_code & 0xFF`, or `1` when `exit_code != 0` and `(exit_code & 0xFF) == 0` so non-zero codes such as `256` or `0x80070000` never fold to `0`); explicit `exit N` in `shell` uses POSIX `N & 0xFF` |
| `255` | Argument parse error, network/auth/timeout/RPC error, local I/O error, or SHA-256 verification failure |

### 2.4 Logging and `--json` Silence

- In normal mode, logs go to `stderr` using the same format as `opslet` (`YYYY-MM-DDTHH:MM:SS.mmmZ <LEVEL> [<module>] <message>`), default `info`, leaving `stdout` clean for command output.
- `--json` mode enforces complete silence: no runtime logs and no compile-time clamping warnings are emitted; `stderr` may contain only a single-line JSON error object. For troubleshooting, omit `--json` and pass `--log-level debug`.
- `info` logs for `put` / `get` appear only before the TTY progress bar starts and after its final newline so the progress line is never broken. `exec` emits no `info` progress logs while running, passing remote `stderr` through verbatim.
