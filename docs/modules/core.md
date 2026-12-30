# `core` Common Library

English | [简体中文](core.zh-CN.md)

`core` is the shared C11 static library layer used by both the `opslet` managed node and the `opsctl` CLI control client. It encapsulates third-party networking/crypto dependencies, wire protocol codecs, security primitives, streaming SHA-256, config file parsing, the Platform Abstraction Layer (PAL), host DNS resolution, and TLS helpers.

---

## 1. Build Layering and Dependency Isolation

`core` is built by CMake as two static library layers and generates a compile-time configuration header from `cmake/options.cmake`:

- **Third-party dependency isolation layer (`opslet_deps`)**: Compiles Mongoose separately to isolate third-party compiler warnings and inject Mongoose trimming macros; probes and links system Mbed TLS (`>= 2.28`) or system OpenSSL (`>= 3.0`) based on `OPSLET_TLS_BACKEND`, including configure-time version/feature checks and shared-library rejection under `-static` builds; links platform thread libraries plus `ws2_32` and `bcrypt` on Windows.
- **Core common library (`opslet_core`)**: Exposes protocol codecs, hashing, security primitives, config parsing, HTTP chunked decoding, secure WS frame I/O, structured logging, the Windows UTF-8/code-page normalization state machine, DNS resolution, TLS loading/validation, and PAL cross-platform interfaces.

---

## 2. Protocol Codecs and Configuration Parsing

### 2.1 Binary Stream Frames
- Uses an alignment-independent 16-byte big-endian header, providing strict single-frame encode/decode (rejecting any trailing bytes) as well as sequential unpacking of concatenated frames (used by Reverse HTTP `POST /v1/agent/frames`).
- Strictly validates magic `0x4F`, version `1`, valid `flags` mask (`0x07`), valid `kind` (`0x01..0x05`), `stream_id != 0`, `len <= 65536`, and enforces `len == 0` for `FILE_ACK` frames.

### 2.2 JSON Control Envelope and Built-in Parser
- Uses an internal RFC 8259 recursive-descent scanner as the sole JSON backend (zero third-party JSON library dependencies), providing control envelope parsing/building, dynamic JSON buffers, and field traversal.
- **Strict validation and low allocation**: The pre-validator rejects embedded NUL / `\u0000`, unpaired UTF-16 surrogates, nesting depth exceeding `30`, trailing garbage bytes, and fractional or exponential notation in integer fields. Unescaped string fields (such as envelope `id`/`type`/`op`/`err.msg`) take a zero-heap-allocation fast path. The `data` object preserves its raw JSON slice to avoid 64-bit integer precision loss through floating-point parsing.

### 2.3 Payload Discrimination, Token Comparison, and Config Parsing
- **Payload auto-discrimination**: Identifies binary stream frames when the first byte is `0x4F`, or JSON control envelopes when the first byte after leading ASCII whitespace is `{`.
- **Constant-time token comparison**: Rejects an empty expected value, hashes both tokens into fixed 32-byte SHA-256 digests, performs a constant-time comparison combined with length equality, and wipes temporary digests immediately afterward to prevent authentication timing side channels.
- **Streaming SHA-256**: Thin wrapper over Mongoose's built-in implementation so file verification works without external crypto libraries under `OPSLET_TLS_BACKEND=NONE`; supports 64-char lowercase hex formatting, case-insensitive comparison, and `8 KiB` chunked file hashing with byte counting.
- **Unified config file parser**: Auto-detects JSON objects or `key=value` files (up to `1 MiB`), accepting only canonical `snake_case` keys, shared by both `opslet` and `opsctl`.

For full wire protocol byte layouts and field rules, see [../reference/protocol.md](../reference/protocol.md).

---

## 3. Platform Abstraction Layer (PAL)

PAL abstracts OS differences across Linux/macOS/BSD and Windows into 4 groups:

1. **System info, clocks, CSPRNG, and startup entry**: Host metadata (`hostname`/`os`/`arch`), monotonic/wall clocks, CSPRNG random bytes (POSIX `SYS_getrandom`/`/dev/urandom`, Win32 `BCryptGenRandom`), PID/working directory/temp directory. On Windows, parses UTF-8 CLI arguments directly via `GetCommandLineW` (without depending on `SHELL32.dll`) and reads wide-character environment variables, wiping temporary buffers after reading.
2. **Threads and synchronization primitives**: Cross-platform mutexes, condition variables, and thread creation/joining.
3. **Child process trees and pipe control**: Child spawning, non-blocking/timed output reading, `stdin` writing and closing, and process-tree termination and reaping.
4. **Atomic filesystem and path operations**: Atomic rename and non-overwriting publish, exclusive creation, permissions, `stat`, and `realpath`.

### POSIX vs. Win32 Implementation Differences

| Capability | POSIX Implementation | Win32 Implementation |
| :--- | :--- | :--- |
| Default shell & invocation | `/bin/sh -c <cmd>` (`-s` for script via stdin), supports `PATH` lookup for `shell` | `cmd.exe /D /S /C` with hidden window and code page switched to `65001` (PowerShell injects BOM-less UTF-8 input/output encoding setup); child `stdout`/`stderr` read layer includes line/window streaming UTF-8 validation and adaptive local code-page normalization |
| Environment overlay | Merges overlay variables into current `environ` before `fork`, then calls `execve` | Merges current environment and UTF-8 overlays with case-insensitive keys, sorts into a double-NUL-terminated UTF-16 block, and passes `CREATE_UNICODE_ENVIRONMENT` to `CreateProcessW` |
| Process-tree termination | Child calls `setsid()` for a new session; kills process group via `kill(-pid, SIGKILL)` (falls back to single process if unavailable); uses `waitid(WNOWAIT)` to avoid PID reuse races | Creates and binds a Job Object (terminate on handle close); calls `TerminateJobObject` to kill the entire process tree |
| Exit code representation | `WEXITSTATUS` on normal exit; `128 + WTERMSIG` on signal termination | Return value of `GetExitCodeProcess` (fixed at `137` on Job termination) |
| Atomic publish & permissions | Atomic rename and `chmod()`; when `overwrite=false`, Linux prefers `renameat2(RENAME_NOREPLACE)` / `link`+`unlink` to avoid overwrite races | Uses `MoveFileExW` (`REPLACE_EXISTING \| WRITE_THROUGH` when overwriting); `chmod` is a no-op returning success |
| File descriptor isolation | Pipes open with `O_CLOEXEC`; child closes inherited FDs (Linux prefers `SYS_close_range`) and resets signals | Only redirected standard input/output handles are explicitly inherited |

---

## 4. Cross-Platform Host DNS Resolution and DNS Override

Without modifying `third_party/mongoose`, `core` suppresses Mongoose's hardcoded `udp://8.8.8.8:53` default DNS and provides dual-mode resolution for both `opslet` and `opsctl`:

- **Policy initialization**: Always clears the default UDP DNS address when initializing the event manager. Only when `--dns` / `OPSLET_DNS` is explicitly set is the server address validated, normalized to `udp://<ip>:<port>`, and handed to Mongoose's UDP DNS resolver.
- **Default async host resolution**: When `--dns` is omitted, calls system `getaddrinfo()` on a detached background thread (with idempotent `WSAStartup` on Windows), automatically honoring `/etc/hosts`, `/etc/resolv.conf`, Docker/K8s, Windows DNS Client, and VPN Split-DNS:
  - IP literals and `localhost` take a zero-thread fast path.
  - Concurrency is capped globally at `8` background resolver threads; timeouts or cancellations use detached-release semantics to prevent main-loop stalls or dangling pointers.
- **URL rewriting and WebSocket `Host:` preservation**: Replaces the hostname in the connect URL with the resolved IP while preserving the original hostname for the HTTP `Host:` header and TLS SNI. For WebSocket connections, the handshake buffer's `Host:` header is rewritten to the original hostname before sending so reverse-proxy virtual host routing works properly.

---

## 5. TLS PEM Loading and `BUILTIN` Validation

Compiled in when `OPSLET_TLS_BACKEND` is not `NONE`, shared by `opslet` and `opsctl`:

- **PEM loading**: Reads certificate/CA/private-key PEM files into NUL-terminated buffers (`2 MiB` per file max), validating empty files, size limits, and short reads.
- **Connection initialization**: Handles IPv6 bracket stripping, SNI setup, mTLS toggling, and required CA/certificate checks. Under the `BUILTIN` backend, outbound client connections automatically skip server certificate verification.
- **`BUILTIN` certificate/key pre-check**: Active only when `OPSLET_TLS_BACKEND=BUILTIN`; validates PEM certificate chains and unencrypted `secp256r1` EC or RSA (1024–4096 bits) private keys in SEC1 / PKCS#1 / PKCS#8 format at startup, rejecting unsupported curves/algorithms or encrypted keys with a clear error message.

---

## 6. Shared Multi-Controller Security Primitives

- **Identifier validation**: Uniformly validates `node_id` (`1..127` bytes, `[A-Za-z0-9._:-]`), `mqtt_prefix` (`1..127` printable ASCII, disallowing leading/trailing `/`, `//`, `+`, `#`), and `ctrl_id` (`1..64` bytes, `[A-Za-z0-9._-]`).
- **`AUTH_RESET` construction and verification**: When a session slot is missing, the agent issues a fixed `52`-byte reset frame (`36`-byte record header + `16`-byte random `reset_nonce`) with `flags = AUTH_RESET`, `sid = unknown_sid`, and `seq = 0`. The controller triggers re-handshake only after validating `flags`, `seq == 0`, session ID, `payload_len == 16`, and the `SK` MAC.
- **HTTP client signing and verification**: Shared URI splitting, request body SHA-256 hashing, security header assembly, response signature verification, and automatic `401` `X-Opslet-Server-Ts` clock-skew calibration, reused by the Reverse HTTP client and `opsctl`.
- **WebSocket frame length check and secure I/O**: Shared wire frame-length validation and secure record wrapping for control and stream frames.
- **Common security session state machine**: Both agent and controller share the same session state machine model. In MQTT multi-controller scenarios, the agent assigns an independent session instance per concurrent controller slot so channel keys and anti-replay windows are completely isolated.
