# Wire Protocol Specification

English | [简体中文](protocol.zh-CN.md)

`opslet` uses a unified dual-plane wire protocol across all transports: **control-plane JSON envelopes + data-plane 16-byte big-endian binary stream frames** (protocol version `v = 1`).

---

## 1. Payload Type Discrimination and Security Layer Framing

AK/SK (`HMAC-SHA256`) security verification is mandatory across all protocols:
- **HTTP transport**: All requests and responses (except CORS `OPTIONS *`) use `OPSLET-HMAC-SHA256` mutual signing (request headers `Authorization` / `X-Opslet-Ts` / `X-Opslet-Nonce` / `X-Opslet-Content-Sha256`, plus `X-Node-Id` for Reverse HTTP; response headers `X-Opslet-Sig` / `X-Opslet-Ts` / `X-Opslet-Nonce` / `X-Opslet-Content-Sha256`, plus `X-Opslet-Server-Ts` on clock-skew `401`).
- **WebSocket and MQTT transport**: All control envelopes and 16B stream frames are wrapped in an outer binary security record layer with 36 bytes of overhead (see Section 6). Record header `flags` distinguishes `DATA_CTRL (0x04)` from `DATA_FRAME (0x05)`. WebSocket accepts Binary frames only.

After unwrapping the security record layer, when discriminating whether a payload belongs to the control plane or data plane, check the first byte:

- **Binary stream frame**: `len > 0 && buf[0] == 0x4F` (ASCII `'O'`).
- **JSON control envelope**: After skipping leading ASCII whitespace (` `, `\t`, `\n`, `\r`), the first byte is `{` (`0x7B`).

---

## 2. JSON Control Envelope

### 2.1 Field Definitions and Constraints

| Field | Type | Required | Constraints |
| :--- | :--- | :---: | :--- |
| `v` | `int` | Yes | Protocol version; must equal `1` (`OPSLET_PROTO_VER`) |
| `id` | `string` | Yes | Unique message identifier; `1..63` bytes of printable ASCII (`0x21..0x7E`) only |
| `type` | `string` | Yes | Fixed enum: `"req"` (request), `"resp"` (response), `"event"` (one-way event) |
| `op` | `string` | Yes | Operation name; `3..31` bytes of `[A-Za-z0-9._-]`, must contain at least one `.`, cannot start/end with `.` or contain consecutive `..` |
| `ts` | `int64` | No | Unix millisecond timestamp (omitted when `<= 0` in C builders) |
| `data` | `object` | No | Business payload JSON object; defaults to `{}` when building requests, success responses, or events |
| `err` | `object` | No | Error object `{"code": <int > 0>, "msg": <string>}`, **permitted only when `type == "resp"`**; C side caps `msg` at `127` bytes (UTF-8-safe truncation) |

Parsing limits:
- Strictly conforms to RFC 8259: rejects embedded NUL / `\u0000`, unpaired UTF-16 surrogates, trailing bytes, fractional or exponential notation in integer fields, and JSON nesting deeper than `30` levels (`OPSLET_JSON_MAX_DEPTH`).
- In response envelopes, `data` and `err` are mutually exclusive: success responses carry `data`, error responses carry `err`.

### 2.2 Envelope Examples

```json
// Request (req)
{"v":1,"id":"cli-1","type":"req","op":"sys.ping","ts":1730000000000,"data":{}}

// Success response (resp)
{"v":1,"id":"cli-1","type":"resp","op":"sys.ping","ts":1730000000005,"data":{"uptime_sec":42,"active_tasks":0,"active_xfers":0}}

// Error response (resp)
{"v":1,"id":"cli-2","type":"resp","op":"exec.kill","err":{"code":4004,"msg":"task not found"}}

// Asynchronous event (event)
{"v":1,"id":"ev-1","type":"event","op":"exec.exit","data":{"task_id":"t-1001","stream_id":1001,"exit_code":0,"reason":"ok","duration_ms":120}}
```

---

## 3. 16-Byte Binary Stream Frame

All multi-byte integers are in **network byte order (Big-Endian)**. Total frame length = `16 + len` bytes.

### 3.1 Header Byte Layout

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| magic (0x4F)  | ver(4)|flags(4)|     kind      |   reserved    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         stream_id (u32 BE)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            seq (u32 BE)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            len (u32 BE)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     payload (len bytes, 0..65536)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Offset | Length | Field | Constraints |
| :--- | :---: | :--- | :--- |
| `0` | 1 B | `magic` | Fixed `0x4F` (`OPSLET_FRAME_MAGIC`) |
| `1` | 1 B | `(ver << 4) \| flags` | High 4 bits `ver` must be `1`; low 4 bits are flags mask (allowed bits `0x07`; unknown bits rejected) |
| `2` | 1 B | `kind` | Stream frame kind (`0x01..0x05`) |
| `3` | 1 B | `reserved` | Set to `0x00` on encode; ignored on decode |
| `4..7` | 4 B | `stream_id` | Unsigned 32-bit stream ID; must be `!= 0` (agent allocates sequentially from `1001`) |
| `8..11` | 4 B | `seq` | Unsigned 32-bit chunk sequence number (incrementing from `0`) |
| `12..15` | 4 B | `len` | Payload byte length, range `0..65536` (`OPSLET_MAX_FRAME_PAYLOAD = 64 KiB`); **must be `0`** when `kind == FILE_ACK` |
| `16..` | `len` B | `payload` | Raw binary data (absent when `len == 0`) |

### 3.2 `flags` Bit Definitions

| Constant | Mask | Meaning |
| :--- | :---: | :--- |
| `OPSLET_FLAG_EOF` | `0x01` | End-of-stream flag (command output end, stdin close, final file chunk, or 0-byte EOF frame for empty files) |
| `OPSLET_FLAG_ACK` | `0x02` | Chunk acknowledgment flag (typically used with `FILE_ACK`) |
| `OPSLET_FLAG_ERR` | `0x04` | Stream error / abort flag (e.g., out-of-order chunk or checksum mismatch) |

### 3.3 `kind` Enum Definitions

| Constant | Value | Direction & Purpose |
| :--- | :---: | :--- |
| `OPSLET_KIND_STDOUT` | `0x01` | Agent -> Controller, command stdout stream (ends with 0-byte + `EOF`) |
| `OPSLET_KIND_STDERR` | `0x02` | Agent -> Controller, command stderr stream |
| `OPSLET_KIND_STDIN` | `0x03` | Controller -> Agent, binary stdin stream (supports `EOF` to close pipe) |
| `OPSLET_KIND_FILE_CHUNK` | `0x04` | Bidirectional, file data chunk |
| `OPSLET_KIND_FILE_ACK` | `0x05` | Bidirectional, file chunk sliding-window acknowledgment (`len` must be `0`) |

---

## 4. Sliding-Window Flow Control, Segment Verification, and Resumable Transfer

Over WebSocket, MQTT, and Reverse streaming file transfers, the data plane uses `FILE_CHUNK` + cumulative `FILE_ACK` for low-memory backpressure, while the control plane uses `file.seg.hash` / `file.seg.ack` for logical segment integrity verification and segment-checkpoint resumable transfer:

1. **Negotiated parameters**: Control-plane `file.put.init` / `file.get.init` negotiate `chunk_size` (default `65536`, clamped by agent to `[4096, 65536]`), `segment_size` (default `4 MiB`, clamped to `[256 KiB, 32 MiB]` and aligned to `chunk_size`), `window` (default `xfer_max_window`, agent default max `16`, configurable `1..32`), and `ack_interval` (`max(1, window / 2)`).
2. **Send window and in-flight segment cap**: The sender tracks `next_seq` and `last_acked_seq`, sending the next chunk while in-flight chunks do not exceed `window`, unacknowledged logical segments do not exceed `2`, and the underlying write buffer is below its high watermark. For empty files, the sender transmits one `seq=0, len=0, flags=EOF` frame accompanied by an empty-segment `file.seg.hash`.
3. **Cumulative ACK and logical segment verification**:
   - The receiver requires `seq` to increment strictly without gaps. Rather than replying to every frame, it emits a single cumulative `FILE_ACK(last_seq)` once `ack_interval` frames have accumulated, `200ms` has elapsed, a segment boundary is reached, or `EOF` arrives.
   - After finishing each logical segment (or reaching `EOF`), the sender emits a `file.seg.hash` event (`seg_idx`, `offset`, `len`, `sha256`, `eof`). Once the receiver writes the segment, verifies its SHA-256, and completes `fflush`, it advances `confirmed_offset` and replies with `file.seg.ack`.
   - After all segments pass verification and final total size matches (with the sender also checking that source `size` / `mtime_ms` did not change between start and finish), the receiver applies permissions and performs an atomic write rename, replies with `FILE_ACK` (`flags = ACK | EOF`), and emits the `file.done` control event.
4. **Disconnect suspension and segment-checkpoint resumption**:
   - If an upload encounters a disconnect, idle timeout (default `30000ms`), or out-of-order chunk, the agent truncates `.tmp` back to the last `confirmed_offset` and suspends it in the resume session table (default TTL `3600s`, max `8` entries). The client resumes from the confirmed checkpoint by sending `file.put.init` with `resume_id`. For downloads, the client resumes by sending `file.get.init` with `offset`, `expected_size`, and `expected_mtime_ms`.
   - On unrecoverable verification failure or explicit `file.abort`, the `.tmp` file is deleted and the session is cleared.

---

## 5. C Codec Return Codes (`opslet_proto_rc_t`)

| Enum Constant | Value | Description |
| :--- | :---: | :--- |
| `OPSLET_OK` | `0` | Success |
| `OPSLET_E_INVAL` | `-1` | Invalid argument (null pointer, `stream_id == 0`, non-zero `FILE_ACK` payload, etc.) |
| `OPSLET_E_TRUNCATED` | `-2` | Buffer too short (truncated header or payload) |
| `OPSLET_E_OVERFLOW` | `-3` | Payload exceeds `65536` bytes or output buffer insufficient |
| `OPSLET_E_MAGIC` | `-4` | Frame magic is not `0x4F` |
| `OPSLET_E_VERSION` | `-5` | Protocol version is not `1` |
| `OPSLET_E_KIND` | `-6` | Unknown `kind` value |
| `OPSLET_E_FLAGS` | `-7` | Unknown flag bits set (`flags & ~0x07 != 0`) |
| `OPSLET_E_JSON` | `-8` | JSON syntax or control envelope field validation error |
| `OPSLET_E_NOMEM` | `-9` | Memory allocation failure |
| `OPSLET_E_NOT_FOUND` | `-10` | JSON field missing or `null` |

---

## 6. Application-Layer Security Protocol (AK/SK `HMAC-SHA256`)

### 6.1 HTTP Request / Response Mutual Signing

- **Request canonical string**: `opslet-http-req-v1\n<METHOD>\n<path>\n<raw_query>\n<node_id>\n<req_ts>\n<req_nonce>\n<content_sha256>`
  - `<node_id>` is empty for Direct Connection; equals `X-Node-Id` for Reverse HTTP.
  - Request headers: `Authorization: OPSLET-HMAC-SHA256 <64-lower-hex>`, `X-Opslet-Ts`, `X-Opslet-Nonce` (32 lowercase hex chars), `X-Opslet-Content-Sha256` (64 lowercase hex chars).
- **Response canonical string**: `opslet-http-resp-v1\n<status>\n<METHOD>\n<path>\n<raw_query>\n<node_id>\n<req_nonce>\n<resp_ts>\n<resp_nonce>\n<content_sha256>`
  - Response headers: `X-Opslet-Sig: OPSLET-HMAC-SHA256 <64-lower-hex>`, `X-Opslet-Ts`, `X-Opslet-Nonce`, `X-Opslet-Content-Sha256`; clock-skew `401` also carries `X-Opslet-Server-Ts` (which must equal the signed `X-Opslet-Ts`).
- **Server validation order**: (1) Header format & secret lookup (unsigned `401` on failure) → (2) `HMAC-SHA256` signature check (unsigned `401` on failure) → (3) `±300s` time window check (signed `401` + `X-Opslet-Server-Ts` on failure) → (4) Bounded nonce anti-replay cache (capacity `2048`, TTL `>= 600s`; maintains per-`scope` eviction watermarks—on full-cache eviction, prefers evicting the oldest entry in the same `scope` and raises that `scope`'s `min_req_ts_ms` watermark capped at current wall clock, preventing cross-`scope` eviction and stale replay; signed `401` on failure) → (5) Request body SHA-256 check.

### 6.2 WS / MQTT Outer Binary Security Record Layer

Record layout: `20B Header (BE) || payload || 16B truncated HMAC-SHA256` (total overhead `36B`):

- `0..1`: `magic` fixed `"OS"` (`0x4F 0x53`)
- `2`: `ver_alg`: `0x11` (v1 + HMAC-SHA256-128 plaintext) or `0x12` (v1 + RFC 8439 `ChaCha20-Poly1305` AEAD when `--encrypt` is enabled)
- `3`: `flags` (high 5 bits must be `0`; low 3 bits are record type: `0x01 AUTH_INIT`, `0x02 AUTH_RESP`, `0x03 AUTH_RESET`, `0x04 DATA_CTRL`, `0x05 DATA_FRAME`, `0x06 STATUS` for encrypted MQTT `status`/LWT)
- `4..11`: `sid` (u64 BE, derived via HKDF after handshake; forced to `1` if `0`)
- `12..19`: `seq` (u64 BE, strictly incrementing from `1` for data frames; receiver maintains a 64-bit sliding anti-replay window and **verifies MAC before advancing the window**)
- MAC input: `u16be(len(AAD)) || AAD || hdr_20B || payload`
  - Direct WS AAD: `ws-dir:c2a` / `ws-dir:a2c`, `channel_id = ws-dir`
  - Reverse WS AAD: `ws-rev:c2a:<node_id>` / `ws-rev:a2c:<node_id>`, `channel_id = ws-rev:<node_id>`
  - MQTT `channel_id`: `mqtt:<prefix>/<node_id>/c/<ctrl_id>`
  - MQTT record-layer AAD (strictly bound to exact topic and direction):
    - Downlink control: `mqtt:c2a:<prefix>/<node_id>/c/<ctrl_id>/ctrl/down`
    - Uplink control: `mqtt:a2c:<prefix>/<node_id>/c/<ctrl_id>/ctrl/up`
    - Downlink stream: `mqtt:c2a:<prefix>/<node_id>/c/<ctrl_id>/stream/down`
    - Uplink stream: `mqtt:a2c:<prefix>/<node_id>/c/<ctrl_id>/stream/up`
- The 2-step handshake (`AUTH_INIT` / `AUTH_RESP`) authenticates with `SK` and derives `sid (8B) || K_c2a (32B) || K_a2c (32B)` via `HKDF-SHA256(salt=nonce_init||nonce_resp, ikm=SK, info="opslet-sec-v1|"||channel_id)`. The responder keeps a 4-slot `pending` pool (15s TTL) and promotes a session to `active` only upon receiving a business frame with a valid MAC and `seq >= 1`. During promotion, any existing `active` session moves into a `prev` grace slot (15s TTL) to continue accepting in-flight frames from the previous session for seamless rotation.
  - Handshake direction: Under Direct WS and MQTT, the controller initiates `AUTH_INIT` (for MQTT, the payload must carry a non-empty target `node_id`, and the agent verifies that payload, topic, and local `node_id` all match). Under Reverse WS, the agent initiates `AUTH_INIT`.
  - MQTT self-healing: When a slot is missing or `unwrap_data` returns `UNKNOWN_SID`, the agent sends a rate-limited `AUTH_RESET` signed with `SK` and the uplink control AAD (`flags = 0x03, sid = sid_old, seq = 0, payload = 16B random`). After verifying `flags`/`seq`/`sid`/`payload_len`/`SK MAC`, the controller clears stale pending calls and re-handshakes.

### 6.3 Optional Payload Encryption (`encrypt = true`)

Disabled by default (`ver_alg = 0x11` / `OPSLET-HMAC-SHA256`). When enabled on both sides (strict mode match, zero downgrade):

- **WS / MQTT data frames (`ver_alg = 0x12`)**: Handshake (`AUTH_INIT`/`AUTH_RESP`/`AUTH_RESET`) carries `ver_alg = 0x12` and remains authenticated with `SK` via `HMAC-SHA256-128`. Session keys are derived with `info = "opslet-sec-v1-aead|" || channel_id`. `DATA_CTRL` (`0x04`) and `DATA_FRAME` (`0x05`) replace the 16B HMAC with RFC 8439 `ChaCha20-Poly1305` (`0B` extra overhead), `nonce = 0x00000000 || be64(seq)`, `AAD = u16be(len(ctx_aad)) || ctx_aad || hdr_20B`.
- **MQTT `status` & LWT (`ver_alg = 0x12, flags = 0x06`)**: 20B header (`"OS"`, `0x12`, `0x06`, 16B CSPRNG `status_salt`) + ciphertext + 16B Poly1305 tag (valid length `37..1024B`). Key/nonce derived via `HKDF-SHA256(salt=status_salt, ikm=SK, info="opslet-mqtt-status-v1-aead|" || full_status_topic, 44B)`; `AAD = u16be(len("mqtt:status:" || topic)) || "mqtt:status:" || topic || hdr_20B`.
- **HTTP (`OPSLET-HMAC-SHA256-ENC`)**: Request/response canonical domain lines switch to `opslet-http-req-enc-v1` / `opslet-http-resp-enc-v1`; `X-Opslet-Content-Sha256` hashes wire ciphertext; non-empty bodies use `Content-Type: application/octet-stream` and RFC 8439 streaming `ChaCha20` (`counter = 0`) keyed via `HKDF-SHA256(salt=req_nonce_bytes, ikm=SK, info="opslet-http-enc-req-v1|" || node_id, 44B)` (requests) and `HKDF-SHA256(salt=req_nonce_bytes || resp_nonce_bytes, ikm=SK, info="opslet-http-enc-resp-v1|" || node_id, 44B)` (responses). All implementations enforce an explicit 32-bit block-counter byte limit (`fail-closed`).
