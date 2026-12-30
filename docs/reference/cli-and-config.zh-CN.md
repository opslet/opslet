# CLI 参数与配置参考

[English](cli-and-config.md) | 简体中文

## 1. 受控端 `opslet`

### 1.1 启动与配置优先级

- 优先级：**内置默认值 < 配置文件（`-c` / `--config`）< 环境变量（`OPSLET_*`）< 命令行参数**。
- 所有带值长选项均支持 `--opt <val>` 与 `--opt=<val>` 两种写法（短选项 `-c <path>` 为空格分隔）。
- 配置文件最大 `1 MiB`（支持宽字符路径，自动剥离首部可选 UTF-8 BOM）：首非空字节为 `{` 按 JSON 对象解析，否则按 `key=value` 解析（忽略 `#` 注释行，自动剥离配对单/双引号）。
  - **规范键名统一**：JSON 与 `key=value` 均仅识别唯一的规范 `snake_case` 键名。
  - **JSON 配置文件**会忽略未知键（字段值为 `null` 视同缺省）；但遇到 JSON 语法错误、字段类型不匹配、字符串超长或数值越界（如 `poll_sec` 超出 `1..86400`、`max_tasks`/`max_xfers` 越界）时直接报错退出（退出码 `2`）。
  - **`key=value` 配置文件**遇到未知键、非法布尔值（仅允许 `1`/`0`/`true`/`false`/`yes`/`no`/`on`/`off`，大小写不敏感）或非法值时直接报错退出（退出码 `2`）。
- **环境变量**：支持与全部配置项一一对应的 `OPSLET_<UPPER_SNAKE_KEY>` 环境变量（以及脚本执行时决定临时脚本目录的 `TMPDIR`，Windows 使用系统临时目录）。布尔环境变量（`OPSLET_TLS_INSECURE`、`OPSLET_ENCRYPT`）严格校验字面量，非法值直接报错退出。

### 1.2 参数、配置文件键与环境变量全表

| CLI 选项 | 配置文件键（JSON / `key=value`） | 环境变量 | 默认值 | 取值范围与校验说明 |
| :--- | :--- | :--- | :--- | :--- |
| `-c, --config <path>` | — | — | 无 | 配置文件路径（最大 `1 MiB`） |
| `--id <str>`, `--node-id <str>` | `node_id` | `OPSLET_NODE_ID` | 主机名或 `"opslet-node"` | 长度 `1..127`，仅允许 `[A-Za-z0-9._:-]` |
| `--token <str>` | `token` | `OPSLET_TOKEN` | 空 | 必填；禁止包含 CR/LF |
| `--listen <url>` | `listen` | `OPSLET_LISTEN` | 空（`listen`/`console`/`mqtt` 均为空时按编译能力自动填入 `http://0.0.0.0:8380` 或 `ws://0.0.0.0:8380`；纯客户端裁剪产物报错退出） | 正向服务端监听地址（`http://` / `https://` / `ws://` / `wss://`）。`http(s)://` 启用 `http_srv`（编入 `WS_SERVER` 时自动同端口开启 `/v1/ws`）；`ws(s)://` 启用独立纯 WS 监听器（`ws_srv`，普通 HTTP 请求返回 `426`）；可与 `--console`、`--mqtt` 共存 |
| `--console <url>` | `console` | `OPSLET_CONSOLE` | 空 | 反向控制台 URL（`http(s)://` 启用反向 HTTP `http_cli`；`ws(s)://` 启用反向 WS `ws_cli`）；可与 `--listen`、`--mqtt` 共存 |
| `--mqtt <url>` | `mqtt` | `OPSLET_MQTT` | 空 | MQTT Broker 地址（`mqtt://` / `mqtts://` / `tcp://` / `tcps://` / `ssl://` / `tls://` / `ws://` / `wss://`）；可与 `--listen`、`--console` 共存 |
| `--mqtt-user <str>` | `mqtt_user` | `OPSLET_MQTT_USER` | 空 | MQTT Broker 用户名 |
| `--mqtt-pass <str>` | `mqtt_pass` | `OPSLET_MQTT_PASS` | 空 | MQTT Broker 密码 |
| `--mqtt-prefix <str>` | `mqtt_prefix` | `OPSLET_MQTT_PREFIX` | `"opslet"` | 可见 ASCII，禁止前导/尾随 `/`、`//`、`+`、`#` |
| `--poll-sec <n>` | `poll_sec` | `OPSLET_POLL_SEC` | `60` 秒 | 反向 HTTP 空闲轮询间隔（秒），范围 `1..86400` |
| `--root-dir <dir>` | `root_dir` | `OPSLET_ROOT_DIR` | 空（不限制） | 须为已存在目录，启动时 `realpath` 规范化；相对路径、`exec` 默认工作目录及 `sys.info` 的 `cwd` 均以该目录为基准 |
| `--max-tasks <n>` | `max_tasks` | `OPSLET_MAX_TASKS` | `4` | 并发执行任务上限，范围 `1..16` |
| `--max-xfers <n>` | `max_xfers` | `OPSLET_MAX_XFERS` | `2` | 并发文件传输上限（HTTP 与分片共享），范围 `1..8` |
| `--max-file-size <bytes>` | `max_file_size` | `OPSLET_MAX_FILE_SIZE` | `1073741824`（`1 GiB`） | 单次文件上传大小上限（字节，作用于 HTTP 分段上传与 `file.put.init`）；`0` 表示不限制，超限时拒绝上传 |
| `--xfer-resume-ttl-sec <n>` | `xfer_resume_ttl_sec` | `OPSLET_XFER_RESUME_TTL_SEC` | `3600` | 挂起上传续传会话与 `.tmp` 保留时长（秒），范围 `60..86400` |
| `--xfer-resume-cap <n>` | `xfer_resume_cap` | `OPSLET_XFER_RESUME_CAP` | `8` | 挂起上传续传表最大槽位数，范围 `1..32`（满时淘汰最旧挂起会话并清理 `.tmp`） |
| `--xfer-max-window <n>` | `xfer_max_window` | `OPSLET_XFER_MAX_WINDOW` | `16` | 流式文件传输滑动窗口协商上限，范围 `1..32`（同时在 `sys.info` `limits.window` 中汇报） |
| `--http-pull-chunk-size <bytes>` | `http_pull_chunk_size` | `OPSLET_HTTP_PULL_CHUNK_SIZE` | `524288`（`512 KiB`） | 反向 HTTP（`--console http(s)://...`）文件拉取/推送单次切片字节数，范围 `65536..1048576`（`64 KiB..1 MiB`） |
| `--tls-server-cert <path>` | `tls_server_cert` | `OPSLET_TLS_SERVER_CERT` | 空 | 服务端 TLS 证书 PEM 路径（上限 `2 MiB`）；仅作用于 `--listen https://` / `wss://`，须与 `--tls-server-key` 成对指定 |
| `--tls-server-key <path>` | `tls_server_key` | `OPSLET_TLS_SERVER_KEY` | 空 | 服务端 TLS 私钥 PEM 路径（上限 `2 MiB`）；仅作用于 `--listen https://` / `wss://`，须与 `--tls-server-cert` 成对指定；`BUILTIN` 构建支持未加密的 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 与 RSA（1024–4096 位）私钥 |
| `--tls-server-ca <path>` | `tls_server_ca` | `OPSLET_TLS_SERVER_CA` | 空 | 服务端 mTLS 客户端 CA PEM 路径（上限 `2 MiB`）；传入即强制校验来访客户端证书（要求 `OPSLET_ENABLE_MTLS=ON` 且非 `BUILTIN` 后端） |
| `--tls-client-ca <path>` | `tls_client_ca` | `OPSLET_TLS_CLIENT_CA` | 空 | 出站客户端校验上游服务端证书的 CA PEM 路径（上限 `2 MiB`）；作用于 `--console` 与 `--mqtt` 的加密链路（`OPENSSL` / `MBEDTLS` 出站 TLS 必填，除非设 `--tls-insecure`；`BUILTIN` 构建下跳过加载并打印 `WARN` 日志忽略；单文件支持拼接多个根证书） |
| `--tls-client-cert <path>` | `tls_client_cert` | `OPSLET_TLS_CLIENT_CERT` | 空 | 出站客户端 mTLS 证书 PEM 路径（上限 `2 MiB`）；作用于 `--console` 与 `--mqtt`，须与 `--tls-client-key` 成对指定 |
| `--tls-client-key <path>` | `tls_client_key` | `OPSLET_TLS_CLIENT_KEY` | 空 | 出站客户端 mTLS 私钥 PEM 路径（上限 `2 MiB`）；作用于 `--console` 与 `--mqtt`，须与 `--tls-client-cert` 成对指定；`BUILTIN` 构建支持未加密的 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 与 RSA（1024–4096 位）私钥 |
| `--tls-insecure` | `tls_insecure` | `OPSLET_TLS_INSECURE` | `false` | 显式跳过出站客户端（`--console` / `--mqtt`）的上游服务端证书校验（仅作用于客户端链路，优先级高于 `--tls-client-ca`，共存时忽略 `--tls-client-ca`，并允许与 `--tls-server-ca` 共存）；`BUILTIN` 构建下存在出站 TLS 链路时自动启用并打印 `WARN` 日志 |
| `--encrypt` | `encrypt` | `OPSLET_ENCRYPT` | `false` | 启用可选端到端载荷加密（WS/MQTT 数据帧及 MQTT `status`/LWT 使用 `ChaCha20-Poly1305`；HTTP 使用 `ChaCha20` 流式异或与 `OPSLET-HMAC-SHA256-ENC` 方案）；通信双方须严格一致，模式不匹配直接拒绝且不降级；配置/环境变量严格校验 `1/0/true/false/yes/no/on/off` |
| `--cors-origin <str>` | `cors_origin` | `OPSLET_CORS_ORIGIN` | `"*"` | 正向 HTTP `Access-Control-Allow-Origin` 值，禁止 CR/LF；置空时不输出 CORS 头 |
| `--dns <addr>` | `dns` | `OPSLET_DNS` | 空（走主机 OS 解析） | 可选覆盖上游 UDP DNS 服务器；接受 `IPv4[:port]` 或 `udp://IPv4[:port]`（端口 `1..65535`，默认 `53`），拒绝域名与空白/控制字符 |
| `--log-level <level>` | `log_level` | `OPSLET_LOG_LEVEL` | `info` | 运行期日志级别；取值 `off`/`none`、`error`、`warn`/`warning`、`info`、`debug`（大小写不敏感）；非法值退出码 `2`；高于编译期 `OPSLET_LOG_MAX_LEVEL` 时自动钳制并在 `stderr` 打印一条 `warning:` |
| `--check-config` | — | — | `false` | 离线预检 `-c` 配置文件、环境变量、命令行参数、DNS 及全后端 TLS PEM 证书/私钥（不监听端口也不建连），通过退出 `0`，失败输出原因并退出 `2` |
| `--win-service` | — | — | `false` | **仅限 Windows**（仅 CLI 参数，非 Windows 平台不编译）；以原生 Windows 服务模式接入 SCM 运行并支持 `STOP`/`SHUTDOWN` 有序停机 |
| `-V, --version` | — | — | — | 打印版本与编译特性后退出 `0` |
| `-h, --help` | — | — | — | 打印帮助后退出 `0` |

> 内置不可配置默认值：`default_timeout_ms = 60000`（60 秒），`max_timeout_ms = 3600000`（1 小时）。当 `OPSLET_TLS_BACKEND=NONE` 时，任何 `https://`/`wss://`/`mqtts://`/`ssl://`/`tls://`/`tcps://` 地址会在启动校验阶段被拒绝。进程内重载（`sys.reload` 或 POSIX `SIGHUP`）期间，仅 `-c` 配置文件与磁盘 TLS PEM 文件可热变更，启动时的环境变量与 CLI 参数不可变且优先级始终高于 `-c` 文件。

### 1.3 退出码

| 退出码 | 含义 |
| :---: | :--- |
| `0` | 正常退出（或 `--help` / `--version` / `--check-config` 校验通过） |
| `1` | 运行时子系统初始化失败（wakeup、dispatcher、exec、file、transport）、回滚初始化致命失败，或 `--win-service` 在非 SCM 环境下启动失败 |
| `2` | 命令行参数解析、配置校验或 TLS PEM 预检失败（`--win-service` 模式下通过 `ERROR_SERVICE_SPECIFIC_ERROR` 上报给 SCM） |

### 1.4 日志

- 统一输出至 `stderr`，纯文本单行格式：`YYYY-MM-DDTHH:MM:SS.mmmZ <LEVEL> [<module>] <message>`（UTC 毫秒时间戳，级别为 `ERROR`/`WARN`/`INFO`/`DEBUG`）。
- Windows 服务模式（`--win-service`）下，启动失败与运行期回滚致命错误会额外作为 `Error` 事件写入 Windows `Application` 事件日志（来源 `opslet`），便于在无控制台的 Session 0 中定位问题。
- 默认级别 `info`；受编译期上限 `OPSLET_LOG_MAX_LEVEL`（见 `build-options.zh-CN.md`）钳制，运行期请求高于上限时钳制并提示，不阻断启动；`OPSLET_LOG_MAX_LEVEL=OFF` 构建始终无运行期日志。
- 消息正文中的 ASCII 控制字符（含 CR/LF、`ESC`）会被替换为空格，超长单行截断并以 `...` 结尾；`token`、`mqtt_pass`、签名头、TLS 私钥正文、`exec` 的命令/脚本/环境变量/输入输出内容与文件内容一律不记录。
- `-V` / `-h` 写 `stdout`；启动前的参数与环境变量校验错误保持 `error: ...` / `warning: ...` 纯文本格式。

---

## 2. 命令行控制端 `opsctl`

### 2.1 全局选项、配置文件与环境变量

- 优先级：**内置默认值 < 配置文件（`-c` / `--config`）< 环境变量（`OPSLET_*`）< 命令行参数**。
- 配置文件格式同受控端（JSON 对象或 `key=value`，上限 `1 MiB`，仅识别唯一规范 `snake_case` 键名）。
- 全局选项既可放在子命令之前，也可放在子命令之后（`exec` 遇到 `--` 或首个位置参数即停止解析全局选项）：

| 选项 | 配置文件键 | 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `-c, --config <path>` | — | — | 无 | 显式加载 JSON 或 `key=value` 配置文件（最大 `1 MiB`） |
| `-H, --host <url>` | `host` | `OPSLET_HOST` | `http://127.0.0.1:8380` | 受控端或 MQTT Broker 地址（具体协议前缀见下方说明） |
| `-t, --token <str>` | `token` | `OPSLET_TOKEN` | 无（必填） | 所有子命令均要求非空 Token，作为 SK 用于 HTTP `OPSLET-HMAC-SHA256` 双向签名及 WS / MQTT 二进制握手与安全记录层 |
| `--proto <mode>` | `proto` | `OPSLET_PROTO` | `auto` | 允许 `auto`、`http`、`ws`、`mqtt` |
| `-n, --node-id <id>` | `node_id` | `OPSLET_NODE_ID` | 无（MQTT 模式必填） | 目标受控端 `node_id`，校验 `[A-Za-z0-9._:-]`、长度 `1..127`；非 MQTT 模式下忽略 |
| `--mqtt-prefix <str>` | `mqtt_prefix` | `OPSLET_MQTT_PREFIX` | `opslet` | MQTT Topic 前缀；长度 `1..127` 可见 ASCII，禁止首尾 `/`、`//`、`+`、`#`（允许内部单个 `/`） |
| `--mqtt-user <str>` | `mqtt_user` | `OPSLET_MQTT_USER` | 无 | MQTT Broker 认证用户名（可选） |
| `--mqtt-pass <str>` | `mqtt_pass` | `OPSLET_MQTT_PASS` | 无 | MQTT Broker 认证密码（可选，退出时执行内存擦除） |
| `--timeout <sec>` | `timeout` | `OPSLET_TIMEOUT` | `60` | 请求/传输空闲超时秒数，范围 `1..86400`（MQTT 模式下亦作为握手/命令超时上限，单轮握手探测间隔 `1.5s`） |
| `--tls-ca <path>` | `tls_ca` | `OPSLET_TLS_CA` | 无 | CA PEM 文件（上限 `2 MiB`）；`OPENSSL` / `MBEDTLS` 连接 `https://`/`wss://`/`mqtts://` 时必填（除非显式 `--tls-insecure`）；`BUILTIN` 构建下跳过加载并打印 `WARN` 日志忽略 |
| `--tls-cert <path>` | `tls_cert` | `OPSLET_TLS_CERT` | 无 | 客户端证书 PEM（上限 `2 MiB`），须与 `--tls-key` 成对指定 |
| `--tls-key <path>` | `tls_key` | `OPSLET_TLS_KEY` | 无 | 客户端私钥 PEM（上限 `2 MiB`），须与 `--tls-cert` 成对指定；`BUILTIN` 构建支持未加密的 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 与 RSA（1024–4096 位）私钥 |
| `--tls-insecure` | `tls_insecure` | `OPSLET_TLS_INSECURE` | `false` | 显式跳过服务端 TLS 证书校验（优先级高于 `--tls-ca`，共存时忽略 `--tls-ca`，仅限测试；配置/环境变量严格校验 `1/0/true/false/yes/no/on/off`）；`BUILTIN` 构建下连接 TLS 端点时默认跳过证书校验并打印 `WARN` 日志，无需手动传入 |
| `--encrypt` | `encrypt` | `OPSLET_ENCRYPT` | `false` | 启用可选端到端载荷加密，需与目标节点的 `--encrypt` 配置一致（WS/MQTT 使用 `ChaCha20-Poly1305`；HTTP 使用 `ChaCha20` + `OPSLET-HMAC-SHA256-ENC`）；配置/环境变量严格校验 `1/0/true/false/yes/no/on/off` |
| `--dns <addr>` | `dns` | `OPSLET_DNS` | 空（走主机 OS 解析） | 可选覆盖上游 UDP DNS 服务器；接受 `IPv4[:port]` 或 `udp://IPv4[:port]`（端口 `1..65535`，默认 `53`），拒绝域名与空白/控制字符 |
| `--log-level <level>` | `log_level` | `OPSLET_LOG_LEVEL` | `info` | 运行期日志级别，取值 `off`/`none`、`error`、`warn`/`warning`、`info`、`debug`（大小写不敏感）；非法值退出码 `255`；高于编译期上限时钳制并在非 `--json` 模式打印 `warning:` |
| `-j, --json` | — | — | `false` | `stdout` 输出 JSON，`stderr` 错误格式为 `{"error":{"code":<int>,"msg":"..."}}`；**启用后强制关闭运行期日志（`--log-level off`）且不输出钳制警告** |
| `-V, --version` | — | — | — | 打印 `opsctl <ver> (<os>/<arch>, tls=<backend>, log_max=<LEVEL>)` |
| `-h, --help` | — | — | — | 打印使用说明并退出 `0` |

> `-H` / `--host` 协议约束：支持 `http://`、`https://`、`ws://`、`wss://`、`mqtt://`、`mqtts://`；显式指定 `--proto mqtt` 时支持 `mqtt://`、`mqtts://`、`tcp://`、`tcps://`、`ssl://`、`tls://`、`ws://`、`wss://`（MQTT over WebSocket）。`TLS=NONE` 构建下拒绝 `https`/`wss`/`mqtts`/`ssl`/`tls`/`tcps`；`--proto auto` 下 `mqtt(s)://` 自动选定 MQTT，`ws(s)://` 自动选定直连 WebSocket。

### 2.2 子命令全表

| 子命令 | 语法与专用选项 | 人类可读输出（`stdout`） | `--json` 输出（`stdout`） |
| :--- | :--- | :--- | :--- |
| `info` | `opsctl info` | 键值对（Node ID、Hostname、Platform、Version、Capabilities、Uptime、Active Tasks、Active Xfers、可选 Working Dir） | `sys.info` 原始 `data` 对象 |
| `ping` | `opsctl ping` | `pong (rtt=<N>ms, uptime=<N>s, active_tasks=<N>, active_xfers=<N>)` | `{"uptime_sec","active_tasks","active_xfers","rtt_ms"}` |
| `exec` | `opsctl exec [选项] [--] <cmd...>`<br>`opsctl exec [选项] -f <script\|->`<br>选项：`-C/--cwd <dir>`、`-e/--env <KEY=VAL>`（最多 128 个，重复键覆盖）、`-f/--file <path\|->`（脚本上限 `4 MiB`，与 `<cmd...>` 互斥）、`--shell <path>`、`-i/--stdin`（与 `-f -` 互斥）、`--no-stream`（同步模式，stdin 上限 `4 MiB`） | 实时透传远端 `stdout`/`stderr`（HTTP 降级时合并写入本地 `stdout`） | `{"task_id","exit_code","reason","duration_ms","stdout","stderr","truncated"}`（`stdout`/`stderr` 中的 NUL 与非法/截断 UTF-8 字节统一替换为 `U+FFFD`；原始字节无损输出请使用非 `--json` 流式模式） |
| `put` | `opsctl put <local> <remote> [--mode <octal>] [--no-overwrite] [--resume]`<br>`--mode` 为八进制 `0..07777`；`--resume` 启用 `.opslet.resume.json` 断点续传 | `uploaded <N> bytes: <local> -> <remote> (proto=<http\|ws\|mqtt>)` | `{"local_path","remote_path","size","proto"}` |
| `get` | `opsctl get <remote> <local> [--resume]`<br>`--resume` 启用 `.opslet.resume.json` 断点续传 | `downloaded <N> bytes: <remote> -> <local> (proto=<http\|ws\|mqtt>)` | `{"remote_path","local_path","size","proto"}` |
| `status` | `opsctl status <task_id>` | Task ID、Status、Exit Code、Reason、Log Size | `exec.status` 原始 `data` 对象 |
| `log` | `opsctl log <task_id> [-f\|--follow]` | 原始日志文本；`-f` 每 `100ms` 轮询至 `eof` 或 `SIGINT` | 非 follow 为原始 `data`；`--follow` 聚合为 `{"task_id","offset","next_offset","eof","status","exit_code","data"}` |
| `kill` | `opsctl kill <task_id>` | `killed task <task_id>` | `exec.kill` 原始 `data`（或 `{"ok":true}`） |
| `reload` | `opsctl reload [--force] [--confirm-timeout <sec>]`<br>`opsctl reload --confirm`<br>`--confirm-timeout` 取值 `0..3600`（默认 `60`，`0` 关闭自动回滚）；`--confirm` 不可与 `--force` 或 `--confirm-timeout` 混用 | `reload accepted (config=<path>, confirm_timeout=<N>s)`（附带确认指引）或 `reload confirmed (reload_count=<N>)` | `sys.reload` 或 `sys.reload.confirm` 原始 `data` 对象 |
| `restart` | `opsctl restart [--force]`<br>在排空重启前对缓存原位可执行文件执行异步 `--check-config` 预检（Windows 服务模式额外核验 `--win-service` 与 SCM 自动重启策略），再按平台执行切换（`execv` / `win_service` / `win_spawn`） | `restart accepted (mode=<mode>, executable=<path>)`（附带上线验证提示） | `sys.restart` 原始 `data` 对象 |
| `shell` | `opsctl shell [-C\|--cwd <dir>]` | 交互提示符 `opslet(<node_id>):<cwd>$ `（仅 TTY） | 仅初始化致命错误遵循 `--json` |

### 2.3 退出码

| 退出码 | 含义 |
| :---: | :--- |
| `0` | 成功（含 `--help` / `--version`），或 `shell` 显式执行 `(N & 0xFF) == 0` 的 `exit N` |
| `1..255` | `exec` 与 `shell` 远端命令的归一化退出码（取 `exit_code & 0xFF`；若 `exit_code != 0` 且 `(exit_code & 0xFF) == 0` 则映射为 `1`，避免 `256`、`0x80070000` 等非零错误码折叠为 `0`）；`shell` 显式 `exit N` 保持 POSIX `N & 0xFF` 语义 |
| `255` | 参数解析失败、网络/鉴权/超时/RPC 错误、本地 IO 错误或 SHA-256 校验失败 |

### 2.4 日志与 `--json` 静默

- 常规模式下日志写 `stderr`，格式同受控端（`YYYY-MM-DDTHH:MM:SS.mmmZ <LEVEL> [<module>] <message>`），默认 `info`；`stdout` 的业务输出不受影响。
- `--json` 模式强制完全静默：不输出任何运行期日志，也不输出编译期钳制警告，`stderr` 仅可能包含单行 JSON 错误对象；需要排障时去掉 `--json` 并加 `--log-level debug`。
- `put` / `get` 的 `info` 日志只出现在 TTY 进度条开始前与收尾换行之后，不打断进度条；`exec` 运行期间不输出 `info` 过程日志，远端 `stderr` 原样透传。
