# `core` 公共基础库说明

[English](core.md) | 简体中文

`core` 是受控端 `opslet` 与命令行控制端 `opsctl` 共享的 C11 静态库层，封装第三方网络/加密依赖、线协议编解码、安全原语、流式 SHA-256、配置文件解析、跨平台抽象层（PAL）、主机域名解析与 TLS 辅助能力。

---

## 1. 构建分层与依赖隔离

`core` 通过 CMake 构建为两层静态库，并依据 `cmake/options.cmake` 生成编译期配置头文件：

- **第三方依赖隔离层（`opslet_deps`）**：单独编译 Mongoose，隔离第三方源码编译告警并注入 Mongoose 裁剪宏；按 `OPSLET_TLS_BACKEND` 探测并链接系统 Mbed TLS（`>= 2.28`）或系统 OpenSSL（`>= 3.0`），包含配置期版本/特性探测与 `-static` 构建下的动态库拦截检查；按平台链接线程库及 Windows 所需的 `ws2_32`、`bcrypt`。
- **核心公共库（`opslet_core`）**：向上提供协议、哈希、安全、配置解析、HTTP Chunked 解码、WS 安全帧收发、结构化日志、Windows UTF-8/代码页归一化状态机、DNS 解析、TLS 加载校验与 PAL 跨平台接口。

---

## 2. 协议编解码器与配置解析

### 2.1 二进制流帧
- 采用对齐无关的 16 字节大端帧头，提供严格单帧编解码（拒绝任何尾随字节）以及连续拼接帧的顺序解包（供反向 HTTP `POST /v1/agent/frames` 使用）。
- 严格校验魔数 `0x4F`、版本 `1`、合法 `flags` 掩码（`0x07`）、合法 `kind`（`0x01..0x05`）、`stream_id != 0`、`len <= 65536`，且 `FILE_ACK` 帧强制要求 `len == 0`。

### 2.2 JSON 控制信封与内置解析器
- 内置 RFC 8259 递归下降扫描器作为唯一解析后端（零第三方 JSON 库依赖），统一提供控制信封的解析/构造、动态 JSON 缓冲与字段遍历能力。
- **严格校验与低分配**：前置校验器拒绝嵌入 NUL / `\u0000`、未配对 UTF-16 代理项、嵌套超过 `30` 层、尾随垃圾字节，以及整数字段中的非整数小数或指数形式；无转义字符串字段（如信封的 `id`/`type`/`op`/`err.msg`）走零堆分配快路径；`data` 对象保留原始 JSON 切片，避免 64 位整数在浮点解析中丢失精度。

### 2.3 载荷判别、Token 比对与配置文件解析
- **载荷自动判别**：根据首字节是否为 `0x4F` 识别二进制流帧，或跳过 ASCII 空白后检查 `{` 识别 JSON 控制信封。
- **常量时间 Token 比对**：拒绝空期望值，先将双方 Token 各自计算为固定 32 字节 SHA-256 摘要，再对摘要执行常量时间比对并与长度相等标志相与（比对后立即擦除临时摘要），防止鉴权时序侧信道泄露。
- **流式 SHA-256**：薄封装 Mongoose 内置实现，在 `OPSLET_TLS_BACKEND=NONE` 下无需额外加密库即可完成文件校验；支持 64 位小写十六进制输出、大小写无关比对，以及按 `8 KiB` 分块计算文件哈希与字节数。
- **统一配置文件解析**：自动识别 JSON 对象或 `key=value` 格式（单文件上限 `1 MiB`），仅识别规范 `snake_case` 键名，供受控端与控制端共同复用。

完整线协议字节布局与字段规范见 [../reference/protocol.zh-CN.md](../reference/protocol.zh-CN.md)。

---

## 3. 跨平台抽象层（PAL）

PAL 屏蔽 Linux/macOS/BSD 与 Windows 的系统差异，分为 4 组能力：

1. **系统信息、时钟、随机数与启动入口**：提供主机信息（hostname/os/arch）、单调/墙上时钟、CSPRNG 随机数（POSIX `SYS_getrandom`/`/dev/urandom`，Win32 `BCryptGenRandom`）、PID/工作目录/临时目录；Windows 下直接通过 `GetCommandLineW` 解析 UTF-8 命令行参数（不依赖 `SHELL32.dll`）与宽字符环境变量，读取后擦除临时缓冲。
2. **线程与同步原语**：跨平台互斥锁、条件变量与线程创建/回收。
3. **子进程树与管道控制**：子进程启动、非阻塞/带超时输出读取、`stdin` 写入与关闭、整个进程树强杀与回收。
4. **原子文件系统与路径操作**：原子重命名与非覆盖发布、独占新建、权限设置、`stat` 与 `realpath`。

### POSIX 与 Win32 实现差异

| 能力 | POSIX 实现 | Win32 实现 |
| :--- | :--- | :--- |
| 默认 Shell 与调用 | `/bin/sh -c <cmd>`（脚本 stdin 时 `-s`），支持通过 `PATH` 查找 `shell` | `cmd.exe /D /S /C` 隐藏窗口并切换代码页至 `65001`（PowerShell 注入无 BOM UTF-8 输入/输出编码初始化）；子进程 `stdout`/`stderr` 读取层内置按行/窗口流式 UTF-8 校验与本机代码页自适应归一化 |
| 环境变量叠加 | 在 `fork` 前将叠加变量合并到当前 `environ` 后执行 `execve` | 将当前环境与 UTF-8 叠加项按大小写无关键名合并排序为双 NUL 结尾 UTF-16 环境块，配合 `CREATE_UNICODE_ENVIRONMENT` 传入 `CreateProcessW` |
| 进程树强杀 | 子进程调用 `setsid()` 独立会话，强杀时按进程组 `kill(-pid, SIGKILL)`（不可用时退回单进程）；使用 `waitid(WNOWAIT)` 防止 PID 复用竞态 | 创建并绑定 Job Object（关闭句柄即终止），强杀时调用 `TerminateJobObject` 清理整个进程树 |
| 退出码表示 | 正常退出取 `WEXITSTATUS`，信号终止为 `128 + WTERMSIG` | 取 `GetExitCodeProcess` 返回值（Job 终止固定为 `137`） |
| 原子发布与权限 | 支持原子重命名与 `chmod()`；`overwrite=false` 时 Linux 优先使用 `renameat2(RENAME_NOREPLACE)` / `link`+`unlink` 防覆盖竞态 | 使用 `MoveFileExW`（覆盖时带 `REPLACE_EXISTING \| WRITE_THROUGH`）；`chmod` 为空操作并直接返回成功 |
| 文件描述符隔离 | 管道开启 `O_CLOEXEC`，子进程关闭继承的 FD（Linux 优先 `SYS_close_range`）并重置信号 | 仅显式继承重定向的标准输入/输出句柄 |

---

## 4. 跨平台主机域名解析与 DNS 覆写

在不修改 `third_party/mongoose` 源码的前提下，屏蔽 Mongoose 硬编码的 `udp://8.8.8.8:53` 默认 DNS，为 `opslet` 与 `opsctl` 统一提供双模式域名解析：

- **策略初始化**：每次初始化事件管理器时始终清空默认 UDP DNS 地址；仅当用户显式配置 `--dns` / `OPSLET_DNS` 时，将服务器地址校验并规范化为 `udp://<ip>:<port>` 后交由 Mongoose UDP DNS 解析。
- **默认异步主机解析**：未指定 `--dns` 时，通过后台脱离线程调用系统标准 `getaddrinfo()`（Windows 内置幂等 `WSAStartup` 初始化），自动兼容宿主或容器的 `/etc/hosts`、`/etc/resolv.conf`、Docker/K8s、Windows DNS Client 与 VPN Split-DNS：
  - IP 字面量与 `localhost` 直接走零线程快速通道；
  - 全局限制并发后台解析线程上限为 `8`，超时或取消时采用脱离释放语义，避免阻塞主循环或产生悬空指针。
- **URL 重写与 WebSocket `Host:` 保留**：将建连 URL 中的主机替换为解析后的 IP，同时保留原始域名用于 HTTP `Host:` 头与 TLS SNI；WebSocket 建连前会将握手缓冲中的 `Host:` 修正为原始域名，确保反向代理虚拟主机路由正常。

---

## 5. TLS PEM 加载与 `BUILTIN` 校验

在启用非 `NONE` TLS 后端时编入，由 `opslet` 与 `opsctl` 共同复用：

- **PEM 加载**：统一读取证书/CA/私钥 PEM 文件至 NUL 结尾缓冲（单文件上限 `2 MiB`），校验空文件、超限与短读错误。
- **连接初始化**：统一处理 IPv6 主机名方括号剥离、SNI 设置、mTLS 开关与 CA/证书必填校验；`BUILTIN` 后端下客户端连接自动跳过服务端证书校验。
- **`BUILTIN` 证书与私钥预检**：仅 `OPSLET_TLS_BACKEND=BUILTIN` 时启用，在启动阶段提前校验 PEM 证书链以及未加密的 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 或 RSA（1024–4096 位）私钥，拦截不支持的曲线/算法或加密私钥并输出明确错误提示。

---

## 6. 安全层多控制端共享原语

- **标识符校验**：统一校验 `node_id`（`1..127` 字节 `[A-Za-z0-9._:-]`）、`mqtt_prefix`（`1..127` 可见 ASCII，禁止首尾 `/`、`//`、`+`、`#`）与 `ctrl_id`（`1..64` 字节 `[A-Za-z0-9._-]`）。
- **`AUTH_RESET` 构造与验签**：受控端在会话槽位丢失时以 `flags = AUTH_RESET`、`sid = unknown_sid`、`seq = 0` 签发固定 `52` 字节重置帧（`36` 字节记录头 + `16` 字节随机 `reset_nonce`）；控制端收到后校验 `flags`、`seq == 0`、会话 ID、`payload_len == 16` 及 `SK` MAC 才触发重握手。
- **HTTP 客户端签名与验签封装**：统一封装 URI 拆分、请求体 SHA-256 计算、安全头组装、响应验签以及 `401` `X-Opslet-Server-Ts` 时钟漂移自动校准，供反向 HTTP 客户端与 `opsctl` 复用。
- **WebSocket 帧长校验与安全收发**：统一线缆帧长合法性检查与控制/流数据安全帧封装发送。
- **通用安全会话状态机**：受控端与控制端共用同一会话状态机模型；MQTT 多控制端场景下，受控端为每个并发控制端槽位分配独立会话实例，各通道密钥与防重放窗口互不干扰。
