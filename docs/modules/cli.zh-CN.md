# `cli` 命令行控制端（`opsctl`）说明

[English](cli.md) | 简体中文

`cli` 实现零外部运行时依赖的 C11 命令行控制端 `opsctl`（CMake 目标 `opslet_cli`），支持正向连接启用 `--listen`（HTTP / WebSocket）的 `opslet` 受控端，也支持通过 `mqtt://` / `mqtts://` 连接 MQTT Broker 管控启用 `--mqtt` 的受控端。

---

## 1. 能力概览与适用边界

- **命令行与配置解析**：统一支持命令行选项、`-c` / `--config` 配置文件（JSON / `key=value`）以及 `OPSLET_*` 环境变量（优先级：`默认值 < 配置文件 < 环境变量 < 命令行参数`）。
- **多协议传输与交互**：支持 HTTP、WebSocket、MQTT 三种接入协议，覆盖节点探测、异步/同步命令执行、超大文件断点续传以及模拟 `shell` 连续会话。
- **跨平台终端 I/O**：支持 POSIX 与 Windows 控制台下的 UTF-8 标准输入/输出及非阻塞 `stdin` 转发，支持人类可读文本与 `--json` 结构化输出。

> `opsctl` 可直接通过 `-H mqtt://... -n <node_id>` 连接 MQTT Broker 管控启用 `--mqtt` 的受控端（无需经过 `ConsoleHub`）；若受控端通过 `--console` 反向接入控制台，请使用 [../sdks/README.zh-CN.md](../sdks/README.zh-CN.md) 中的 `ConsoleHub` 进行管控。

---

## 2. 多协议自动适配与接入策略（`--proto auto`）

### 2.1 正向 HTTP / WebSocket 自动适配

当目标地址为 `http(s)://` 或 `ws(s)://` 时，`opsctl` 根据目标 URL 与操作类型自动选路：

- **URL 归一化**：
  - `http(s)://host:port`：HTTP 基址为原地址，WebSocket 地址自动映射为 `ws(s)://host:port/v1/ws`。
  - `ws(s)://host:port[/v1/ws]`：视为显式 WS 目标，不向 HTTP 回退。
- **按操作类型选路**：
  - **常规控制指令**（`info`、`ping`、`status`、`kill`、`log`、`exec --no-stream`）：优先使用 HTTP（除非显式指定 WS 地址、已打开 WS 或已检测到 HTTP 不可用）；若 HTTP 返回 `426 Upgrade Required`，自动切换至 WS。
  - **流式命令与 `shell`**：优先使用 WebSocket 获得实时分离的 `stdout`/`stderr` 与低延迟 `stdin`；若 WS 握手返回 `400`/`404`/`405`/`501`（纯 HTTP 受控端），自动降级为 HTTP `exec.run` + 自适应轮询 `GET /v1/tasks/{id}/log`（空闲 `40ms..200ms`，写 stdin 或 kill 时 `20ms`；HTTP 降级时远端 `stdout`/`stderr` 合并输出到本地 `stdout`）。
  - **文件传输（`put` / `get`）**：优先使用原生 HTTP 分段上传（`put` 先发轻量 `POST /v1/file/upload/init`）与下载（`GET /v1/file` 先尝试单次下载，遇 `413` 或 `--resume` 命中检查点时自动转为 `16 MiB` 分段 `Range` 下载）；遇 `426` 自动降级为 WS 滑动窗口分片传输（默认 `4 MiB` 逻辑校验段、`window = 16` 与累积 ACK）。
- **显式锁定与鉴权失败**：`--proto http` 或 `--proto ws` 强制单协议运行，不做降级；遇到 HTTP `401` 鉴权失败直接报错退出，不尝试回退。

### 2.2 MQTT 接入

- 当 `-H` 为 `mqtt://` / `mqtts://` 时，`--proto auto` 自动选定 MQTT（显式传 `--proto http|ws` 会报协议与 URL 不匹配）；显式传 `--proto mqtt` 时亦支持 `tcp://`、`tcps://`、`ssl://`、`tls://` 与 `ws://`/`wss://`（MQTT over WebSocket）。`-n/--node-id` 必填，支持 `--mqtt-prefix`、`--mqtt-user`、`--mqtt-pass` 及对应环境变量。
- **建连与握手流程**：DNS 解析 → MQTT 3.1.1 建连（`clean_session=true`，`keepalive=30s`）→ 订阅 `{prefix}/{node_id}/c/{ctrl_id}/ctrl/up` 与 `stream/up` 并校验 `SUBACK` 无 `0x80` → 以随机生成的 `ctrl_id` 主动发送 `AUTH_INIT`（`1.5s` 重试，超时返回超时错误），收到合法 `AUTH_RESP` 后激活安全会话。
- **子命令与自愈**：全子命令（`info`、`ping`、`exec`、`put`、`get`、`status`、`log`、`kill`、`shell`）复用与 WS 相同的流式帧与滑动窗口分片逻辑，`put`/`get` 输出的 `proto` 为 `mqtt`；收到受控端限速下发且通过 `SK` 验签的 `AUTH_RESET` 时，自动重握手并透明重发当前幂等请求。

### 2.3 域名解析策略

未设置 `--dns` / `OPSLET_DNS` 时，首次建连前默认通过主机 OS 异步解析 `--host`（受 `--timeout` 与 `Ctrl+C` 控制），HTTP/WS 请求头 `Host:` 与 TLS SNI 保留原始域名；建连失败或超时后自动使缓存失效，便于 `shell` / `log --follow` 等长会话重连时重新解析。设置 `--dns` / `OPSLET_DNS` 时改由指定 UDP DNS 服务器解析。

---

## 3. 常用命令与使用场景

完整参数、环境变量与退出码查表见 [../reference/cli-and-config.zh-CN.md](../reference/cli-and-config.zh-CN.md)。

### 3.1 节点探测与信息查询

```bash
opsctl -H http://127.0.0.1:8380 -t "$OPSLET_TOKEN" info
opsctl ping
opsctl info --json
```

### 3.2 命令与脚本执行（`exec`）

```bash
# 单参数保留原始 shell 语法（管道、重定向、变量展开）
opsctl exec "ps aux | head -n 5"

# 多参数自动安全拼接（含特殊字符的参数自动单引号转义）
opsctl exec echo "hello world"

# 指定工作目录与环境变量（-e 可重复最多 128 次）
opsctl exec -C /var/log -e LANG=C "ls -la"

# 执行本地脚本文件，或从标准输入读取脚本（最大 4 MiB）
opsctl exec -f ./deploy.sh
cat ./check.sh | opsctl exec -f -

# 转发本地标准输入（不能与 -f - 同时使用）
echo "line1" | opsctl exec -i "cat"

# 关闭流式输出，使用同步等待模式（--no-stream）
opsctl exec --no-stream --json "uname -sr"
```

- 在交互或流式执行中按下 `Ctrl+C` 会向受控端发送 `exec.kill` 并等待进程树退出（最长 `2s`）。
- 异步或长耗时任务可配合 `opsctl status <task_id>`、`opsctl log <task_id> [-f]`、`opsctl kill <task_id>` 管理。

### 3.3 文件上传与下载（`put` / `get`）

```bash
# 上传文件（默认覆盖已有文件；--no-overwrite 拒绝覆盖；--resume 支持跨进程断点续传）
opsctl put ./app.bin /opt/app/app.bin --mode 0755
opsctl put ./config.json /etc/app/config.json --no-overwrite
opsctl put ./large.iso /data/large.iso --resume

# 下载文件（先写同目录独占临时文件，逐段校验后原子替换；--resume 支持断点续传）
opsctl get /var/log/app.log ./app.log
opsctl get /data/large.iso ./large.iso --resume
```

- **流式分片校验**：全协议统一采用“每段独立 SHA-256 校验 + 终态总大小核对 + 源端 `(size, mtime_ms)` 一致性检查”，上传前无需整读本地文件，适合超大文件低内存流式传输。
- **自动断线接续与 `--resume`**：单次传输内遇到瞬断时，HTTP 分段单段最多尝试 3 次（失败后重试 2 次），WS/MQTT 自动基于段检查点重建流接续（连续失败上限 10 次）；传入 `--resume` 时会在本地同目录写入轻量 sidecar 状态文件（`.<filename>.opslet.resume.json`），中断后再次执行相同命令即可从上一个已确认分段续传，完成后自动清理 sidecar。
- **进度显示**：当 `stderr` 是 TTY 且未开启 `--json` 时，每 `100ms` 刷新一行进度与速率。

---

## 4. `shell` 模拟连续会话机制与限制

`opsctl shell [-C <dir>]` 在无 PTY、无常驻远程 Shell 进程的前提下，通过客户端状态机模拟连续终端体验：

### 4.1 本地状态维护机制
1. **初始化**：启动时调用 `sys.info` 获取 `node_id` 与初始工作目录（可由 `-C` 覆盖），在 TTY 环境下显示提示符 `opslet(<node_id>):<cwd>$ `。
2. **目录自动跟踪（`cd`）**：无需本地解析 `cd`。每条提交给远端的命令会自动包裹一层 POSIX `EXIT` trap，在命令退出前打印带每条命令独立随机 nonce 的内部标记 `\n__OPSLET_PWD_<nonce>__:<pwd>\n`（防止远端输出伪造目录变更）；客户端流式过滤器实时剥离该标记并更新本地 `cwd`。
3. **退出码衔接（`$?`）**：若上一条命令退出码非 0，下一条执行脚本前自动插入 `(exit <N>)`，保证 `$?` 连续有效。
4. **本地环境变量**：最多维护 `64` 组环境变量，随每次 `exec.run` 的 `env` 字段下发。

### 4.2 内置指令

| 内置指令 | 说明 |
| :--- | :--- |
| `exit [N]` / `quit [N]` | 退出会话，退出码为 `N & 0xFF`（缺省取上一条命令退出码） |
| `export KEY=VAL ...` | 在不含未引号 shell 元字符且标识符有效时由本地拦截并持久化到后续命令；否则透传远端执行 |
| `unset KEY ...` | 同上规则，从本地环境表移除变量 |
| `:put <local> <remote> [--mode <octal>] [--no-overwrite] [--resume]` | 会话内上传文件；相对 `<remote>` 自动基于当前 `cwd` 拼接 |
| `:get <remote> <local> [--resume]` | 会话内下载文件；相对 `<remote>` 自动基于当前 `cwd` 拼接 |

### 4.3 已知限制
- **无 PTY**：不支持 `vim`、`top`、`less`、`ssh` 等全屏或原始按键交互程序，也不支持 Tab 补全与 readline 历史编辑。
- **不转发交互 stdin**：`shell` 模式内执行命令固定 `use_stdin=false`。
- **仅持久化 `cwd` 与 `export` 变量**：未导出的 shell 局部变量、函数、alias 不会跨命令保留。
- **POSIX `trap EXIT` 依赖**：目标节点默认 shell 需支持 POSIX `trap ... EXIT` 才能自动跟踪 `cwd`。
- **单行输入上限**：`256 KiB`。
- **信号行为**：等待提示符时按 `Ctrl+C` 仅换行重绘提示符；执行命令中按 `Ctrl+C` 触发 `exec.kill`（等待最多 `2s`）；`:put`/`:get` 中按 `Ctrl+C` 中止当前传输并返回提示符。
