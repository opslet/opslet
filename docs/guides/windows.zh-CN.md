# Windows 平台使用说明

[English](windows.md) | 简体中文

本文说明 `opsctl.exe` 与 `opslet.exe` 在 Windows 平台下的能力边界，以及 Windows 受控端与 Linux/POSIX 受控端在命令执行、文件权限和进程管理上的主要差异。Windows 下通过 `install.ps1` 一键安装及原生 Windows 服务后台托管，见 [installation.zh-CN.md](./installation.zh-CN.md)。

---

## 1. 控制端与受控端能力边界

- **Windows 控制端（`opsctl.exe`）**：支持所有子命令，包括使用 `opsctl shell` 连接 Linux/POSIX 受控端；在真实 Windows 控制台下原生支持 Unicode 输入输出，管道重定向保持原始字节直通。
- **Windows 受控端（`opslet.exe`）**：支持 `opsctl exec`（命令与脚本）及文件传输（`put` / `get`），**不支持 `opsctl shell` 模式**。当 `opsctl shell` 连接受控端检测到 `os` 为 `windows` 时，会直接报错退出并提示改用 `opsctl exec`。

---

## 2. `opsctl exec` 与 `opsctl shell` 对比

`opsctl shell` 并非真正的远程 PTY 或常驻会话，而是每行命令包裹一层 POSIX `EXIT` trap 来跟踪当前工作目录（`$(pwd)`）和退出码；因此仅适用于 Linux/POSIX 受控端。在 Windows 受控端统一使用 `opsctl exec`：

| 对比维度 | `opsctl exec` | `opsctl shell` |
| :--- | :--- | :--- |
| 核心定位 | 一次性执行单条命令或脚本，完成后退出 | 模拟连续终端交互会话（无 PTY、无常驻进程） |
| 受控端平台 | 支持 **Linux/POSIX 与 Windows** 受控端 | 仅支持 **Linux/POSIX** 受控端 |
| 状态连续性 | 无状态，每次执行独立 | 本地跨命令维护 `cwd`、`$?` 与最多 `64` 个环境变量 |
| 标准输入（`stdin`） | 支持 `-i` / `--stdin` 转发，或 `-f -` 从 `stdin` 读脚本 | 不转发交互 `stdin`，不支持 `vim`/`top` 等全屏程序 |
| 脚本与 Shell 定制 | 支持 `-f <script\|->`（上限 `4 MiB`）、`-e`（上限 `128` 个）、`--shell <path>` | 仅支持 `-C` / `--cwd` 指定初始目录；单行上限 `256 KiB` |
| 同步与 JSON 输出 | 支持 `--no-stream` 同步模式与 `-j` / `--json` 结构化输出 | 仅流式执行，`--json` 仅作用于初始化致命错误 |
| 内置指令 | 无内置指令 | 支持 `exit`/`quit`、本地 `export`/`unset`、`:put`/`:get` |

在 Windows 受控端切换 PowerShell 执行命令或脚本的示例：

```bash
# 通过 --shell 指定 powershell.exe 执行单条命令
opsctl exec --shell powershell.exe "Get-Process | Select-Object -First 5"

# 执行本地 PowerShell 脚本文件
opsctl exec --shell powershell.exe -f ./setup.ps1
```

---

## 3. Windows 受控端与 POSIX 的主要行为差异

- **默认 Shell 与编码处理**：
  - 默认命令解释器为 `cmd.exe`（隐藏窗口并自动切换至代码页 `65001`），可通过 `--shell` 指定 `powershell.exe`。
  - 通过 `-f` / `script` 执行脚本时，`cmd.exe` 写入无 BOM 的 `.cmd` 临时文件，PowerShell 写入带 UTF-8 BOM 的 `.ps1` 临时文件；临时文件统一创建在 Windows 系统临时目录（不使用 POSIX 的 `TMPDIR`）。
  - 读取子进程 `stdout`/`stderr` 时会自动将本地代码页输出归一化为 UTF-8。Windows `exec` 输出定位于文本流，传输二进制文件请使用 `put` / `get`。
- **文件权限位（`--mode`）**：
  - `opsctl put --mode` 或 `file.put.init` 传入的 POSIX 权限位在 Windows 上不生效（静默忽略并返回成功）。
  - 上传通过 `MoveFileExW` 原子替换发布，`--root-dir` 目录隔离与路径逃逸校验仍正常生效。
- **进程树强杀与退出码**：
  - 子进程绑定 Windows Job Object；执行超时或收到 `exec.kill` 时终止整个进程树，退出码固定为 `137`（POSIX 下信号终止退出码为 `128 + WTERMSIG`）。
- **原生 Windows 服务模式（`--win-service`）**：
  - Windows 版 `opslet.exe` 支持通过 `--win-service` 接入 Windows 服务控制管理器（SCM），收到 `STOP`/`SHUTDOWN` 时执行有序停机清理；该参数仅在 Windows 平台编译，在终端手动带 `--win-service` 运行会报错提示改用前台模式。
  - 服务运行在无控制台的 Session 0 中，`stderr` 常规日志会被丢弃；启动失败（配置/TLS 预检失败、端口监听或传输初始化失败）以及运行期致命回滚失败会自动写入 Windows `Application` 事件日志（来源 `opslet`）。如需查看实时日志，可先停止服务并在前台手动运行 `opslet.exe -c <配置文件>`。
