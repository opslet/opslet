# Windows Platform Guide

English | [简体中文](windows.zh-CN.md)

This guide covers the capabilities of `opsctl.exe` and `opslet.exe` on Windows, and the key behavioral differences between Windows and Linux/POSIX agents in command execution, file permissions, and process management. For automated Windows installation and native Windows Service supervision via `install.ps1`, see [installation.md](./installation.md).

---

## 1. Client & Agent Capabilities

- **Windows CLI client (`opsctl.exe`)**: Supports all subcommands, including using `opsctl shell` against Linux/POSIX agents. Supports native Unicode console I/O in a real Windows console while keeping raw byte passthrough when stdio is redirected.
- **Windows agent (`opslet.exe`)**: Supports `opsctl exec` (commands and scripts) and file transfer (`put` / `get`), but **does not support `opsctl shell`**. When `opsctl shell` detects `os == "windows"` on the target agent, it exits with an error directing you to use `opsctl exec`.

---

## 2. `opsctl exec` vs. `opsctl shell`

`opsctl shell` is not a real remote PTY or persistent shell process—it wraps each entered line with a POSIX `EXIT` trap to track `$(pwd)` and exit status, so it only works against Linux/POSIX agents. Always use `opsctl exec` on Windows agents:

| Dimension | `opsctl exec` | `opsctl shell` |
| :--- | :--- | :--- |
| Purpose | Run a single command or script and exit | Simulated continuous interactive session (no PTY, no persistent remote shell) |
| Supported agent OS | **Linux/POSIX and Windows** agents | **Linux/POSIX** agents only |
| State persistence | Stateless; each invocation is independent | Tracks `cwd`, `$?`, and up to `64` local environment variables across lines |
| Standard input (`stdin`) | Supports `-i` / `--stdin` forwarding, or `-f -` to read a script from `stdin` | No interactive `stdin` forwarding; full-screen apps (`vim`/`top`) not supported |
| Script & shell customization | Supports `-f <script\|->` (up to `4 MiB`), `-e` (up to `128` vars), `--shell <path>` | Only supports `-C` / `--cwd` for initial directory; max `256 KiB` per line |
| Sync & JSON output | Supports `--no-stream` sync mode and `-j` / `--json` structured output | Streaming only; `--json` applies only to fatal initialization errors |
| Built-in commands | None | `exit`/`quit`, local `export`/`unset`, `:put`/`:get` |

Examples switching to PowerShell on a Windows agent:

```bash
# Run a single command using powershell.exe via --shell
opsctl exec --shell powershell.exe "Get-Process | Select-Object -First 5"

# Execute a local PowerShell script file
opsctl exec --shell powershell.exe -f ./setup.ps1
```

---

## 3. Behavioral Differences: Windows vs. POSIX Agents

- **Default shell & encoding**:
  - The default interpreter is `cmd.exe` (hidden window, automatically switched to code page `65001`). Specify `powershell.exe` with `--shell` when needed.
  - When executing scripts via `-f` / `script`, `cmd.exe` stages a BOM-less `.cmd` temp file while PowerShell stages a UTF-8-with-BOM `.ps1` temp file. Temp files are created in the Windows system temp directory (POSIX `TMPDIR` is not used).
  - Subprocess `stdout`/`stderr` output in local code pages is automatically normalized to UTF-8. Windows `exec` output is intended for text streams—use `put` / `get` for binary files.
- **File permission bits (`--mode`)**:
  - POSIX permission bits passed via `opsctl put --mode` or `file.put.init` have no effect on Windows (silently ignored and reported as success).
  - Uploads are still published atomically via `MoveFileExW`, and `--root-dir` isolation and path traversal checks remain fully enforced.
- **Process-tree termination & exit codes**:
  - Child processes are bound to a Windows Job Object. On timeout or `exec.kill`, the entire process tree is terminated and the exit code is fixed at `137` (on POSIX, signal-terminated processes return `128 + WTERMSIG`).
- **Native Windows Service mode (`--win-service`)**:
  - Windows builds of `opslet.exe` support `--win-service` to run under the Windows Service Control Manager (SCM) with graceful `STOP`/`SHUTDOWN` teardown. The option is Windows-only (not compiled on Linux/macOS) and cannot be run interactively in a console.
  - Because `stderr` is discarded in Session 0, startup failures (invalid config, TLS PEM errors, port bind failure) and fatal rollback failures are also written to the Windows `Application` Event Log under provider `opslet`. For live debug output, stop the service and run `opslet.exe -c <config>` in the foreground.
