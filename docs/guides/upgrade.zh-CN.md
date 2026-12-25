# 远程升级指南与不内置自升级的设计说明

[English](upgrade.md) | 简体中文

本文说明 `opslet` 为何刻意不内置自动下载/自升级功能，并给出覆盖 Linux（`systemd`）、OpenWrt（`procd`）、macOS、Docker 与 Windows 全平台的标准远程升级编排指南。

---

## 1. 为什么 `opslet` 不内置自升级功能

`opslet` 刻意不引入重型的 `sys.upgrade` 协议（公网 URL 下载、归档解压、暂存状态文件与跨进程二进制回滚状态机），而是选择用一组极简、正交的原语（`file.put`、`--check-config`、`sys.restart`、`sys.reload`）组合完成升级。核心取舍基于以下 5 点：

1. **保持极简 C11 体积与 `tls-none` 裁剪边界**：`opslet` 面向路由器（MIPS / ARMv7）与精简容器，`tls-none` 变体根本不包含 HTTPS 客户端；在受控端内置公网下载器、重定向处理、归档解压与校验器会显著增加二进制体积与维护复杂度。
2. **内网离线场景与防 SSRF 安全面**：受控节点常常部署在无法访问公网发布源的隔离内网中；允许控制面下发任意 URL 让受控端主动下载可执行文件，也会引入 SSRF 与供应链放大风险。
3. **尊重 `root_dir` 沙箱与最小权限运行**：内置自升级需要越过 `root_dir` 目录隔离去改写二进制所在目录；而在生产加固场景中，受控端常以非 root 或降权服务账户运行（对程序目录仅有只读权限）。将文件替换交由外部运维编排，能清晰守住权限边界。
4. **诚实的故障边界，避免脆弱的磁盘回滚状态**：配置热重载（`sys.reload`）运行在健康的同一进程内，60 秒未确认自动回滚内存态具备 100% 可靠性；而二进制替换若新程序在进入事件循环前即崩溃，无论磁盘上写多少状态文件都无法自救。在重启前通过强制隔离预检（`--check-config`）提前拦死坏包与配置不兼容，比复杂的磁盘状态机更稳健。
5. **用极简原语直击真正的痛点**：远程升级真正的痛点不是“传文件”，而是**带内执行宿主机重启命令时的进程树自杀**——在 `opsctl exec` 里直接跑 `systemctl restart`、`service opslet restart` 或 `Restart-Service`，旧 `opslet` 停机清理子进程树（`systemd` cgroup / POSIX 进程组 / Windows Job Object）时会顺手把重启命令杀在半路。只需提供一个极简原生原语 `sys.restart`，就能在全平台彻底消灭繁琐的脱管黑魔法，同时保持受控端纯粹轻量。

---

## 2. 选对原语：`reload` 与 `restart` 的分工

| 变更场景 | 推荐命令 | 进程行为 | 安全护栏 |
| :--- | :--- | :--- | :--- |
| 修改配置 / 轮换 TLS 证书 / 开启 `encrypt` / 换 `token` / 改上游地址 | `opsctl reload` + `opsctl reload --confirm` | 进程内重建运行态（**PID 不变**） | 全量配置与全 TLS 后端预检 + **60 秒超时自动回滚**内存中的旧配置与旧证书 |
| 升级二进制版本 / 完整重启进程 | 外部替换二进制 + `opsctl restart` | POSIX 原地 `execv`（**PID 不变**）；Windows 服务由 SCM 拉起（`win_service`）；Windows 前台自拉起（`win_spawn`） | 排空前强制执行异步无 shell `--check-config` 预检（Windows 服务额外校验 `--win-service` 与 SCM 恢复策略） |

> **复合变更黄金法则**（例如本次既要升级新版本二进制，又要开启 `encrypt = true` 或更换 `token`）：**务必拆成两步**。第一步仅替换二进制并执行 `opsctl restart`（保持原配置不动，验证新版本在线）；第二步再修改 `opslet.conf` 并走 `opsctl reload` + `opsctl reload --confirm`，完整保留 60 秒自动回滚保护。

---

## 3. 全平台远程二进制升级标准流程

操作前准备：
- 先执行 `opsctl -H <host> -t <token> info` 核对目标节点的 `os`、`arch` 与当前 `version`；
- 确认准备下发的二进制与目标节点的操作系统、CPU 架构及 TLS 变体（`none` / `builtin` / `mbedtls` / `openssl`）一致；
- 确认部署账户对二进制目录具备写权限（若节点配置了 `root_dir` 限制 `opsctl put` 写入范围，可先传至 `root_dir` 内再由具备权限的 `opsctl exec` 移动，或通过外部部署系统完成替换）。

### 3.1 Linux（`systemd`）、OpenWrt（`procd`）与 macOS

POSIX 允许在不停止旧进程的前提下替换其磁盘路径（旧进程继续运行于旧 inode，直到 `execv` 加载新文件）。

**方式 A：原地文件替换**

```sh
# 1. 上传新二进制至同目录临时文件并赋予可执行权限
opsctl -H <host> -t <token> put ./opslet-new /usr/local/bin/opslet.new --mode 0755

# 2. 可选：先确认新二进制可执行并核对版本号
opsctl -H <host> -t <token> exec '/usr/local/bin/opslet.new --version'

# 3. 备份旧文件并原子替换就位（全过程旧进程保持健康在线）
opsctl -H <host> -t <token> exec 'mv /usr/local/bin/opslet /usr/local/bin/opslet.old && mv /usr/local/bin/opslet.new /usr/local/bin/opslet'

# 4. 触发带预检的远程重启（POSIX 原地 execv，PID 不变，无需操作 systemd/procd）
opsctl -H <host> -t <token> restart

# 5. 等待数秒核对新版本上线，然后清理备份
opsctl -H <host> -t <token> info
opsctl -H <host> -t <token> exec 'rm -f /usr/local/bin/opslet.old'
```

**方式 B：符号链接原子切换**

若节点通过软链启动（例如 `/usr/local/bin/opslet -> /opt/opslet/v0.4.0/opslet`），`opslet` 启动期会校验并缓存该逻辑软链路径。升级时直接原子切软链再重启即可：

```sh
opsctl -H <host> -t <token> put ./opslet-v0.5.0 /opt/opslet/v0.5.0/opslet --mode 0755
opsctl -H <host> -t <token> exec 'ln -sfn /opt/opslet/v0.5.0/opslet /usr/local/bin/opslet'
opsctl -H <host> -t <token> restart
opsctl -H <host> -t <token> info
```

### 3.2 Windows 原生服务（`--win-service`）

Windows 虽然禁止覆写或删除正在运行的 `.exe`，但**允许在同一个 NTFS 卷内重命名运行中的 `.exe`**。配合 `sys.restart` 与 `install.ps1` 默认配好的 SCM 故障恢复策略（`sc.exe failure` + `failureflag = 1`），无需任何临时 PowerShell 脚本或一次性计划任务即可安全升级：

```sh
# 1. 将新二进制上传到与 opslet.exe 相同的目录（同一卷）
opsctl -H <host> -t <token> put ./opslet-new.exe "C:\Program Files\opslet\opslet.exe.new"

# 2. 同卷将运行中的 opslet.exe 重命名为 .old，再将新文件移到原位（不停止旧进程）
opsctl -H <host> -t <token> exec --shell powershell.exe \
  "Rename-Item 'C:\Program Files\opslet\opslet.exe' 'opslet.exe.old'; Move-Item 'C:\Program Files\opslet\opslet.exe.new' 'C:\Program Files\opslet\opslet.exe'"

# 3. 触发带预检的远程重启：
#    - 以原启动参数干跑 opslet.exe --check-config
#    - 校验 opslet.exe --help 包含 --win-service
#    - 只读核验 SCM：服务未禁用、已启用 failureflag=1、且全部恢复动作均为自动重启
#    - 排空五类传输后以退出码 75 退出（不在 Application 事件日志写入 opslet Error）
#    - SCM 约 5 秒后自动拉起磁盘上新的 opslet.exe
opsctl -H <host> -t <token> restart

# 4. 等待约 6-8 秒确认新版本上线，随后删除已解锁的 .old 备份
opsctl -H <host> -t <token> info
opsctl -H <host> -t <token> exec --shell powershell.exe \
  "Remove-Item 'C:\Program Files\opslet\opslet.exe.old' -Force"
```

> **说明**：SCM 在服务非零退出触发自动恢复时，会在 Windows `System` 事件日志记录一条标准的系统恢复事件，但 `opslet` 不会向 `Application` 事件日志写入 Error 错误。若服务为手工注册（未使用 `install.ps1`），请确认已配置 `sc.exe failure <服务名> reset= 86400 actions= restart/5000/restart/15000/restart/60000` 与 `sc.exe failureflag <服务名> 1`，否则 `sys.restart` 会按 fail-closed 拒绝并返回 `4000 BAD_REQUEST` 以防失联。

### 3.3 Windows 前台模式（双击运行 / 手动终端启动）

若 `opslet.exe` 未传 `--win-service` 而在前台直接运行，同样适用上述“同卷重命名 + `opsctl restart`”流程：`sys.restart` 返回 `"mode": "win_spawn"`，在排空并释放监听端口后通过 `CreateProcessW` 拉起新控制台窗口并关闭旧窗口；新实例内置最长 5 秒的监听端口有界短重试，用于平滑渡过 Windows `SO_EXCLUSIVEADDRUSE` 连接关闭窗口。

> Windows 生产后台常驻部署请统一使用 `--win-service` 原生服务模式，避免用第三方进程守护工具（如依赖等待子进程句柄的外部守护器）托管前台 `opslet.exe`，以免 `win_spawn` 退出旧进程时被外部守护器同时拉起重复实例。

### 3.4 Docker / 容器环境

容器环境通常推荐通过更新镜像或宿主机挂载的新二进制完成升级；若容器内二进制以可写方式挂载并原地替换，`opsctl restart` 会通过 POSIX `execv` 保持 PID 1 进程存活不退出。

---

## 4. 复合变更两步法：升级二进制 + 开启端到端加密

当你需要把存量明文节点升级到新版本**并同时开启 `encrypt = true`**（或轮换 `token` / TLS 证书）时，强烈建议拆为两步：

1. **第一步：仅升级二进制（保持原明文配置不动）**
   - 按第 3 节替换二进制并执行 `opsctl restart`；
   - 先拿 1 台金丝雀节点通过 `opsctl info` 确认新版本稳定在线，再推其余节点。
2. **第二步：修改配置开启加密（享受 60 秒自动回滚保护）**
   - 在 `opslet.conf` 中写入 `encrypt = true`（或更新 `token` / TLS 路径）；
   - 发起带回滚倒计时的进程内热重载：
     ```sh
     opsctl -H <host> -t <token> reload --confirm-timeout 60
     ```
   - 用新参数验证连通性后显式确认生效，取消自动回滚：
     ```sh
     opsctl -H <host> -t <token> --encrypt info
     opsctl -H <host> -t <token> --encrypt reload --confirm
     ```
   - 若配置写错或参数未对齐导致 60 秒内无法连上，受控端会自动回滚回内存中的旧明文配置，节点绝不失联。

---

## 5. 存量老版本节点的一次性过渡（尚不支持 `sys.restart`）

对于尚未支持 `sys.restart` 的历史旧版本（或仍在运行旧版计划任务的 Windows 节点），第一次升级到新版需要一次过渡：

- **首选（本机/带外执行安装脚本）**：直接在目标主机重跑新版 `install.sh` 或 `install.ps1`（见 [一键安装](./installation.zh-CN.md)）。Windows 下新版 `install.ps1` 会自动停止并移除旧版根路径计划任务，平滑迁移至原生 Windows 服务。
- **若只能通过旧版 `opsctl exec` 远程过渡**：切忌在 `opsctl exec` 里直接跑同步停启命令（如 `systemctl stop && start`、`service opslet restart`、`Restart-Service` 或直接运行 `install.ps1`），否则旧进程退出清理子进程树时会杀死升级脚本导致失联。应先完成文件替换，再通过各平台脱管方式在外部触发重启（Linux `systemd` 使用 `systemd-run --on-active=2`，OpenWrt 使用 `setsid` 加标准流重定向，Windows 使用外部一次性计划任务）。升至支持 `sys.restart` 与 `sys.reload` 的版本后，后续所有升级均不再需要任何脱管命令。

---

## 6. 预检护栏与常见错误码速查

`sys.restart` 在受理和排空前通过独立异步探针线程执行隔离预检，不会阻塞主事件循环中的 MQTT / WebSocket 心跳：

| 错误码 | 常见原因 | 处理方式 |
| :---: | :--- | :--- |
| `4000 BAD_REQUEST` | 目标二进制缺失、无可执行权限、架构错配或文件损坏、`--check-config` 失败或超时（10 秒）、Windows 目标二进制不支持 `--win-service`，或 Windows 服务被禁用 / 未启 `failureflag=1` / 恢复动作包含非重启项 | 按返回错误提示修复二进制、配置或 Windows 服务恢复策略后重试；当前运行中的受控端未受影响 |
| `4009 CONFLICT` | 上一轮 `sys.reload` 仍处于待确认倒计时窗口期 | 先执行 `opsctl reload --confirm` 落定配置（或等待超时自动回滚结束）后再执行 `opsctl restart` |
| `4029 BUSY` | 存在活跃 `exec` 任务、文件传输或未提交直连 HTTP 分段上传（且未传 `force=true`），或已有重载/重启正在预检或排空 | 等待当前任务/上传完成，或传入 `opsctl restart --force` 强制中止后重启 |
| `5000 INTERNAL_ERROR` | 宿主机内存不足或无法创建预检线程 | 检查宿主机内存与线程配额后重试 |
