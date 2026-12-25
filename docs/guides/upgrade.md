# Remote Upgrade Guide & Why Self-Upgrade Is Not Built In

English | [简体中文](upgrade.zh-CN.md)

This guide explains why `opslet` intentionally omits a built-in self-upgrade downloader/updater, and documents the standard, safe, cross-platform workflow for upgrading both agent binaries and configuration across Linux (`systemd`), OpenWrt (`procd`), macOS, Docker, and Windows.

---

## 1. Why `opslet` Does Not Include Built-In Self-Upgrade

Instead of adding a monolithic `sys.upgrade` protocol (download URL, archive extraction, staging state files, cross-process binary rollback), `opslet` intentionally composes small, orthogonal primitives (`file.put`, `--check-config`, `sys.restart`, and `sys.reload`). Five core constraints drive this decision:

1. **Minimal C11 footprint and `tls-none` builds**: `opslet` targets constrained routers (MIPS / ARMv7) and minimal containers. The `tls-none` build intentionally carries no HTTPS client; embedding HTTP/HTTPS release downloaders, redirect handling, archive unpacking, and signature/checksum logic into the agent would bloat binary size and complexity.
2. **Air-gapped networks and SSRF attack surface**: Managed nodes frequently run in isolated private networks without outbound access to public release servers. Allowing control-plane commands to fetch arbitrary remote URLs from the agent would also expand the SSRF and supply-chain attack surface.
3. **Preserving `root_dir` sandboxing and least privilege**: A built-in self-updater would need to bypass `root_dir` file isolation to overwrite the agent executable directory. Many hardened deployments deliberately run `opslet` under a non-root or restricted service account with read-only access to the binary directory; keeping binary replacement external respects that security boundary.
4. **Honest failure boundaries vs. fragile disk rollback state**: Configuration reload (`sys.reload`) runs inside a healthy process, so a 60-second in-memory auto-rollback is 100% reliable. By contrast, a broken binary that crashes before entering the event loop cannot roll itself back regardless of on-disk state files. Preventing bad restarts up front via mandatory preflight checks (`--check-config`) is simpler and far more reliable.
5. **Small composable primitives solve the real pain point**: The historical pain point of remote upgrades was **in-band process-tree suicide**—running `systemctl restart`, `service opslet restart`, or `Restart-Service` inside `opsctl exec` gets the restart command killed when the old `opslet` shuts down its child process tree (`systemd` cgroup / POSIX process group / Windows Job Object). Adding a single minimal `sys.restart` primitive eliminates host-specific detach workarounds across every platform without turning the agent into a package manager.

---

## 2. Choosing the Right Primitive: `reload` vs. `restart`

| Change Type | Recommended Command | Process Behavior | Safety Net |
| :--- | :--- | :--- | :--- |
| Config / TLS PEM / `encrypt` / `token` / upstream URL changes | `opsctl reload` + `opsctl reload --confirm` | In-process re-init (**PID unchanged**) | Full config + TLS dry-run preflight, plus **60s auto-rollback** to previous in-memory config & TLS PEMs |
| Binary version upgrade / full process restart | Replace binary on disk + `opsctl restart` | POSIX `execv` (**PID unchanged**); Windows Service SCM restart (`win_service`); Windows foreground respawn (`win_spawn`) | Mandatory async shell-free `--check-config` preflight (plus Windows `--win-service` & SCM recovery policy check) before draining |

> **Golden rule for combined upgrades** (e.g. upgrading to a new binary **and** enabling `encrypt = true` or rotating `token`): **always split into two steps**. First replace the binary and run `opsctl restart` with the existing working config; once the new version is verified online, update `opslet.conf` and use `opsctl reload` + `opsctl reload --confirm` to retain the 60-second auto-rollback safety net.

---

## 3. Standard Remote Binary Upgrade Workflow

Before starting:
- Run `opsctl -H <host> -t <token> info` to confirm target `os`, `arch`, and current `version`.
- Verify the target binary matches the node's OS, architecture, and TLS variant (`none` / `builtin` / `mbedtls` / `openssl`).
- Ensure your deployment account has write permission to the binary directory (if `root_dir` restricts `opsctl put` to a sandbox directory, upload into `root_dir` first and move it via `opsctl exec` if permitted, or use an out-of-band host deployment tool).

### 3.1 Linux (`systemd`), OpenWrt (`procd`), and macOS

POSIX allows replacing the file path of a running executable without stopping the process first (the running process continues on the old inode until `execv`).

**Option A: In-place file replacement**

```sh
# 1. Upload the new binary beside the running executable
opsctl -H <host> -t <token> put ./opslet-new /usr/local/bin/opslet.new --mode 0755

# 2. Optional quick sanity check on the new binary
opsctl -H <host> -t <token> exec '/usr/local/bin/opslet.new --version'

# 3. Back up and atomically swap into place (old agent stays healthy throughout)
opsctl -H <host> -t <token> exec 'mv /usr/local/bin/opslet /usr/local/bin/opslet.old && mv /usr/local/bin/opslet.new /usr/local/bin/opslet'

# 4. Trigger preflighted in-place restart (POSIX execv; PID stays unchanged)
opsctl -H <host> -t <token> restart

# 5. Wait a few seconds, verify the new version, then clean up backup
opsctl -H <host> -t <token> info
opsctl -H <host> -t <token> exec 'rm -f /usr/local/bin/opslet.old'
```

**Option B: Symlink-switch deployment**

When `opslet` is started through a symlink (for example, `/usr/local/bin/opslet -> /opt/opslet/v0.4.0/opslet`), the agent validates and caches the logical symlink path at startup. You can switch versions atomically without moving running files:

```sh
opsctl -H <host> -t <token> put ./opslet-v0.5.0 /opt/opslet/v0.5.0/opslet --mode 0755
opsctl -H <host> -t <token> exec 'ln -sfn /opt/opslet/v0.5.0/opslet /usr/local/bin/opslet'
opsctl -H <host> -t <token> restart
opsctl -H <host> -t <token> info
```

### 3.2 Windows Native Service (`--win-service`)

Windows locks a running `.exe` against overwriting or deletion, **but allows renaming a running `.exe` within the same NTFS volume**. Combined with `sys.restart` and the SCM recovery policy configured by `install.ps1` (`sc.exe failure` + `failureflag = 1`), upgrades run cleanly with zero external helper scripts or temporary scheduled tasks:

```sh
# 1. Upload the new binary into the SAME directory (same volume) as opslet.exe
opsctl -H <host> -t <token> put ./opslet-new.exe "C:\Program Files\opslet\opslet.exe.new"

# 2. Rename the running opslet.exe to .old and move the new binary into place
opsctl -H <host> -t <token> exec --shell powershell.exe \
  "Rename-Item 'C:\Program Files\opslet\opslet.exe' 'opslet.exe.old'; Move-Item 'C:\Program Files\opslet\opslet.exe.new' 'C:\Program Files\opslet\opslet.exe'"

# 3. Trigger preflighted restart:
#    - Runs opslet.exe --check-config with original startup args
#    - Verifies opslet.exe --help includes --win-service
#    - Read-only checks SCM: service not disabled, failureflag=1, all failure actions are restart
#    - Drains active links and exits with code 75 (no opslet Error written to Application Event Log)
#    - SCM restarts the service automatically (~5s by default) with the new opslet.exe
opsctl -H <host> -t <token> restart

# 4. Wait ~6-8 seconds, verify the new version, then remove the unlocked .old backup
opsctl -H <host> -t <token> info
opsctl -H <host> -t <token> exec --shell powershell.exe \
  "Remove-Item 'C:\Program Files\opslet\opslet.exe.old' -Force"
```

> **Note**: Windows SCM records a standard service recovery entry in the Windows `System` Event Log when restarting on non-zero exit, while `opslet` writes no error event to the `Application` Event Log. If you registered the Windows Service manually (outside `install.ps1`), ensure `sc.exe failure <name> reset= 86400 actions= restart/5000/restart/15000/restart/60000` and `sc.exe failureflag <name> 1` are configured—otherwise `sys.restart` fails closed with `4000 BAD_REQUEST` to prevent lockouts.

### 3.3 Windows Foreground Mode (Double-Click / Manual Terminal)

If `opslet.exe` was started directly in the foreground without `--win-service`, the same in-volume rename + `opsctl restart` workflow applies: `sys.restart` returns `"mode": "win_spawn"`, drains and releases listening ports, launches a new console window via `CreateProcessW`, and exits the old window. The new instance retries listener binding for up to 5 seconds to absorb Windows `SO_EXCLUSIVEADDRUSE` close transients.

> For unattended background deployments on Windows, always use `--win-service` rather than wrapping foreground `opslet.exe` in a third-party process supervisor (external supervisors that monitor process exit may spawn a duplicate instance alongside `win_spawn`).

### 3.4 Docker / Containers

In container deployments, upgrading the container image or rebuilding with the updated bind-mounted binary is usually preferred. If the container mounts the binary writable and you replace it in place, `opsctl restart` performs POSIX `execv` keeping PID 1 alive so the container does not exit.

---

## 4. Two-Step Workflow: Binary Upgrade + Enabling Payload Encryption

When upgrading existing plaintext nodes to a newer release **and** enabling `encrypt = true` (or rotating `token` / TLS certificates):

1. **Step 1 — Upgrade binary only (keep plaintext config)**
   - Follow Section 3 to replace the binary and run `opsctl restart`.
   - Confirm `opsctl info` reports the new version across your canary node (then remaining nodes).
2. **Step 2 — Enable encryption with 60s rollback safety net**
   - Update `opslet.conf` to add `encrypt = true` (or change `token` / TLS paths).
   - Trigger in-process reload with rollback timer:
     ```sh
     opsctl -H <host> -t <token> reload --confirm-timeout 60
     ```
   - Verify connectivity using the new client flags, then confirm to cancel rollback:
     ```sh
     opsctl -H <host> -t <token> --encrypt info
     opsctl -H <host> -t <token> --encrypt reload --confirm
     ```
   - If anything is misconfigured and you cannot reconnect within 60 seconds, the agent automatically reverts in-memory to the previous plaintext configuration so the node never becomes unreachable.

---

## 5. One-Time Migration from Legacy Versions (Pre-`sys.restart`)

Nodes running an older release that does not yet implement `sys.restart` (or Windows nodes still hosted on the legacy Scheduled Task) require a one-time transition:

- **Preferred (out-of-band / local host)**: Re-run the latest `install.sh` or `install.ps1` directly on the host (see [One-Click Installation](./installation.md)). On Windows, `install.ps1` automatically stops and removes the legacy root Scheduled Task and registers the native Windows Service.
- **If migrating remotely via legacy `opsctl exec`**: Never run synchronous stop-and-start commands (`systemctl stop && start`, `service opslet restart`, `Restart-Service`, or `install.ps1` directly) inside `opsctl exec`, as shutting down the old agent kills the child process tree mid-upgrade. Replace the binary first and schedule a detached restart outside the agent's process group/cgroup/Job Object (`systemd-run --on-active=2` on systemd, `setsid` with redirected stdio on OpenWrt, or a one-shot external Scheduled Task on Windows). Once upgraded to a release with `sys.restart` and `sys.reload`, detached workarounds are no longer needed.

---

## 6. Preflight Guards & Error Code Reference

`sys.restart` performs asynchronous preflight checks before acknowledging and draining, so active heartbeats (MQTT / WebSocket) stay healthy during validation:

| Error Code | Common Causes | Resolution |
| :---: | :--- | :--- |
| `4000 BAD_REQUEST` | Target binary missing, not executable, wrong CPU architecture/corrupted, `--check-config` failed or timed out (10s), Windows binary missing `--win-service`, or Windows Service disabled / missing `failureflag=1` / non-restart failure action | Inspect the returned error message, restore or fix the binary/config (or Windows SCM recovery policy), and retry—the running agent was not disturbed |
| `4009 CONFLICT` | A previous `sys.reload` is still awaiting `sys.reload.confirm` | Run `opsctl reload --confirm` (or wait for auto-rollback to complete) before calling `opsctl restart` |
| `4029 BUSY` | Active `exec` tasks, file transfers, or uncommitted direct-HTTP segmented uploads exist (with `force=false`), or another reload/restart is already probing/draining | Wait for active work to finish, or pass `opsctl restart --force` to interrupt active workloads |
| `5000 INTERNAL_ERROR` | Local resource exhaustion (out of memory or probe thread creation failure) | Check host memory/ulimits and retry |
