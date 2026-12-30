---
name: opslet
description: Deploy, operate, and clean up released opslet agents and opsctl CLI across Linux, OpenWrt, macOS, and Windows.
---

# opslet Operations

Use official GitHub Releases assets only to deploy, operate, and clean up `opslet` and `opsctl`; do not build from source unless explicitly requested. Fetch the authoritative documentation listed below before running commands rather than guessing installer flags or CLI options.

## Guardrails

- **Confirm destructive actions**: Ask the user before uninstalling or purging (`--uninstall`, `--purge`), overwriting config (`--force-config`), terminating tasks (`opsctl kill`), or forcing restarts (`opsctl restart --force`).
- **Never self-restart via `opsctl exec`**: Running `systemctl restart`, `/etc/init.d/opslet restart`, or `Restart-Service` inside `opsctl exec` kills the child process tree mid-command. Use `opsctl reload --confirm-timeout 60` (verify with the new settings, then run `opsctl reload --confirm`) for config/TLS changes, and `opsctl restart` after replacing the binary on disk.
- **Encryption & public broker boundaries**: `--encrypt` must match strictly on both agent and controller. Only use the public test broker (`broker.emqx.io`) for quick evaluation with a random `--mqtt-prefix` and `--encrypt`—never for production or sensitive data.
- **Programmatic `opsctl` usage**: Pass `-j` / `--json` when parsing output (silences logs; exit codes: `0` success, `255` CLI/control-plane error, other = remote process exit code).

## Authoritative Documentation

- **Latest release & release notes**: `https://api.github.com/repos/opslet/opslet/releases/latest`
- **Exact flags for an installed binary**: Prefer running `opslet --help` or `opsctl --help` locally first.
- **Task-specific docs** (base URL `https://raw.githubusercontent.com/opslet/opslet/main/`; replace `main` with a release tag such as `v0.5.0` when targeting a pinned version):
  - Release assets & binary selection, one-click install, config updates, service management, and uninstall/cleanup (Linux / OpenWrt / macOS / Windows): `docs/guides/installation.md`
  - 30-second cross-NAT MQTT demo & Web Console prefill link: `README.md`
  - Manual archive download & `opsctl` quick start: `docs/guides/quick-start.md`
  - Direct, Reverse Console, MQTT, and multi-transport setups: `docs/guides/deployment-modes.md`
  - Remote binary upgrades & encryption migration: `docs/guides/upgrade.md`
  - TLS / mTLS & `root_dir` isolation: `docs/guides/security.md`
  - Windows agent behavior & `exec` vs. `shell`: `docs/guides/windows.md`
  - Troubleshooting: `docs/guides/troubleshooting.md`
  - All `opsctl` subcommands (`ping`/`info`/`exec`/`put`/`get`/`status`/`log`/`kill`/`reload`/`restart`/`shell`), `--json` output, and full `opslet`/`opsctl` CLI flags, env vars, and config keys: `docs/reference/cli-and-config.md`
