# User Guides

English | [简体中文](README.zh-CN.md)

- [One-Click Installation](./installation.md): Automated installation, service supervision (`systemd` / `procd` / Windows Service), upgrades, uninstallation, and release assets
- [Remote Upgrade Guide](./upgrade.md): Why self-upgrade is intentionally not built in, and standard cross-platform remote upgrade workflows (`reload` + `restart`)
- [Quick Start](./quick-start.md): Downloading binaries, starting the agent, and operating nodes with `opsctl` and the Web Console
- [Build & Profiles](./build-and-profiles.md): Local builds, static cross-compilation, protocol pruning, and release archive layout
- [Deployment & Communication Modes](./deployment-modes.md): Direct Connection, Reverse Console Connection, MQTT Connection, multi-transport coexistence, service supervision, and reverse proxy setup
- [Security & Hardening](./security.md): Token authentication, TLS/mTLS certificates, directory isolation, and command execution security
- [Windows Platform Guide](./windows.md): `opsctl exec` vs. `shell`, and behavioral differences on Windows agents
- [Troubleshooting](./troubleshooting.md): Silenced logs, `401` auth failures, TLS backend issues, MQTT ACLs, and path restrictions
