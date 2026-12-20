# Module Overview

English | [简体中文](README.zh-CN.md)

- [`core` common library](./core.md): wire protocol codec, authentication and cryptographic primitives, configuration parser, SHA-256, and Platform Abstraction Layer (PAL)
- [`agent` managed node (`opslet`)](./agent.md): event loop, command execution, file transfer, and multi-transport architecture
- [`cli` control client (`opsctl`)](./cli.md): multi-protocol client, resumable file transfer, command subset, and simulated `shell` session

## Module Dependencies

```text
third_party/ (mongoose)
        │
        ▼
  core/ (opslet_deps + opslet_core)
   ├──▶ agent/ (opslet managed node)
   └──▶ cli/   (opsctl CLI control client)
```
