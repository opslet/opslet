# 模块说明

[English](README.md) | 简体中文

- [core 公共库](./core.zh-CN.md)：线协议编解码、鉴权与加密基础、配置解析、SHA-256 及跨平台抽象层（PAL）
- [agent 受控端（`opslet`）](./agent.zh-CN.md)：事件循环、命令执行、文件传输与多传输接入架构
- [cli 控制端（`opsctl`）](./cli.zh-CN.md)：多协议客户端、文件断点续传、命令子集与模拟 `shell` 会话

## 模块依赖关系

```text
third_party/ (mongoose)
        │
        ▼
  core/ (opslet_deps + opslet_core)
   ├──▶ agent/ (opslet 受控端)
   └──▶ cli/   (opsctl 命令行控制端)
```
