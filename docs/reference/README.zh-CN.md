# 参考手册

[English](README.md) | 简体中文

- [线协议规范](./protocol.zh-CN.md)：JSON 控制信封格式、16 字节大端二进制流帧、滑动窗口 ACK 流控与 C 编解码返回码
- [接口与 Topic 规范](./api.zh-CN.md)：全量控制面操作（`sys.*` / `exec.*` / `file.*`）、正向与反向 HTTP/WebSocket 端点、MQTT Topic 与错误码表
- [CLI 参数与配置参考](./cli-and-config.zh-CN.md)：受控端 `opslet` 与控制端 `opsctl` 命令行选项、配置文件键、环境变量、子命令与退出码
- [编译选项与构建矩阵](./build-options.zh-CN.md)：CMake 编译开关（`cmake/options.cmake`）、校验规则、Mongoose 宏与 `Makefile` 构建组合
