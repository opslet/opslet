# SDK 概览

[English](README.md) | 简体中文

`opslet` 提供 Python 与 Node.js 两套异步控制端 SDK，统一封装线协议编解码、正向直连客户端（`DirectClient`）、反向控制台（`ConsoleHub`）、Web 服务端适配器及 MQTT 桥接器（`MqttBridge`）。

## 独立仓库与文档入口

- **Python SDK（`opslet-sdk`）**：独立仓库 `https://github.com/opslet/sdk-python`（详细文档见该仓库 `docs/python.zh-CN.md`），支持正向直连、反向 `ConsoleHub`、ASGI 适配器与 MQTT 桥接。
- **Node.js SDK（`@opslet/sdk`）**：独立仓库 `https://github.com/opslet/sdk-js`（详细文档见该仓库 `docs/nodejs.zh-CN.md`），支持正向直连、反向 `ConsoleHub`、`node:http` 适配器与 MQTT 桥接。

## 核心抽象与接入方式选型

两套 SDK 支持与 `opslet` 相同的三种接入方式（同一受控端进程可通过 `--listen`、`--console`、`--mqtt` 同时接入多个控制端）：

| 接入方式 | 使用核心类 | 受控端启用参数 | 连接方向 |
| :--- | :--- | :--- | :--- |
| 正向直连 | `DirectClient` | `--listen http(s)://` 或 `ws(s)://` | 控制端 -> `opslet` |
| 反向连接控制台 | `ConsoleHub` + HTTP/WS 适配器 | `--console http(s)://` 或 `ws(s)://` | `opslet` -> 控制台 |
| MQTT 接入 | `ConsoleHub` + `MqttBridge`（支持多实例并发） | `--mqtt <url>` | 控制端与 `opslet` 均连接 MQTT Broker |

- **控制面与数据面统一**：无论正向、反向还是 MQTT 链路，上层业务调用均为一致的 `info` / `ping` / `rpc` / `exec_log`（`execLog`） / `exec` / `spawn` / 文件收发接口；最小示例脚本分别位于 `sdk-python` 和 `sdk-js` 仓库的 `examples/` 目录。
- **通用 RPC 调用**：如需调用其他控制面操作，两套 SDK 均支持通过 `rpc(op, data)` 直接发起请求。

## Python 与 Node.js SDK 对比

| 维度 | Python (`opslet-sdk`) | Node.js (`@opslet/sdk`) |
| :--- | :--- | :--- |
| 仓库地址 | `opslet/sdk-python` | `opslet/sdk-js` |
| 运行时要求 | Python >= 3.10 | Node.js >= 20.0.0（仅 ESM） |
| 核心依赖 | `httpx>=0.27.0`, `websockets>=12.0` | `ws^8.18.0`（HTTP 使用内置 `node:http` / `node:https`） |
| MQTT 可选依赖 | `paho-mqtt>=2.0.0`（`opslet-sdk[mqtt]`） | `mqtt>=5.0.0`（可选 `peerDependencies`） |
| 服务端适配器 | `create_asgi_app(hub)`（ASGI 3.0 / FastAPI / Starlette / uvicorn） | `attachToServer(httpServer, hub)`（`node:http` / Express / Fastify） |
| 命名与超时单位 | `snake_case`；客户端/Hub 超时为**秒**（`float`），`exec`/`put_file`/`get_file` 的 `timeout_ms` 为毫秒 | `camelCase`（部分选项兼容 `snake_case`）；所有超时统一为**毫秒**（`number`） |
| 资源清理 | `DirectClient` / `ConsoleHub` / `MqttBridge` 均支持 `async with`；ASGI `lifespan.shutdown` 自动关闭 `hub` | 支持显式 `close()` / `stop()` / `detach()` 以及 `Symbol.asyncDispose`（`await using`） |
| 错误对象字段 | `OpsletError.name` 为错误码名称（如 `"TIMEOUT"`） | `OpsletError.name` 固定为 `"OpsletError"`，错误码名称在 `OpsletError.errorName` |
| 等待节点超时/关闭异常 | `wait_for_node` 超时抛 `OpsletError(ErrorCode.TIMEOUT)`；`hub.close()` 抛 `OpsletError(ErrorCode.INTERNAL_ERROR)` | `waitForNode` 超时抛 `OpsletError(ErrorCode.TIMEOUT)`；`hub.close()` 抛 `OpsletError(ErrorCode.INTERNAL_ERROR)` |

## 相关参考文档

- 协议帧与控制信封规范：[../reference/protocol.zh-CN.md](../reference/protocol.zh-CN.md)
- HTTP / WebSocket / MQTT 接口契约与错误码：[../reference/api.zh-CN.md](../reference/api.zh-CN.md)
