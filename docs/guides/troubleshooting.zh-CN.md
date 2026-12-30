# 常见问题与排障

[English](troubleshooting.md) | 简体中文

## 1. 调试日志被静默，看不到报错详情

- **现象**：加上 `-j` / `--json` 后终端看不到 `WARN` / `DEBUG` 过程日志。
- **原因**：`--json` 模式会强制关闭运行期日志（等效 `--log-level off`），仅在 `stderr` 输出单行 JSON 错误对象。
- **处理**：排障时临时去掉 `--json`，并加上 `--log-level debug`（例如 `opsctl --log-level debug ping`）。

## 2. HTTP 返回 `401` 鉴权失败

- **常见原因**：
  1. 控制端与受控端 `--token` 不一致。
  2. 两端系统时间偏差超过 `±300s`。HTTP 链路在 `401` 时会附带 `X-Opslet-Server-Ts` 供客户端自动校偏重试一次；若在 WebSocket / MQTT 握手或禁用自动校偏的环境中时间差过大，会直接失败。
- **处理**：核对两端 Token，并在节点上同步 NTP 时间。

## 3. `BUILTIN` TLS 后端启动或连接报错

- **私钥被拒绝**：`BUILTIN` 仅支持未加密的 SEC1（`EC PRIVATE KEY`）、PKCS#1（`RSA PRIVATE KEY`）或 PKCS#8（`PRIVATE KEY`）格式的 `secp256r1` EC 与 RSA（1024–4096 位）私钥，不支持其他曲线（如 `secp384r1` / `Ed25519`）或加密私钥；如需其他密钥算法请改用 `OPENSSL` 或 `MBEDTLS` 版本。
- **传入 `--tls-server-ca` 报错，或 `--tls-client-ca` / `opsctl --tls-ca` 打印 `WARN` 被忽略**：`BUILTIN` 不支持 CA 证书链校验与 mTLS（`--tls-server-ca` 会在启动时直接拒绝；出站 `--tls-client-ca` / `opsctl --tls-ca` 会跳过加载并打印 `WARN` 日志，默认跳过服务端证书校验）；如需校验服务端或客户端证书，请改用 `OPENSSL` 或 `MBEDTLS` 版本。
- **出站 TLS 握手失败（证书解析失败、超时或命中默认虚拟主机）**：`BUILTIN` 出站连接不发送 TLS SNI，且要求本机系统时钟准确以校验对端证书有效期，同时仅支持未过期且算法受内置解析器支持的对端证书（如 RSA / ECDSA P-256 + SHA-256 / SHA-384；不支持 Ed25519、SHA-512 或已过期证书）。如需 SNI、应对时钟未同步环境或兼容更多证书类型，请改用 `OPENSSL` 或 `MBEDTLS` 版本。

## 4. MQTT 建连后无法控制节点或直接断开

- **Broker ACL 拒绝订阅（`SUBACK 0x80`）**：`opsctl` 与 Web 控制台每次运行都会生成随机 `<ctrl_id>`，Broker ACL 必须放行 `<prefix>/<node_id>/c/+/...` 的 `+` 单层通配符，不能把 `ctrl_id` 写死。
- **`--mqtt-prefix` 校验失败或收不到响应**：`--mqtt-prefix` 必须与受控端完全一致，且不能包含 `+`、`#`、`//` 或以 `/` 开头/结尾；控制端还必须传入正确的 `-n` / `--node-id`。

## 5. 文件或命令报错 `4003 FORBIDDEN`

- **常见原因**：受控端启用了 `--root-dir`，目标路径、`-C/--cwd` 或路径中的符号链接指向了根目录之外。
- **处理**：检查传入路径与符号链接真实目标是否位于 `--root-dir` 之内；Windows 下确认路径未被解析到根目录以外的盘符或目录。

## 6. `opsctl shell` 提示不支持

- **现象**：连接节点时报错 `shell mode is not supported on Windows agents; use 'opsctl exec' instead`。
- **原因**：`opsctl shell` 仅支持 Linux/POSIX 受控端。
- **处理**：针对 Windows 受控端统一改用 `opsctl exec` 执行命令或脚本。

## 7. Windows 服务启动失败或启动后立即退出

- **现象**：`Start-Service -Name opslet` 报服务特定错误码（如 `1` 或 `2`），或服务启动后短时间内退出。
- **处理**：
  1. 查看 Windows `Application` 事件日志中来源为 `opslet` 的错误记录：
     ```powershell
     Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'opslet' } -MaxEvents 20
     ```
  2. 离线校验配置文件与 TLS 凭据：
     ```powershell
     & "$env:ProgramFiles\opslet\opslet.exe" --check-config -c "$env:ProgramData\opslet\opslet.conf"
     ```
  3. 如需查看完整实时日志，先停止服务，再去掉 `--win-service` 在前台直接运行 `opslet.exe -c "$env:ProgramData\opslet\opslet.conf"`。
