# 编译构建与裁剪指南

[English](build-and-profiles.md) | 简体中文

`opslet` 的 C 代码（`core`、`agent`、`cli`）基于 CMake 构建，并在根目录提供 `Makefile`，可通过参数自由组合目标平台、协议裁剪、TLS/mTLS 与控制端开关；Web 控制台与各语言 SDK 位于独立仓库，需在各自仓库中构建。

> 完整的 CMake 编译选项与校验规则，请查阅 [../reference/build-options.zh-CN.md](../reference/build-options.zh-CN.md)。

---

## 1. `Makefile` 构建入口

根目录 `Makefile` 提供 `make` / `make build`（以及 `make clean`）入口，可通过变量自由组合构建目标与功能开关；按 `TARGET` 构建时输出目录为 `$(BUILD_DIR)/$(TARGET)-$(PROFILE)-$(tls)`（其中 `$(tls)` 为 `TLS_BACKEND` 的小写形式；若指定 `TOOLCHAIN`，目标段改为工具链文件名去后缀），同一工作区下交叉构建多架构、多协议与多 TLS 变体互不覆盖。

### 可覆盖变量

| 变量 | 可选值 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `TARGET` | `native` / `linux-amd64` / `linux-386` / `linux-arm64` / `linux-armv7` / `linux-mipsle` / `linux-mips` / `linux-riscv64` / `windows-amd64` / `windows-386` / `windows-arm64` / `darwin-arm64` / `darwin-amd64` | `native` | 目标平台与交叉工具链 |
| `PROFILE` | `full` / `direct` / `edge-http` / `edge-ws` / `iot-mqtt` | `full` | 协议裁剪 Profile（控制启用的传输协议与默认 `BUILD_CLI`） |
| `TLS_BACKEND` | `NONE` / `BUILTIN` / `MBEDTLS` / `OPENSSL` | `NONE` | TLS 后端（大小写不敏感） |
| `MTLS` | `OFF` / `ON` | `OFF` | 是否启用双向 TLS 客户端证书校验（开启时须配合 `MBEDTLS` 或 `OPENSSL`） |
| `BUILD_CLI` | `ON` / `OFF` | 随 `PROFILE`（`full`/`direct` 为 `ON`，边缘受控端为 `OFF`） | 显式覆盖是否同时编译命令行控制端 `opsctl` |
| `TOOLCHAIN` | 工具链文件路径 | 空（按 `TARGET` 解析） | 指定自定义 CMake 工具链文件，优先级高于内置 `TARGET`；输出目录自动使用工具链文件名（去后缀）以区分 `native` |
| `BUILD_DIR` | 目录路径 | `build` | 构建输出根目录（实际输出目录为 `$(BUILD_DIR)/$(TARGET)-$(PROFILE)-$(tls)`） |
| `BUILD_TYPE` | `Debug` / `Release` / `MinSizeRel` / `RelWithDebInfo` | `MinSizeRel` | CMake 构建类型 |
| `JOBS` | 正整数 | `nproc` / `sysctl -n hw.ncpu`（回退 `4`） | 并行编译线程数 |
| `CMAKE_ARGS` | 额外参数串 | 空 | 追加传递给 `cmake` 的额外 `-D...` 参数 |

### 常用构建示例

```bash
# 本地默认构建（native + full + TLS=NONE，同时编译 opslet 与 opsctl）
# 产物目录：build/native-full-none/
make

# 本地全协议 + 系统 OpenSSL + mTLS（需安装 libssl-dev / openssl-dev）
# 产物目录：build/native-full-openssl/
make build TLS_BACKEND=OPENSSL MTLS=ON

# Linux x86_64 静态 musl 构建（全协议无 TLS）
# 产物目录：build/linux-amd64-full-none/
make build TARGET=linux-amd64

# Linux arm64 静态 musl 交叉构建（全协议无 TLS）
# 产物目录：build/linux-arm64-full-none/
make build TARGET=linux-arm64

# Linux mipsle 静态 musl 交叉构建（仅编受控端，关闭 CLI）
# 产物目录：build/linux-mipsle-full-none/
make build TARGET=linux-mipsle BUILD_CLI=OFF

# Windows x86_64 静态 MinGW-w64 交叉构建（同时产出 opslet.exe 与 opsctl.exe）
# 产物目录：build/windows-amd64-full-none/
make build TARGET=windows-amd64

# Windows arm64 静态 llvm-mingw 交叉构建
# 产物目录：build/windows-arm64-full-none/
make build TARGET=windows-arm64

# macOS Apple Silicon / Intel 构建（在 macOS 宿主机运行）
# 产物目录：build/darwin-arm64-full-none/
make build TARGET=darwin-arm64

# 清理全部构建目录
make clean
```

---

## 2. 内置协议裁剪 Profile 选型

`PROFILE` 控制启用的传输协议与默认是否编译 `opsctl`（均可通过 `BUILD_CLI=ON/OFF` 覆写）；关闭正向 HTTP 服务端时，`OPSLET_ENABLE_CORS` 会自动失效：

| `PROFILE` | 默认产物 | 启用的传输协议 | 适用场景 |
| :--- | :--- | :--- | :--- |
| `full`（默认） | `opslet` + `opsctl` | 全部传输（`http_srv`/`ws_srv`/`http_cli`/`ws_cli`/`mqtt`） | 全协议通用部署与排障（支持单进程多传输共存） |
| `direct` | `opslet` + `opsctl` | 正向 `http_srv` + `ws_srv`（含 CORS） | 内网或本地轻量直连 + Web 控制台 |
| `edge-http` | 仅 `opslet` | 反向 HTTP（`http_cli`） | 严格防火墙、仅允许短连接 HTTP 出站（启动必传 `--console http(s)://...`） |
| `edge-ws` | 仅 `opslet` | 反向 WS（`ws_cli`） | NAT 后边缘节点长连接主动回连控制台（启动必传 `--console ws(s)://...`） |
| `iot-mqtt` | 仅 `opslet` | `mqtt` | IoT / 低带宽路由接入 MQTT Broker（启动必传 `--mqtt ...`） |

组合平台、Profile、TLS 后端与功能裁剪的示例：

```bash
# 轻量 MIPS 反向 WS 受控端 + Mongoose 内置轻量 TLS 1.3
make build TARGET=linux-mipsle PROFILE=edge-ws TLS_BACKEND=BUILTIN

# 仅保留命令执行能力（关闭文件传输以进一步减小体积）
make build PROFILE=edge-ws CMAKE_ARGS="-DOPSLET_ENABLE_FILE_XFER=OFF"

# Windows 静态轻量直连 + 内置 TLS 1.3
make build TARGET=windows-amd64 PROFILE=direct TLS_BACKEND=BUILTIN

# 自定义交叉前缀 + Linux x86_64 静态反向 WS 受控端
CROSS_PREFIX=x86_64-linux-musl- make build TARGET=linux-amd64 PROFILE=edge-ws TLS_BACKEND=BUILTIN
```

---

## 3. 直接使用 CMake 与静态交叉编译

当内置 Profile 无法满足组合需求时，可直接通过 `cmake` 传递 `-DOPSLET_*` 开关（CMake 默认启用全部传输、`OPSLET_TLS_BACKEND=NONE`、`OPSLET_ENABLE_MTLS=OFF`；完整开关与校验规则见 [../reference/build-options.zh-CN.md](../reference/build-options.zh-CN.md)）：

```bash
cmake -S . -B build/custom \
  -DCMAKE_BUILD_TYPE=MinSizeRel \
  -DOPSLET_ENABLE_HTTP_SERVER=ON \
  -DOPSLET_ENABLE_WS_SERVER=ON \
  -DOPSLET_ENABLE_HTTP_CLIENT=OFF \
  -DOPSLET_ENABLE_WS_CLIENT=ON \
  -DOPSLET_ENABLE_MQTT=OFF \
  -DOPSLET_TLS_BACKEND=BUILTIN
cmake --build build/custom -j
```

交叉编译使用仓库内置的工具链文件（Linux 与 Windows 目标默认静态链接 `-static`；macOS 目标静态链接 Mbed TLS、动态链接系统 `libSystem`）：

- `cmake/toolchains/linux-{amd64,386,arm64,armv7,mipsle,mips,riscv64}-musl.cmake`（对应 `TARGET=linux-<arch>`）：覆盖 7 个 Linux 静态 musl 架构；可通过 `CROSS_PREFIX` 覆盖前缀（`linux-armv7` 默认通过 `ARMV7_ARCH_FLAGS` 指定 `-march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard`；`linux-mipsle` 与 `linux-mips` 默认通过 `MIPS_FLOAT_ABI` 启用 `-msoft-float`）。
- `cmake/toolchains/windows-{amd64,386,arm64}-mingw.cmake`（对应 `TARGET=windows-<arch>`）：用于 Linux 下交叉编译 Windows 单文件 `opslet.exe` 与 `opsctl.exe`（仅依赖 Windows 系统 DLL；`amd64`/`386` 适配 MinGW-w64 GCC，`arm64` 适配 `llvm-mingw` UCRT Clang；可通过 `CROSS_PREFIX` 覆盖前缀）。
- `cmake/toolchains/darwin-{arm64,amd64}.cmake`（对应 `TARGET=darwin-<arch>`）：用于在 macOS 宿主机分别构建 Apple Silicon 与 Intel 二进制（默认 `CMAKE_OSX_DEPLOYMENT_TARGET=11.0`）。

> 说明：Windows 控制端 `opsctl.exe` 支持所有子命令（含使用 `shell` 连接 Linux/POSIX 受控端）；Windows 受控端默认使用 `cmd.exe` 执行命令，支持 `exec` 与文件传输，暂不支持 `opsctl shell` 模式。

### 3.1 系统 TLS 后端（OpenSSL / Mbed TLS）、OpenWrt 与 GitHub Release 发行包

本仓库不内置第三方加密库源码；`OPENSSL`（要求 `>= 3.0`）与 `MBEDTLS`（要求 `>= 2.28`，兼容 `2.x` 与 `3.x`）后端均在配置阶段检测系统或目标 sysroot 已安装的开发库（头文件与库文件），缺失或不兼容时报错退出：

```bash
# 通用 Linux / 容器环境：使用系统 OpenSSL + mTLS（需安装 libssl-dev / openssl-dev）
make build TLS_BACKEND=OPENSSL MTLS=ON

# 使用系统 Mbed TLS + mTLS 构建全功能版（需安装 libmbedtls-dev / mbedtls-dev）
make build TLS_BACKEND=MBEDTLS MTLS=ON
```

- **OpenWrt 打包**：使用 OpenWrt Buildroot 自带 CMake 工具链动态链接固件预装库；常规固件推荐 `-DOPSLET_TLS_BACKEND=MBEDTLS`（`DEPENDS:=+libmbedtls`，复用 OpenWrt 自带的轻量 `libmbedtls`），超小 Flash 设备可用 `NONE`（或配合 `PROFILE=edge-ws` / `iot-mqtt` 裁剪单协议），已装 OpenSSL 的固件可选 `OPENSSL`（`DEPENDS:=+libopenssl`）。
- **独立分发与 GitHub Release 包结构**：当使用 `-static` 或内置静态交叉工具链时，若启用 `MBEDTLS` 或 `OPENSSL`，必须在目标 sysroot / `CMAKE_PREFIX_PATH` / `OPENSSL_ROOT_DIR` 中提供对应的静态归档（`.a`），构建配置阶段会检查并拦截动态库（`.so`/`.dylib`/`.dll`/`.dll.a`）。GitHub Release 按平台发布 12 份归档：`opslet-<version>-<os>-<arch>.tar.gz`（Linux `amd64` / `386` / `arm64` / `armv7` / `mipsle` / `mips` / `riscv64`、macOS `darwin-arm64` / `darwin-amd64`）与 `.zip`（Windows `amd64` / `386` / `arm64`），解压后顶层目录包含以下 4 个全协议独立可执行文件与许可声明（Linux musl 为全静态，Windows 与 macOS 仅依赖系统基础库并静态链接 Mbed TLS）：
  - `opsctl`（Windows 为 `opsctl.exe`）：全功能独立版（静态链接 `MBEDTLS` + `MTLS=ON`），按 URL 协议自动适配明文与加密连接，兼容全部 3 个版本的 `opslet`。
  - `opslet-<os>-<arch>-tls-none`（`.exe`）：全协议无 TLS，体积最小，适合内网/隧道或前置反代终结 TLS。
  - `opslet-<os>-<arch>-tls-builtin`（`.exe`）：全协议内置轻量 TLS 1.3，零外部依赖；**仅加密，无 CA 证书链校验与 mTLS；支持 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 与 RSA 私钥（受限设备优先推荐 `secp256r1` EC）**。
  - `opslet-<os>-<arch>-tls-mbedtls`（`.exe`）：全协议完整 Mbed TLS + mTLS，生产公网推荐（许可说明见 `THIRD_PARTY_NOTICES.md`）。

### 3.2 运行 C 单元测试

```bash
cmake -S . -B build/tests -DOPSLET_BUILD_TESTS=ON
cmake --build build/tests -j
ctest --test-dir build/tests --output-on-failure
```
