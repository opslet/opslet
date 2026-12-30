# 编译期裁剪开关与构建矩阵参考

[English](build-options.md) | 简体中文

---

## 1. CMake 编译期开关（`cmake/options.cmake`）

### 1.1 构建目标与输出名称

| 选项 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `CMAKE_BUILD_TYPE` | String | `MinSizeRel` | 未指定时自动设为 `MinSizeRel` |
| `OPSLET_BUILD_AGENT` | Bool | `ON` | 是否编译受控端可执行文件 |
| `OPSLET_BUILD_CLI` | Bool | `ON` | 是否编译命令行控制端可执行文件 |
| `OPSLET_AGENT_NAME` | String | `"opslet"` | 受控端输出二进制名称 |
| `OPSLET_CLI_NAME` | String | `"opsctl"` | CLI 输出二进制名称 |
| `OPSLET_BUILD_TESTS` | Bool | `OFF` | 是否编译 C 单元测试（配合 `ctest` 运行） |

### 1.2 传输适配器开关

CMake 默认启用全部 5 类传输适配器：

| 选项 | 默认值 | 说明 |
| :--- | :---: | :--- |
| `OPSLET_ENABLE_HTTP_SERVER` | `ON` | 启用正向 HTTP 服务端 |
| `OPSLET_ENABLE_WS_SERVER` | `ON` | 启用正向 WebSocket 服务端 |
| `OPSLET_ENABLE_HTTP_CLIENT` | `ON` | 启用反向 HTTP 轮询客户端 |
| `OPSLET_ENABLE_WS_CLIENT` | `ON` | 启用反向 WebSocket 客户端 |
| `OPSLET_ENABLE_MQTT` | `ON` | 启用受控端 MQTT 3.1.1 客户端，仅用于受控端固件裁剪；`opsctl` 始终内置 MQTT 客户端能力 |
| `OPSLET_ENABLE_CORS` | `ON` | 为正向 HTTP 服务端启用 CORS 预检与响应头（从属于 `OPSLET_ENABLE_HTTP_SERVER`：关闭正向 HTTP 服务端时在配置期自动失效为 `0`） |

### 1.3 核心能力、安全与体积开关

| 选项 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `OPSLET_ENABLE_EXEC` | Bool | `ON` | 启用命令与脚本执行功能 |
| `OPSLET_ENABLE_FILE_XFER` | Bool | `ON` | 启用流式文件传输功能 |
| `OPSLET_TLS_BACKEND` | String | `"NONE"` | TLS 后端，可选 `NONE`、`BUILTIN`、`MBEDTLS`、`OPENSSL` |
| `OPSLET_ENABLE_MTLS` | Bool | `OFF` | 启用双向 TLS 客户端证书校验（要求 `OPSLET_TLS_BACKEND=MBEDTLS` 或 `OPENSSL`） |
| `OPSLET_OPTIMIZE_SIZE` | Bool | `ON` | 在 `Release` / `MinSizeRel` 下启用体积优化编译与链接参数 |
| `OPSLET_HARDENING` | Bool | `ON` | 启用编译器与链接器安全加固参数（SSP / RELRO / PIE / FORTIFY / ASLR / DEP） |
| `OPSLET_LOG_MAX_LEVEL` | String | `"DEBUG"` | 编译期日志级别上限，可选 `OFF`、`ERROR`、`WARN`、`INFO`、`DEBUG`（大小写不敏感）；高于上限的日志在编译期裁剪为零代码 |

`OPSLET_TLS_BACKEND` 各取值说明：
- `NONE`：关闭 TLS。
- `BUILTIN`：Mongoose 内置轻量 TLS 1.3；不支持 CA 校验与 mTLS（`opslet --tls-server-ca` 直接拒绝，`opslet --tls-client-ca` 与 `opsctl --tls-ca` 跳过加载并打印 `WARN` 日志忽略），出站 TLS 客户端默认跳过证书校验并打印 `WARN` 日志、不发送 TLS SNI，且要求本机系统时钟准确、对端证书未过期并受内置解析器支持；本地支持 PEM 证书链与未加密的 SEC1 / PKCS#1 / PKCS#8 格式的 `secp256r1` EC 及 RSA（1024–4096 位）私钥（受限设备优先推荐 `secp256r1` EC）。
- `MBEDTLS`：链接系统 Mbed TLS（`>= 2.28`），支持完整证书链校验与 mTLS，推荐用于 OpenWrt / Alpine 静态分发。
- `OPENSSL`：链接系统 OpenSSL（`>= 3.0`，通过 `find_package(OpenSSL)` 探测），支持完整证书链校验与 mTLS，推荐用于通用 Linux / 容器环境。

### 1.4 CMake 配置校验规则

以下非法组合会在 `cmake` 配置阶段触发 `FATAL_ERROR`：

1. `OPSLET_TLS_BACKEND` 不是 `NONE`、`BUILTIN`、`MBEDTLS`、`OPENSSL`（大小写不敏感）。
2. `OPSLET_ENABLE_MTLS=ON` 且 `OPSLET_TLS_BACKEND` 不是 `MBEDTLS` 或 `OPENSSL`。
3. `OPSLET_TLS_BACKEND=MBEDTLS` 时，未找到系统 Mbed TLS、版本 `< 2.28` 或缺少 SSL/X.509/PEM/PK/SNI 编译开关；或 `-static` 全静态构建匹配到动态共享库。
4. `OPSLET_TLS_BACKEND=OPENSSL` 时，未找到系统 OpenSSL、版本 `< 3.0` 或未通过 TLS/X.509/主机名与 IP 校验探针；或 `-static` 全静态构建匹配到动态共享库。
5. `OPSLET_BUILD_AGENT=ON` 且 5 个传输开关（`HTTP_SERVER`、`WS_SERVER`、`HTTP_CLIENT`、`WS_CLIENT`、`MQTT`）全部为 `OFF`。
6. `OPSLET_BUILD_AGENT=ON` 且 `OPSLET_ENABLE_EXEC=OFF` 且 `OPSLET_ENABLE_FILE_XFER=OFF`。
7. `OPSLET_LOG_MAX_LEVEL` 不是 `OFF`、`ERROR`、`WARN`、`INFO`、`DEBUG`（大小写不敏感）。

---

## 2. 注入的第三方宏与编译优化标志

### 2.1 Mongoose 宏（`OPSLET_MONGOOSE_DEFS`）

| 宏定义 | 值 | 说明 |
| :--- | :--- | :--- |
| `MG_TLS` | `MG_TLS_NONE` / `MG_TLS_BUILTIN` / `MG_TLS_MBED` / `MG_TLS_OPENSSL` | 由 `OPSLET_TLS_BACKEND` 映射 |
| `MG_ENABLE_SSI` | `0` | 禁用 SSI 模板 |
| `MG_ENABLE_LOG` | `0` | 关闭 Mongoose 内部调试日志 |
| `MG_ENABLE_CUSTOM_RANDOM` | `1` | 委托 `core` 的 OS CSPRNG 封装提供随机数 |
| `MG_IO_SIZE` | `8192` | 单次 I/O 缓冲步进（8 KiB） |

### 2.2 体积优化与安全加固标志（`cmake/compiler_flags.cmake`）

当 `OPSLET_OPTIMIZE_SIZE=ON` 且构建类型为 `Release` 或 `MinSizeRel` 时生效：

- **GCC / Clang**：编译期 `-Os -ffunction-sections -fdata-sections -flto -fno-unwind-tables -fno-asynchronous-unwind-tables`；链接期 Linux / MinGW 使用 `-flto -Wl,--gc-sections -s`（macOS 使用 `-flto -Wl,-dead_strip -Wl,-x`）；GCC 自动匹配对应的 `gcc-ar` / `gcc-ranlib`。
- **MSVC**：编译期 `/O1 /Gy /GL`；链接期 `/OPT:REF /OPT:ICF /LTCG`。

当 `OPSLET_HARDENING=ON`（默认开启）时生效：

- **GCC / Clang**：启用 `-fstack-protector-strong`（若编译器支持）；Linux/非 macOS UNIX 启用 `-Wl,-z,noexecstack`，动态链接时另启用 `-Wl,-z,relro,-z,now` 与 PIE（`-fPIE` / `-pie`），并在优化构建下启用 `-D_FORTIFY_SOURCE=2`；MinGW 启用 `-Wl,--dynamicbase -Wl,--nxcompat`（64 位另加 `-Wl,--high-entropy-va`）。
- **MSVC**：启用 `/GS`、`/DYNAMICBASE`、`/NXCOMPAT`（64 位另加 `/HIGHENTROPYVA`）。

### 2.3 日志裁剪宏（`config_defs.h`）

| 宏定义 | 示例值 | 说明 |
| :--- | :--- | :--- |
| `OPSLET_LOG_MAX_LEVEL_NAME` | `"DEBUG"` | 编译期上限的名称，供 `-V` / `--version` 输出 |
| `OPSLET_LOG_MAX_LEVEL` | `4` | 编译期上限数值（`OFF=0`、`ERROR=1`、`WARN=2`、`INFO=3`、`DEBUG=4`），供日志宏 `#if` 判断 |

日志宏对超出上限的级别展开为死分支，保留格式串与实参的类型检查（零 `-Wall`/`-Wformat` 告警），并在链接时由编译器与 `--gc-sections` 移除。需要临时覆盖时可通过 `make CMAKE_ARGS="-DOPSLET_LOG_MAX_LEVEL=INFO"` 或直接向 `cmake` 传参。

---

## 3. `Makefile` 构建矩阵

`Makefile` 提供 `make` / `make build`（以及 `make clean`）入口，由 **目标平台 `TARGET`**、**协议裁剪 `PROFILE`**、**安全层 `TLS_BACKEND` / `MTLS`** 与 **角色开关 `BUILD_CLI`** 四个维度组合驱动。

输出目录统一为 `$(BUILD_DIR)/$(TARGET)-$(PROFILE)-$(tls)`（`$(tls)` 为 `TLS_BACKEND` 的小写值，如 `build/native-full-none`、`build/linux-mipsle-edge-ws-builtin`；显式传入 `TOOLCHAIN=<path>` 时，目标段自动改为工具链文件名去后缀以避免与 `native` 缓存冲突）。构建时会在 `Makefile` 入口校验 `TARGET`、`PROFILE`、`TLS_BACKEND`、`MTLS` 与 `BUILD_CLI` 合法性（`make clean` 跳过校验），非法值立即报错退出。

### 3.1 维度一：目标平台 `TARGET`

| `TARGET` | 工具链文件 | 说明 |
| :--- | :--- | :--- |
| `native`（默认） | 宿主机默认编译器 | 本地动态/常规构建 |
| `linux-amd64` | `cmake/toolchains/linux-amd64-musl.cmake` | Linux x86_64 静态 musl |
| `linux-386` | `cmake/toolchains/linux-386-musl.cmake` | Linux x86 32 位（i686）静态 musl |
| `linux-arm64` | `cmake/toolchains/linux-arm64-musl.cmake` | Linux ARM64（aarch64）静态 musl |
| `linux-armv7` | `cmake/toolchains/linux-armv7-musl.cmake` | Linux ARMv7 硬浮点（VFPv3-D16）静态 musl |
| `linux-mipsle` | `cmake/toolchains/linux-mipsle-musl.cmake` | Linux MIPS 小端软浮点静态 musl |
| `linux-mips` | `cmake/toolchains/linux-mips-musl.cmake` | Linux MIPS 大端软浮点静态 musl |
| `linux-riscv64` | `cmake/toolchains/linux-riscv64-musl.cmake` | Linux RISC-V 64 位静态 musl |
| `windows-amd64` | `cmake/toolchains/windows-amd64-mingw.cmake` | Windows x86_64 静态 MinGW-w64 |
| `windows-386` | `cmake/toolchains/windows-386-mingw.cmake` | Windows x86 32 位静态 MinGW-w64 |
| `windows-arm64` | `cmake/toolchains/windows-arm64-mingw.cmake` | Windows ARM64 静态 `llvm-mingw`（UCRT） |
| `darwin-arm64` | `cmake/toolchains/darwin-arm64.cmake` | macOS Apple Silicon（arm64，macOS 11+） |
| `darwin-amd64` | `cmake/toolchains/darwin-amd64.cmake` | macOS Intel（x86_64，macOS 11+） |

> 可通过 `TOOLCHAIN=<path>` 显式指定自定义工具链文件并覆盖 `TARGET` 映射。

### 3.2 维度二：协议裁剪 `PROFILE`

| `PROFILE` | `HTTP_SRV` | `WS_SRV` | `HTTP_CLI` | `WS_CLI` | `MQTT` | 默认 `BUILD_CLI` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `full`（默认） | **ON** | **ON** | **ON** | **ON** | **ON** | ON |
| `direct` | **ON** | **ON** | OFF | OFF | OFF | ON |
| `edge-http` | OFF | OFF | **ON** | OFF | OFF | OFF |
| `edge-ws` | OFF | OFF | OFF | **ON** | OFF | OFF |
| `iot-mqtt` | OFF | OFF | OFF | OFF | **ON** | OFF |

> - `OPSLET_ENABLE_CORS` 随 `HTTP_SRV` 自动开启或失效，如需在 `full`/`direct` 下关闭可通过 `CMAKE_ARGS="-DOPSLET_ENABLE_CORS=OFF"` 覆盖。
> - 任意 `TARGET × PROFILE` 组合均可传 `BUILD_CLI=ON` 或 `BUILD_CLI=OFF` 覆盖是否编译 `opsctl`。

### 3.3 维度三：安全层 `TLS_BACKEND` 与 `MTLS`

| `Makefile` 变量 | 映射 CMake 选项 | 可选值 | 默认值 | 说明 |
| :--- | :--- | :--- | :---: | :--- |
| `TLS_BACKEND` | `OPSLET_TLS_BACKEND` | `NONE` / `BUILTIN` / `MBEDTLS` / `OPENSSL` | `NONE` | 大小写不敏感；所有 `PROFILE`（含 `full`）统一默认 `NONE` |
| `MTLS` | `OPSLET_ENABLE_MTLS` | `OFF` / `ON` | `OFF` | 仅当 `TLS_BACKEND` 为 `MBEDTLS` 或 `OPENSSL` 时允许设为 `ON` |

---

## 4. 交叉编译工具链参数

| 工具链文件 | 可覆盖参数 | 默认探测顺序与链接行为 |
| :--- | :--- | :--- |
| `cmake/toolchains/linux-amd64-musl.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量） | 自动探测 `x86_64-unknown-linux-musl-gcc` -> `x86_64-linux-musl-gcc` -> `musl-gcc`；自动注入 `-static` |
| `cmake/toolchains/linux-386-musl.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量） | 自动探测 `i686-unknown-linux-musl-` -> `i686-linux-musl-` -> `i586-*` -> `i386-linux-musl-`；注入 `-static` |
| `cmake/toolchains/linux-arm64-musl.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量） | 自动探测 `aarch64-unknown-linux-musl-` -> `aarch64-linux-musl-` -> `aarch64-openwrt-linux-musl-`；注入 `-static` |
| `cmake/toolchains/linux-armv7-musl.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量）、`ARMV7_ARCH_FLAGS`（CMake `-D`） | 自动探测 `armv7-unknown-linux-musleabihf-` -> `armv7-linux-musleabihf-` -> `arm-*-musleabihf-`；默认 `-march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard -static` |
| `cmake/toolchains/linux-mipsle-musl.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量）、`MIPS_FLOAT_ABI`（仅 CMake `-D`） | 自动探测 `mipsel-unknown-linux-muslsf-` -> `mipsel-linux-muslsf-` -> `mipsel-openwrt-linux-musl-` -> `mipsel-linux-musl-`；默认 `-msoft-float -static`（若检测到单库硬浮点 sysroot 则自动省略 `-msoft-float` 并警告） |
| `cmake/toolchains/linux-mips-musl.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量）、`MIPS_FLOAT_ABI`（仅 CMake `-D`） | 自动探测 `mips-unknown-linux-muslsf-` -> `mips-linux-muslsf-` -> `mips-openwrt-linux-musl-` -> `mips-linux-musl-`；默认 `-msoft-float -static`（含同款硬浮点 sysroot 守卫） |
| `cmake/toolchains/linux-riscv64-musl.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量） | 自动探测 `riscv64-unknown-linux-musl-` -> `riscv64-linux-musl-` -> `riscv64-openwrt-linux-musl-`；注入 `-static` |
| `cmake/toolchains/windows-amd64-mingw.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量） | 默认 `x86_64-w64-mingw32-`，自动探测 `gcc` / `gcc-win32` / `gcc-posix` 及对应 `gcc-ar`、`gcc-ranlib`、`strip`、`windres`；注入 `-static` 实现零 MinGW 外部 DLL 依赖 |
| `cmake/toolchains/windows-386-mingw.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量） | 默认 `i686-w64-mingw32-`，自动探测 `gcc` / `gcc-win32` / `gcc-posix` 及对应工具；注入 `-static` |
| `cmake/toolchains/windows-arm64-mingw.cmake` | `CROSS_PREFIX`（CMake `-D` 或环境变量） | 默认 `aarch64-w64-mingw32-`，自动探测 `clang`（`llvm-mingw`）-> `gcc` 及对应 `llvm-ar` / `llvm-ranlib` / `llvm-strip` / `windres`；注入 `-static` 实现零非系统 DLL 依赖 |
| `cmake/toolchains/darwin-{arm64,amd64}.cmake` | `CMAKE_OSX_DEPLOYMENT_TARGET`（CMake `-D`，默认 `11.0`） | 在 macOS 宿主机设定 `CMAKE_OSX_ARCHITECTURES` 为 `arm64` 或 `x86_64`；配合静态 Mbed TLS 前缀与系统 `libSystem` |
