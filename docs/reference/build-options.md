# Build Options and Matrix Reference

English | [简体中文](build-options.zh-CN.md)

---

## 1. CMake Compile-Time Options (`cmake/options.cmake`)

### 1.1 Build Targets and Output Names

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `CMAKE_BUILD_TYPE` | String | `MinSizeRel` | Defaults to `MinSizeRel` when unspecified |
| `OPSLET_BUILD_AGENT` | Bool | `ON` | Build the managed node executable |
| `OPSLET_BUILD_CLI` | Bool | `ON` | Build the CLI control client executable |
| `OPSLET_AGENT_NAME` | String | `"opslet"` | Output binary name for the agent |
| `OPSLET_CLI_NAME` | String | `"opsctl"` | Output binary name for the CLI |
| `OPSLET_BUILD_TESTS` | Bool | `OFF` | Build C unit tests (run via `ctest`) |

### 1.2 Transport Adapter Switches

CMake enables all 5 transport adapters by default:

| Option | Default | Description |
| :--- | :---: | :--- |
| `OPSLET_ENABLE_HTTP_SERVER` | `ON` | Enable Direct HTTP server |
| `OPSLET_ENABLE_WS_SERVER` | `ON` | Enable Direct WebSocket server |
| `OPSLET_ENABLE_HTTP_CLIENT` | `ON` | Enable Reverse HTTP polling client |
| `OPSLET_ENABLE_WS_CLIENT` | `ON` | Enable Reverse WebSocket client |
| `OPSLET_ENABLE_MQTT` | `ON` | Enable agent MQTT 3.1.1 client (for agent binary trimming only; `opsctl` always includes MQTT client support) |
| `OPSLET_ENABLE_CORS` | `ON` | Enable CORS preflight and response headers for Direct HTTP server (dependent on `OPSLET_ENABLE_HTTP_SERVER`: forced to `0` at configure time when Direct HTTP server is disabled) |

### 1.3 Core Capabilities, Security, and Size Switches

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `OPSLET_ENABLE_EXEC` | Bool | `ON` | Enable command and script execution |
| `OPSLET_ENABLE_FILE_XFER` | Bool | `ON` | Enable streaming file transfer |
| `OPSLET_TLS_BACKEND` | String | `"NONE"` | TLS backend: `NONE`, `BUILTIN`, `MBEDTLS`, or `OPENSSL` |
| `OPSLET_ENABLE_MTLS` | Bool | `OFF` | Enable mutual TLS client certificate verification (requires `OPSLET_TLS_BACKEND=MBEDTLS` or `OPENSSL`) |
| `OPSLET_OPTIMIZE_SIZE` | Bool | `ON` | Enable size-optimization compiler and linker flags under `Release` / `MinSizeRel` |
| `OPSLET_HARDENING` | Bool | `ON` | Enable compiler and linker hardening flags (SSP / RELRO / PIE / FORTIFY / ASLR / DEP) |
| `OPSLET_LOG_MAX_LEVEL` | String | `"DEBUG"` | Compile-time log level cap: `OFF`, `ERROR`, `WARN`, `INFO`, `DEBUG` (case-insensitive); logs above the cap compile to zero code |

`OPSLET_TLS_BACKEND` values:
- `NONE`: Disables TLS.
- `BUILTIN`: Mongoose built-in lightweight TLS 1.3. Does not support CA verification or mTLS (`opslet --tls-server-ca` is rejected; `opslet --tls-client-ca` and `opsctl --tls-ca` are skipped with a `WARN` log); outbound TLS client links skip server certificate verification by default with a `WARN` log, do not send TLS SNI, and require a synced system clock along with valid, unexpired peer certificates supported by the built-in parser; local certificates support PEM chains and private keys support unencrypted `secp256r1` EC and RSA (1024–4096 bits) in SEC1 / PKCS#1 / PKCS#8 format (`secp256r1` EC recommended on constrained devices).
- `MBEDTLS`: Links system Mbed TLS (`>= 2.28`), supporting full certificate chain verification and mTLS; recommended for OpenWrt / Alpine static distributions.
- `OPENSSL`: Links system OpenSSL (`>= 3.0`, discovered via `find_package(OpenSSL)`), supporting full certificate chain verification and mTLS; recommended for general Linux / container environments.

### 1.4 CMake Configuration Validation Rules

The following invalid combinations trigger `FATAL_ERROR` at `cmake` configure time:

1. `OPSLET_TLS_BACKEND` is not one of `NONE`, `BUILTIN`, `MBEDTLS`, `OPENSSL` (case-insensitive).
2. `OPSLET_ENABLE_MTLS=ON` while `OPSLET_TLS_BACKEND` is neither `MBEDTLS` nor `OPENSSL`.
3. `OPSLET_TLS_BACKEND=MBEDTLS`, but system Mbed TLS is missing, version `< 2.28`, lacks SSL/X.509/PEM/PK/SNI compile flags, or a `-static` full static build resolves to shared libraries.
4. `OPSLET_TLS_BACKEND=OPENSSL`, but system OpenSSL is missing, version `< 3.0`, fails TLS/X.509/hostname-and-IP verification probes, or a `-static` full static build resolves to shared libraries.
5. `OPSLET_BUILD_AGENT=ON` with all 5 transport switches (`HTTP_SERVER`, `WS_SERVER`, `HTTP_CLIENT`, `WS_CLIENT`, `MQTT`) set to `OFF`.
6. `OPSLET_BUILD_AGENT=ON` with both `OPSLET_ENABLE_EXEC=OFF` and `OPSLET_ENABLE_FILE_XFER=OFF`.
7. `OPSLET_LOG_MAX_LEVEL` is not one of `OFF`, `ERROR`, `WARN`, `INFO`, `DEBUG` (case-insensitive).

---

## 2. Injected Third-Party Macros and Compiler Optimization Flags

### 2.1 Mongoose Macros (`OPSLET_MONGOOSE_DEFS`)

| Macro | Value | Description |
| :--- | :--- | :--- |
| `MG_TLS` | `MG_TLS_NONE` / `MG_TLS_BUILTIN` / `MG_TLS_MBED` / `MG_TLS_OPENSSL` | Mapped from `OPSLET_TLS_BACKEND` |
| `MG_ENABLE_SSI` | `0` | Disables SSI templates |
| `MG_ENABLE_LOG` | `0` | Disables Mongoose internal debug logging |
| `MG_ENABLE_CUSTOM_RANDOM` | `1` | Delegates randomness to `core`'s OS CSPRNG wrapper |
| `MG_IO_SIZE` | `8192` | Per-operation I/O buffer step size (8 KiB) |

### 2.2 Size Optimization and Hardening Flags (`cmake/compiler_flags.cmake`)

Active when `OPSLET_OPTIMIZE_SIZE=ON` and build type is `Release` or `MinSizeRel`:

- **GCC / Clang**: Compile flags `-Os -ffunction-sections -fdata-sections -flto -fno-unwind-tables -fno-asynchronous-unwind-tables`; link flags `-flto -Wl,--gc-sections -s` on Linux / MinGW (`-flto -Wl,-dead_strip -Wl,-x` on macOS); GCC automatically pairs with matching `gcc-ar` / `gcc-ranlib`.
- **MSVC**: Compile flags `/O1 /Gy /GL`; link flags `/OPT:REF /OPT:ICF /LTCG`.

Active when `OPSLET_HARDENING=ON` (enabled by default):

- **GCC / Clang**: Enables `-fstack-protector-strong` (if supported); on Linux/non-macOS UNIX enables `-Wl,-z,noexecstack`, plus `-Wl,-z,relro,-z,now` and PIE (`-fPIE` / `-pie`) for dynamic builds, and `-D_FORTIFY_SOURCE=2` for optimized builds; on MinGW enables `-Wl,--dynamicbase -Wl,--nxcompat` (plus `-Wl,--high-entropy-va` on 64-bit).
- **MSVC**: Enables `/GS`, `/DYNAMICBASE`, `/NXCOMPAT` (plus `/HIGHENTROPYVA` on 64-bit).

### 2.3 Log Trimming Macros (`config_defs.h`)

| Macro | Example Value | Description |
| :--- | :--- | :--- |
| `OPSLET_LOG_MAX_LEVEL_NAME` | `"DEBUG"` | Compile-time cap name displayed by `-V` / `--version` |
| `OPSLET_LOG_MAX_LEVEL` | `4` | Compile-time cap numeric level (`OFF=0`, `ERROR=1`, `WARN=2`, `INFO=3`, `DEBUG=4`) for `#if` checks in log macros |

Log macros expand levels above the cap into dead branches, preserving format-string and argument type checking (zero `-Wall`/`-Wformat` warnings) while allowing the compiler and `--gc-sections` to eliminate them completely. Override temporarily via `make CMAKE_ARGS="-DOPSLET_LOG_MAX_LEVEL=INFO"` or direct `cmake` arguments.

---

## 3. `Makefile` Build Matrix

The `Makefile` provides `make` / `make build` (and `make clean`), driven by four dimensions: **target platform `TARGET`**, **build profile `PROFILE`**, **security layer `TLS_BACKEND` / `MTLS`**, and **role switch `BUILD_CLI`**.

Build directories follow `$(BUILD_DIR)/$(TARGET)-$(PROFILE)-$(tls)` (where `$(tls)` is lowercase `TLS_BACKEND`, e.g., `build/native-full-none`, `build/linux-mipsle-edge-ws-builtin`; when `TOOLCHAIN=<path>` is explicitly passed, the target segment automatically uses the toolchain filename stem to avoid cache collisions with `native`). The `Makefile` validates `TARGET`, `PROFILE`, `TLS_BACKEND`, `MTLS`, and `BUILD_CLI` up front (`make clean` skips validation) and fails immediately on invalid values.

### 3.1 Dimension 1: Target Platform `TARGET`

| `TARGET` | Toolchain File | Description |
| :--- | :--- | :--- |
| `native` (default) | Host default compiler | Local dynamic / standard build |
| `linux-amd64` | `cmake/toolchains/linux-amd64-musl.cmake` | Linux x86_64 static musl |
| `linux-386` | `cmake/toolchains/linux-386-musl.cmake` | Linux x86 32-bit (i686) static musl |
| `linux-arm64` | `cmake/toolchains/linux-arm64-musl.cmake` | Linux ARM64 (aarch64) static musl |
| `linux-armv7` | `cmake/toolchains/linux-armv7-musl.cmake` | Linux ARMv7 hard-float (VFPv3-D16) static musl |
| `linux-mipsle` | `cmake/toolchains/linux-mipsle-musl.cmake` | Linux MIPS little-endian soft-float static musl |
| `linux-mips` | `cmake/toolchains/linux-mips-musl.cmake` | Linux MIPS big-endian soft-float static musl |
| `linux-riscv64` | `cmake/toolchains/linux-riscv64-musl.cmake` | Linux RISC-V 64-bit static musl |
| `windows-amd64` | `cmake/toolchains/windows-amd64-mingw.cmake` | Windows x86_64 static MinGW-w64 |
| `windows-386` | `cmake/toolchains/windows-386-mingw.cmake` | Windows x86 32-bit static MinGW-w64 |
| `windows-arm64` | `cmake/toolchains/windows-arm64-mingw.cmake` | Windows ARM64 static `llvm-mingw` (UCRT) |
| `darwin-arm64` | `cmake/toolchains/darwin-arm64.cmake` | macOS Apple Silicon (arm64, macOS 11+) |
| `darwin-amd64` | `cmake/toolchains/darwin-amd64.cmake` | macOS Intel (x86_64, macOS 11+) |

> Pass `TOOLCHAIN=<path>` to specify a custom toolchain file and override the `TARGET` mapping.

### 3.2 Dimension 2: Build Profile `PROFILE`

| `PROFILE` | `HTTP_SRV` | `WS_SRV` | `HTTP_CLI` | `WS_CLI` | `MQTT` | Default `BUILD_CLI` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `full` (default) | **ON** | **ON** | **ON** | **ON** | **ON** | ON |
| `direct` | **ON** | **ON** | OFF | OFF | OFF | ON |
| `edge-http` | OFF | OFF | **ON** | OFF | OFF | OFF |
| `edge-ws` | OFF | OFF | OFF | **ON** | OFF | OFF |
| `iot-mqtt` | OFF | OFF | OFF | OFF | **ON** | OFF |

> - `OPSLET_ENABLE_CORS` automatically follows `HTTP_SRV`. To disable CORS under `full`/`direct`, pass `CMAKE_ARGS="-DOPSLET_ENABLE_CORS=OFF"`.
> - Any `TARGET × PROFILE` combination accepts `BUILD_CLI=ON` or `BUILD_CLI=OFF` to override whether `opsctl` is built.

### 3.3 Dimension 3: Security Layer `TLS_BACKEND` and `MTLS`

| `Makefile` Variable | Mapped CMake Option | Allowed Values | Default | Description |
| :--- | :--- | :--- | :---: | :--- |
| `TLS_BACKEND` | `OPSLET_TLS_BACKEND` | `NONE` / `BUILTIN` / `MBEDTLS` / `OPENSSL` | `NONE` | Case-insensitive; all build profiles (including `full`) default to `NONE` |
| `MTLS` | `OPSLET_ENABLE_MTLS` | `OFF` / `ON` | `OFF` | May be `ON` only when `TLS_BACKEND` is `MBEDTLS` or `OPENSSL` |

---

## 4. Cross-Compilation Toolchain Parameters

| Toolchain File | Overridable Parameters | Default Probe Order and Link Behavior |
| :--- | :--- | :--- |
| `cmake/toolchains/linux-amd64-musl.cmake` | `CROSS_PREFIX` (CMake `-D` or env var) | Probes `x86_64-unknown-linux-musl-gcc` -> `x86_64-linux-musl-gcc` -> `musl-gcc`; injects `-static` |
| `cmake/toolchains/linux-386-musl.cmake` | `CROSS_PREFIX` (CMake `-D` or env var) | Probes `i686-unknown-linux-musl-` -> `i686-linux-musl-` -> `i586-*` -> `i386-linux-musl-`; injects `-static` |
| `cmake/toolchains/linux-arm64-musl.cmake` | `CROSS_PREFIX` (CMake `-D` or env var) | Probes `aarch64-unknown-linux-musl-` -> `aarch64-linux-musl-` -> `aarch64-openwrt-linux-musl-`; injects `-static` |
| `cmake/toolchains/linux-armv7-musl.cmake` | `CROSS_PREFIX` (CMake `-D` or env var), `ARMV7_ARCH_FLAGS` (CMake `-D`) | Probes `armv7-unknown-linux-musleabihf-` -> `armv7-linux-musleabihf-` -> `arm-*-musleabihf-`; defaults to `-march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard -static` |
| `cmake/toolchains/linux-mipsle-musl.cmake` | `CROSS_PREFIX` (CMake `-D` or env var), `MIPS_FLOAT_ABI` (CMake `-D` only) | Probes `mipsel-unknown-linux-muslsf-` -> `mipsel-linux-muslsf-` -> `mipsel-openwrt-linux-musl-` -> `mipsel-linux-musl-`; defaults to `-msoft-float -static` (automatically omits `-msoft-float` with a warning if a single-lib hard-float sysroot is detected) |
| `cmake/toolchains/linux-mips-musl.cmake` | `CROSS_PREFIX` (CMake `-D` or env var), `MIPS_FLOAT_ABI` (CMake `-D` only) | Probes `mips-unknown-linux-muslsf-` -> `mips-linux-muslsf-` -> `mips-openwrt-linux-musl-` -> `mips-linux-musl-`; defaults to `-msoft-float -static` (same hard-float sysroot guard as `mipsle`) |
| `cmake/toolchains/linux-riscv64-musl.cmake` | `CROSS_PREFIX` (CMake `-D` or env var) | Probes `riscv64-unknown-linux-musl-` -> `riscv64-linux-musl-` -> `riscv64-openwrt-linux-musl-`; injects `-static` |
| `cmake/toolchains/windows-amd64-mingw.cmake` | `CROSS_PREFIX` (CMake `-D` or env var) | Defaults to `x86_64-w64-mingw32-`, probing `gcc` / `gcc-win32` / `gcc-posix` and matching `gcc-ar`, `gcc-ranlib`, `strip`, `windres`; injects `-static` for zero external MinGW DLL dependencies |
| `cmake/toolchains/windows-386-mingw.cmake` | `CROSS_PREFIX` (CMake `-D` or env var) | Defaults to `i686-w64-mingw32-`, probing `gcc` / `gcc-win32` / `gcc-posix` and matching binutils; injects `-static` |
| `cmake/toolchains/windows-arm64-mingw.cmake` | `CROSS_PREFIX` (CMake `-D` or env var) | Defaults to `aarch64-w64-mingw32-`, probing `clang` (`llvm-mingw`) -> `gcc` and matching `llvm-ar` / `llvm-ranlib` / `llvm-strip` / `windres`; injects `-static` for zero non-system DLL dependencies |
| `cmake/toolchains/darwin-{arm64,amd64}.cmake` | `CMAKE_OSX_DEPLOYMENT_TARGET` (CMake `-D`, default `11.0`) | Sets `CMAKE_OSX_ARCHITECTURES` to `arm64` or `x86_64` on macOS hosts; pairs with static Mbed TLS prefix and system `libSystem` |
