# Build & Profile Pruning Guide

English | [简体中文](build-and-profiles.zh-CN.md)

The C codebase of `opslet` (`core`, `agent`, `cli`) uses CMake with a top-level `Makefile` that lets you freely combine target platforms, protocol pruning, TLS/mTLS backends, and CLI build toggles. The Web Console and language SDKs live in standalone repositories and are built in their respective repos.

> For the complete list of CMake build options and validation rules, see [../reference/build-options.md](../reference/build-options.md).

---

## 1. `Makefile` Entry Point

The root `Makefile` provides `make` / `make build` (and `make clean`) with overridable variables for combining targets and feature switches. When building by `TARGET`, outputs go to `$(BUILD_DIR)/$(TARGET)-$(PROFILE)-$(tls)` (where `$(tls)` is the lowercase `TLS_BACKEND`; if `TOOLCHAIN` is set, the target segment becomes the toolchain filename without extension), so multi-architecture, multi-profile, and multi-TLS builds never overwrite one another in the same workspace.

### Overridable Variables

| Variable | Allowed values | Default | Description |
| :--- | :--- | :--- | :--- |
| `TARGET` | `native` / `linux-amd64` / `linux-386` / `linux-arm64` / `linux-armv7` / `linux-mipsle` / `linux-mips` / `linux-riscv64` / `windows-amd64` / `windows-386` / `windows-arm64` / `darwin-arm64` / `darwin-amd64` | `native` | Target platform and cross-compilation toolchain |
| `PROFILE` | `full` / `direct` / `edge-http` / `edge-ws` / `iot-mqtt` | `full` | Protocol pruning build profile (controls enabled transports and default `BUILD_CLI`) |
| `TLS_BACKEND` | `NONE` / `BUILTIN` / `MBEDTLS` / `OPENSSL` | `NONE` | TLS backend (case-insensitive) |
| `MTLS` | `OFF` / `ON` | `OFF` | Enable mutual TLS client certificate verification (requires `MBEDTLS` or `OPENSSL`) |
| `BUILD_CLI` | `ON` / `OFF` | Follows `PROFILE` (`ON` for `full`/`direct`, `OFF` for edge profiles) | Explicitly override whether to build the `opsctl` CLI client |
| `TOOLCHAIN` | Toolchain file path | Empty (resolved via `TARGET`) | Custom CMake toolchain file; takes precedence over built-in `TARGET` and uses the toolchain filename (without extension) in the build directory name to distinguish from `native` |
| `BUILD_DIR` | Directory path | `build` | Root build directory (actual output path is `$(BUILD_DIR)/$(TARGET)-$(PROFILE)-$(tls)`) |
| `BUILD_TYPE` | `Debug` / `Release` / `MinSizeRel` / `RelWithDebInfo` | `MinSizeRel` | CMake build type |
| `JOBS` | Positive integer | `nproc` / `sysctl -n hw.ncpu` (fallback `4`) | Parallel build jobs |
| `CMAKE_ARGS` | Extra flags string | Empty | Additional `-D...` flags passed through to `cmake` |

### Common Build Examples

```bash
# Default local build (native + full + TLS=NONE; builds both opslet and opsctl)
# Output dir: build/native-full-none/
make

# Local full-protocol + system OpenSSL + mTLS (requires libssl-dev / openssl-dev)
# Output dir: build/native-full-openssl/
make build TLS_BACKEND=OPENSSL MTLS=ON

# Linux x86_64 static musl build (full-protocol, no TLS)
# Output dir: build/linux-amd64-full-none/
make build TARGET=linux-amd64

# Linux arm64 static musl cross-build (full-protocol, no TLS)
# Output dir: build/linux-arm64-full-none/
make build TARGET=linux-arm64

# Linux mipsle static musl cross-build (agent only, CLI disabled)
# Output dir: build/linux-mipsle-full-none/
make build TARGET=linux-mipsle BUILD_CLI=OFF

# Windows x86_64 static MinGW-w64 cross-build (outputs both opslet.exe and opsctl.exe)
# Output dir: build/windows-amd64-full-none/
make build TARGET=windows-amd64

# Windows arm64 static llvm-mingw cross-build
# Output dir: build/windows-arm64-full-none/
make build TARGET=windows-arm64

# macOS Apple Silicon / Intel build (on macOS hosts)
# Output dir: build/darwin-arm64-full-none/
make build TARGET=darwin-arm64

# Remove all build directories
make clean
```

---

## 2. Built-in Protocol Pruning Profiles

`PROFILE` controls which transports are compiled in and whether `opsctl` is built by default (overridable via `BUILD_CLI=ON/OFF`). When the direct HTTP server is disabled, `OPSLET_ENABLE_CORS` is automatically disabled as well:

| `PROFILE` | Default artifacts | Enabled transports | Target scenario |
| :--- | :--- | :--- | :--- |
| `full` (default) | `opslet` + `opsctl` | All transports (`http_srv`/`ws_srv`/`http_cli`/`ws_cli`/`mqtt`) | General-purpose deployment and troubleshooting (multi-transport coexistence in one process) |
| `direct` | `opslet` + `opsctl` | Direct `http_srv` + `ws_srv` (with CORS) | Lightweight LAN/local Direct Connection + Web Console |
| `edge-http` | `opslet` only | Reverse HTTP (`http_cli`) | Strict firewalls allowing only short-lived outbound HTTP (must pass `--console http(s)://...`) |
| `edge-ws` | `opslet` only | Reverse WS (`ws_cli`) | Edge nodes behind NAT maintaining a persistent outbound connection (must pass `--console ws(s)://...`) |
| `iot-mqtt` | `opslet` only | `mqtt` | IoT / low-bandwidth routers connecting through an MQTT Broker (must pass `--mqtt ...`) |

Examples combining platform, build profile, TLS backend, and feature pruning:

```bash
# Lightweight MIPS reverse-WS agent + Mongoose built-in lightweight TLS 1.3
make build TARGET=linux-mipsle PROFILE=edge-ws TLS_BACKEND=BUILTIN

# Keep command execution only (disable file transfer for a smaller binary)
make build PROFILE=edge-ws CMAKE_ARGS="-DOPSLET_ENABLE_FILE_XFER=OFF"

# Windows static lightweight direct build + built-in TLS 1.3
make build TARGET=windows-amd64 PROFILE=direct TLS_BACKEND=BUILTIN

# Custom cross-compiler prefix + Linux x86_64 static reverse-WS agent
CROSS_PREFIX=x86_64-linux-musl- make build TARGET=linux-amd64 PROFILE=edge-ws TLS_BACKEND=BUILTIN
```

---

## 3. Direct CMake & Static Cross-Compilation

When built-in profiles do not cover your exact combination, pass `-DOPSLET_*` flags directly to `cmake` (by default CMake enables all transports, sets `OPSLET_TLS_BACKEND=NONE`, and sets `OPSLET_ENABLE_MTLS=OFF`; see [../reference/build-options.md](../reference/build-options.md) for all flags and validation rules):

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

Cross-compilation uses the repository's built-in toolchain files (Linux and Windows targets link statically with `-static` by default; macOS targets link statically against Mbed TLS and dynamically against system `libSystem`):

- `cmake/toolchains/linux-{amd64,386,arm64,armv7,mipsle,mips,riscv64}-musl.cmake` (`TARGET=linux-<arch>`): Static Linux musl binaries across 7 architectures; override the compiler prefix with `CROSS_PREFIX` (`linux-armv7` defaults to `-march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard` via `ARMV7_ARCH_FLAGS`; `linux-mipsle` and `linux-mips` default to `-msoft-float` via `MIPS_FLOAT_ABI`).
- `cmake/toolchains/windows-{amd64,386,arm64}-mingw.cmake` (`TARGET=windows-<arch>`): Cross-compiles single-file Windows `opslet.exe` and `opsctl.exe` on Linux (depends only on Windows system DLLs; `amd64`/`386` target MinGW-w64 GCC, `arm64` targets `llvm-mingw` UCRT Clang; override prefix with `CROSS_PREFIX`).
- `cmake/toolchains/darwin-{arm64,amd64}.cmake` (`TARGET=darwin-<arch>`): Builds Apple Silicon or Intel macOS binaries on macOS hosts (defaults to `CMAKE_OSX_DEPLOYMENT_TARGET=11.0`).

> Note: The Windows CLI client `opsctl.exe` supports all subcommands (including `shell` against Linux/POSIX agents). The Windows agent uses `cmd.exe` by default and supports `exec` and file transfer, but does not support `opsctl shell`.

### 3.1 System TLS Backends (OpenSSL / Mbed TLS), OpenWrt & GitHub Release Archives

This repository does not vendor third-party cryptographic library sources. Both `OPENSSL` (`>= 3.0`) and `MBEDTLS` (`>= 2.28`, compatible with `2.x` and `3.x`) detect development libraries (headers and libraries) installed on the host or target sysroot during CMake configure, failing immediately if missing or incompatible:

```bash
# General Linux / container environments: system OpenSSL + mTLS (requires libssl-dev / openssl-dev)
make build TLS_BACKEND=OPENSSL MTLS=ON

# Full build with system Mbed TLS + mTLS (requires libmbedtls-dev / mbedtls-dev)
make build TLS_BACKEND=MBEDTLS MTLS=ON
```

- **OpenWrt packaging**: Use the OpenWrt Buildroot CMake toolchain to link dynamically against firmware-provided libraries. For standard firmware, `-DOPSLET_TLS_BACKEND=MBEDTLS` (`DEPENDS:=+libmbedtls`) is recommended to reuse OpenWrt's lightweight `libmbedtls`; for ultra-small flash devices, use `NONE` (optionally paired with `PROFILE=edge-ws` / `iot-mqtt`); firmware that already ships OpenSSL can use `OPENSSL` (`DEPENDS:=+libopenssl`).
- **Standalone distribution & GitHub Release archive layout**: When using `-static` or the built-in static cross toolchains with `MBEDTLS` or `OPENSSL`, static archives (`.a`) must be present in the target sysroot / `CMAKE_PREFIX_PATH` / `OPENSSL_ROOT_DIR`; CMake configure explicitly checks and rejects shared libraries (`.so`/`.dylib`/`.dll`/`.dll.a`). GitHub Releases publish 12 per-platform archives `opslet-<version>-<os>-<arch>.tar.gz` (Linux `amd64` / `386` / `arm64` / `armv7` / `mipsle` / `mips` / `riscv64`, macOS `darwin-arm64` / `darwin-amd64`) and `.zip` (Windows `amd64` / `386` / `arm64`), extracting flatly to 4 full-protocol standalone binaries plus license notices (Linux musl is fully static; Windows and macOS depend only on OS system libraries while statically linking Mbed TLS):
  - `opsctl` (`opsctl.exe` on Windows): Full-featured standalone `MBEDTLS` + `MTLS=ON` build; adapts automatically to plaintext and encrypted endpoints based on URL scheme and works with all 3 `opslet` variants.
  - `opslet-<os>-<arch>-tls-none` (`.exe`): Full-protocol without TLS; smallest footprint, suited for private LANs, tunnels, or reverse proxies terminating TLS.
  - `opslet-<os>-<arch>-tls-builtin` (`.exe`): Full-protocol with built-in lightweight TLS 1.3 and zero external dependencies; **encryption only—no CA certificate chain verification or mTLS; supports `secp256r1` EC and RSA keys in SEC1 / PKCS#1 / PKCS#8 (`secp256r1` EC recommended on constrained devices)**.
  - `opslet-<os>-<arch>-tls-mbedtls` (`.exe`): Full-protocol with full Mbed TLS + mTLS; recommended for public/production networks (see `THIRD_PARTY_NOTICES.md` for license details).

### 3.2 Running C Unit Tests

```bash
cmake -S . -B build/tests -DOPSLET_BUILD_TESTS=ON
cmake --build build/tests -j
ctest --test-dir build/tests --output-on-failure
```
