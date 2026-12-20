# Third-Party Notices

This repository (`opslet`) includes or links against the following third-party open-source components:

## Vendored Dependencies

### Mongoose (v7.16)

- **Path**: `third_party/mongoose/`
- **Copyright**: Copyright (c) 2004-2013 Sergey Lyubka; Copyright (c) 2013-2024 Cesanta Software Limited
- **License**: `GPL-2.0-only` (dual-licensed under GPL-2.0-only or commercial license)
- **Project**: https://github.com/cesanta/mongoose

Because `opslet` and `opsctl` compile and link Mongoose statically, this repository and its distributed binaries are licensed under `GPL-2.0-only` (see `LICENSE`).

## Optional TLS Backends (External / Release Binaries)

### Mbed TLS (Optional `OPSLET_TLS_BACKEND=MBEDTLS`)

- **Copyright**: The Mbed TLS Contributors
- **License**: Dual-licensed under `Apache-2.0 OR GPL-2.0-or-later`
- **Project**: https://github.com/Mbed-TLS/mbedtls

Prebuilt GitHub Release archives (`opsctl` and `opslet-<os>-<arch>-tls-mbedtls`) statically link Mbed TLS under the `GPL-2.0-or-later` side of its dual license for compatibility with `GPL-2.0-only`.

### OpenSSL (Optional `OPSLET_TLS_BACKEND=OPENSSL`)

- **License**: `Apache-2.0` (OpenSSL 3.x) / Dual OpenSSL and SSLeay License (OpenSSL 1.1.1)
- **Project**: https://www.openssl.org/

`opslet` supports compiling against a system-installed OpenSSL for local/private deployments. Prebuilt GitHub Release archives do **not** bundle OpenSSL. If you redistribute binaries linked with OpenSSL, you are responsible for ensuring license compliance with `GPL-2.0-only` (or obtaining a commercial Mongoose license).
