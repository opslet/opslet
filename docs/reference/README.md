# Reference Manual

English | [简体中文](README.zh-CN.md)

- [Wire Protocol Specification](./protocol.md): JSON control envelope format, 16-byte big-endian binary stream frames, sliding-window ACK flow control, and C codec return codes
- [API, Channels, and Error Codes Reference](./api.md): full control-plane operations (`sys.*` / `exec.*` / `file.*`), Direct and Reverse HTTP/WebSocket endpoints, MQTT Topics, and error code tables
- [CLI and Configuration Reference](./cli-and-config.md): CLI options, config file keys, environment variables, subcommands, and exit codes for `opslet` and `opsctl`
- [Build Options and Matrix Reference](./build-options.md): CMake compile-time options (`cmake/options.cmake`), validation rules, Mongoose macros, and `Makefile` build combinations
