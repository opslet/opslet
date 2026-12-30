# Troubleshooting

English | [简体中文](troubleshooting.zh-CN.md)

## 1. Debug Logs Are Silenced and Error Details Are Missing

- **Symptom**: Passing `-j` / `--json` hides `WARN` / `DEBUG` runtime logs in the terminal.
- **Cause**: `--json` forces runtime logging off (equivalent to `--log-level off`) and emits only a single-line JSON error object on `stderr`.
- **Resolution**: Temporarily omit `--json` and pass `--log-level debug` when diagnosing issues (for example, `opsctl --log-level debug ping`).

## 2. HTTP Returns `401` Authentication Failure

- **Common causes**:
  1. The `--token` on the control side does not match the agent.
  2. Clock skew between the two hosts exceeds `±300s`. HTTP returns `X-Opslet-Server-Ts` on `401` so clients can auto-adjust skew and retry once; on WebSocket / MQTT handshakes or when auto-calibration is disabled, excessive skew fails immediately.
- **Resolution**: Verify both tokens match and synchronize system clocks with NTP.

## 3. Startup or Connection Errors with `BUILTIN` TLS Backend

- **Private key rejected**: `BUILTIN` only accepts unencrypted PEM private keys using `secp256r1` EC or RSA (1024–4096 bits) in SEC1 (`EC PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`), or PKCS#8 (`PRIVATE KEY`) format; other curves (such as `secp384r1` / `Ed25519`) and encrypted keys are not supported. Use an `OPENSSL` or `MBEDTLS` build for other key algorithms.
- **Error on `--tls-server-ca` or `WARN` ignoring `--tls-client-ca` / `opsctl --tls-ca`**: `BUILTIN` does not support CA certificate chain verification or mTLS (`--tls-server-ca` is rejected at startup, while outbound `--tls-client-ca` / `opsctl --tls-ca` are skipped with a `WARN` log and default to skipping server verification). Switch to an `OPENSSL` or `MBEDTLS` build when certificate verification or mTLS is required.
- **Outbound TLS handshake fails (certificate parse error, timeout, or wrong virtual host)**: `BUILTIN` outbound client connections do not send TLS SNI, require an accurate system clock to check peer certificate validity dates, and only accept unexpired peer certificates using algorithms supported by the built-in parser (e.g., RSA / ECDSA P-256 with SHA-256 / SHA-384; Ed25519, SHA-512, or expired certificates are rejected). Switch to an `OPENSSL` or `MBEDTLS` build when SNI, unsynced clocks, or broader certificate compatibility is required.

## 4. Cannot Control Node or Disconnected Immediately After MQTT Connect

- **Broker ACL rejects subscription (`SUBACK 0x80`)**: `opsctl` and the Web Console generate a random `<ctrl_id>` on every run. Broker ACLs must allow the single-level wildcard `+` in `<prefix>/<node_id>/c/+/...` instead of hardcoding `ctrl_id`.
- **`--mqtt-prefix` validation error or no response**: `--mqtt-prefix` must match the agent verbatim and must not contain `+`, `#`, `//`, or leading/trailing `/`. Ensure the control client also passes the matching `-n` / `--node-id`.

## 5. File or Command Fails with `4003 FORBIDDEN`

- **Common cause**: The agent was started with `--root-dir`, and the target path, `-C/--cwd`, or a symlink along the path resolves outside that root directory.
- **Resolution**: Verify the requested path and all symlink targets stay inside `--root-dir`. On Windows, verify the path does not resolve to another drive or directory outside the root.

## 6. `opsctl shell` Reports Unsupported

- **Symptom**: Connecting to a node fails with `shell mode is not supported on Windows agents; use 'opsctl exec' instead`.
- **Cause**: `opsctl shell` only supports Linux/POSIX agents.
- **Resolution**: Use `opsctl exec` for running commands and scripts on Windows agents.

## 7. Windows Service Fails to Start or Stops Immediately

- **Symptom**: `Start-Service -Name opslet` fails with a service-specific error (e.g. `1` or `2`), or the service exits shortly after startup.
- **Resolution**:
  1. Check the Windows `Application` Event Log for error details recorded under provider `opslet`:
     ```powershell
     Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'opslet' } -MaxEvents 20
     ```
  2. Validate the configuration offline:
     ```powershell
     & "$env:ProgramFiles\opslet\opslet.exe" --check-config -c "$env:ProgramData\opslet\opslet.conf"
     ```
  3. To inspect live `stderr` logs, stop the service and run `opslet.exe -c "$env:ProgramData\opslet\opslet.conf"` in the foreground (without `--win-service`).
