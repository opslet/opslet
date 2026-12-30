#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com>
#
# One-click installer for opslet (Linux systemd, OpenWrt procd, init-less Linux, and macOS binaries).
# Strict POSIX sh; no bashisms or external runtime dependencies required.

set -eu

DEFAULT_BASE_URL="https://github.com/opslet/opslet/releases"
DEFAULT_LISTEN_ADDR="http://0.0.0.0:8380"

NL='
'
CR="$(printf '\r')"
TAB="$(printf '\t')"
UTF8_BOM="$(printf '\357\273\277')"

TMP_DIR=""
CFG_OWNER_SPEC=""
CFG_DIR_OWNER_SPEC=""
CFG_FILE_MODE="0600"
CFG_DIR_MODE="0700"

log_info() {
    printf '[opslet-install] %s\n' "$1"
}

log_warn() {
    printf '[opslet-install] warning: %s\n' "$1" >&2
}

die() {
    printf '[opslet-install] error: %s\n' "$1" >&2
    exit 1
}

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

trap 'cleanup' EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

print_help() {
    cat <<'EOF'
Usage: install.sh [options]

One-click installer for opslet agent (and optional opsctl CLI) on Linux, OpenWrt, and macOS.
Precedence: defaults < environment variables < CLI options.

Installer options (with OPSLET_INSTALL_* environment variables):
  --version <ver>              Release tag or "latest" (env: OPSLET_INSTALL_VERSION, default: latest)
  --tls <none|builtin|mbedtls> Agent TLS variant (env: OPSLET_INSTALL_TLS, default: builtin)
  --install-agent              Install opslet agent (env: OPSLET_INSTALL_AGENT, default: 1)
  --no-agent                   Do not install opslet agent
  --install-cli                Install opsctl CLI (env: OPSLET_INSTALL_CLI, default: 0)
  --no-cli                     Do not install opsctl CLI
  --bin-dir <dir>              Binary install directory (env: OPSLET_INSTALL_BIN_DIR,
                               default: /usr/local/bin on Linux/macOS, /usr/bin on OpenWrt)
  --config <path>              Agent config file path (env: OPSLET_INSTALL_CONFIG,
                               default: /etc/opslet/opslet.conf)
  --update-config              Incrementally update existing opslet.conf (skip download, back up
                               old config as <config>.bak.<YYYYMMDDHHMMSS>, and restart service;
                               env: OPSLET_INSTALL_UPDATE_CONFIG, default: 0)
  --unset <keys>               With --update-config, remove comma-separated config keys (repeatable;
                               env: OPSLET_INSTALL_UNSET)
  --force-config               Overwrite existing config file after backing it up; preserves existing
                               token when --token/OPSLET_TOKEN is not passed
                               (env: OPSLET_INSTALL_FORCE_CONFIG, default: 0)
  --service                    Register and start system service on Linux systemd/OpenWrt procd
                               (skipped on macOS; env: OPSLET_INSTALL_SERVICE, default: 1 when
                               installing agent or updating config, 0 otherwise)
  --no-service                 Skip service registration/startup (or skip restart on --update-config)
  --service-name <name>        Service unit / init script name (env: OPSLET_INSTALL_SERVICE_NAME, default: opslet)
  --user <user>                systemd service user (env: OPSLET_INSTALL_USER, default: root)
  --base-url <url>             Release base URL (env: OPSLET_INSTALL_BASE_URL,
                               default: https://github.com/opslet/opslet/releases)
  --archive <path>             Install offline from a local .tar.gz release archive (env: OPSLET_INSTALL_ARCHIVE)
  --skip-verify                Skip SHA-256 verification (env: OPSLET_INSTALL_SKIP_VERIFY, default: 0)
  --insecure                   Skip HTTPS certificate verification when downloading release files;
                               does not set agent tls_insecure (env: OPSLET_INSTALL_INSECURE, default: 0)
  --uninstall                  Uninstall opslet service and binaries (env: OPSLET_INSTALL_UNINSTALL, default: 0)
  --purge                      With --uninstall, also remove config file, <config>.bak.* backups,
                               and empty config dir (env: OPSLET_INSTALL_PURGE, default: 0)
  --dry-run                    Print planned actions without modifying the system
                               (env: OPSLET_INSTALL_DRY_RUN, default: 0)
  -h, --help                   Show this help message

Agent config options written to opslet.conf (reuse OPSLET_* environment variables):
  --token <str>                Shared secret token (env: OPSLET_TOKEN; random token generated if unset)
  --id, --node-id <str>        Node identifier (env: OPSLET_NODE_ID)
  --listen <url>               Direct listen URL (env: OPSLET_LISTEN; defaults to http://0.0.0.0:8380
                               when --listen, --console, and --mqtt are all unset)
  --console <url>              Reverse console URL (env: OPSLET_CONSOLE)
  --mqtt <url>                 MQTT broker URL (env: OPSLET_MQTT)
  --mqtt-user <str>            MQTT username (env: OPSLET_MQTT_USER)
  --mqtt-pass <str>            MQTT password (env: OPSLET_MQTT_PASS)
  --mqtt-prefix <str>          MQTT topic prefix (env: OPSLET_MQTT_PREFIX)
  --root-dir <dir>             Root directory sandbox (env: OPSLET_ROOT_DIR)
  --dns <addr>                 Custom upstream UDP DNS server (env: OPSLET_DNS)
  --log-level <level>          Runtime log level (env: OPSLET_LOG_LEVEL)
  --cors-origin <str>          Direct HTTP CORS origin (env: OPSLET_CORS_ORIGIN)
  --tls-server-cert <path>     Server TLS cert PEM path (env: OPSLET_TLS_SERVER_CERT)
  --tls-server-key <path>      Server TLS key PEM path (env: OPSLET_TLS_SERVER_KEY)
  --tls-server-ca <path>       Server mTLS client CA PEM path (env: OPSLET_TLS_SERVER_CA)
  --tls-client-ca <path>       Client upstream CA PEM path (env: OPSLET_TLS_CLIENT_CA)
  --tls-client-cert <path>     Client mTLS cert PEM path (env: OPSLET_TLS_CLIENT_CERT)
  --tls-client-key <path>      Client mTLS key PEM path (env: OPSLET_TLS_CLIENT_KEY)
  --tls-insecure               Skip outbound TLS cert verification (env: OPSLET_TLS_INSECURE)
  --no-tls-insecure            Disable --tls-insecure
  --encrypt                    Enable optional payload encryption (env: OPSLET_ENCRYPT)
  --no-encrypt                 Disable --encrypt
EOF
}

to_lower() {
    # BusyBox tr on OpenWrt may be built without FEATURE_TR_CLASSES ([:upper:]/[:lower:]).
    # shellcheck disable=SC2018,SC2019
    printf '%s' "$1" | LC_ALL=C tr 'A-Z' 'a-z'
}

parse_bool() {
    _pb_name="$1"
    _pb_raw="$2"
    _pb_lc="$(to_lower "$_pb_raw")"
    case "$_pb_lc" in
        1|true|yes|on)
            printf '1'
            ;;
        0|false|no|off)
            printf '0'
            ;;
        *)
            die "invalid boolean value for ${_pb_name}: '${_pb_raw}' (expected 1/0/true/false/yes/no/on/off)"
            ;;
    esac
}

check_no_crlf() {
    _cn_name="$1"
    _cn_val="$2"
    case "$_cn_val" in
        *"$NL"*|*"$CR"*)
            die "value for ${_cn_name} must not contain CR or LF characters"
            ;;
    esac
}

check_non_empty() {
    _cne_name="$1"
    _cne_val="$2"
    if [ -z "$_cne_val" ]; then
        die "${_cne_name} must not be empty"
    fi
}

validate_http_url() {
    _vu_name="$1"
    _vu_val="$2"
    _vu_lc="$(to_lower "$_vu_val")"
    case "$_vu_lc" in
        http://?*|https://?*) ;;
        *)
            die "invalid ${_vu_name}: '${_vu_val}' (must start with http:// or https://)"
            ;;
    esac
    case "$_vu_lc" in
        http:///*|https:///*|*[[:space:]]*|*\?*|*\#*)
            die "invalid ${_vu_name}: '${_vu_val}' (must be an http/https URL without whitespace, query, or fragment)"
            ;;
    esac
    _vu_rest="${_vu_lc#*://}"
    _vu_host="${_vu_rest%%/*}"
    if [ -z "$_vu_host" ]; then
        die "invalid ${_vu_name}: '${_vu_val}' (missing host)"
    fi
}

validate_version_tag() {
    _vv_name="$1"
    _vv_val="$2"
    if [ -z "$_vv_val" ]; then
        die "${_vv_name} must not be empty"
    fi
    case "$_vv_val" in
        *[!A-Za-z0-9._+-]*|.*|-*|*..*)
            die "invalid ${_vv_name}: '${_vv_val}' (allowed: A-Za-z0-9._+-; must not start with '.' or '-' or contain '..')"
            ;;
    esac
}

validate_identifier() {
    _vi_name="$1"
    _vi_val="$2"
    if [ -z "$_vi_val" ]; then
        die "${_vi_name} must not be empty"
    fi
    case "$_vi_val" in
        *[!A-Za-z0-9._-]*)
            die "invalid ${_vi_name}: '${_vi_val}' (allowed: A-Za-z0-9._-)"
            ;;
        .*|-*)
            die "invalid ${_vi_name}: '${_vi_val}' (must not start with '.' or '-')"
            ;;
    esac
}

validate_config_key() {
    _vk_key="$1"
    if [ -z "$_vk_key" ]; then
        die "config key in --unset must not be empty"
    fi
    case "$_vk_key" in
        [a-z]*) ;;
        *) die "invalid config key in --unset: '${_vk_key}' (expected snake_case key)" ;;
    esac
    case "$_vk_key" in
        *[!a-z0-9_]*)
            die "invalid config key in --unset: '${_vk_key}' (expected snake_case key)"
            ;;
    esac
}

append_unset_list() {
    _au_target="$1"
    _au_raw="$2"
    _au_rest="${_au_raw},"
    while [ -n "$_au_rest" ]; do
        _au_item="${_au_rest%%,*}"
        _au_rest="${_au_rest#*,}"
        _au_item="$(printf '%s' "$_au_item" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        if [ -n "$_au_item" ]; then
            validate_config_key "$_au_item"
            if [ "$_au_target" = "env" ]; then
                case "$ENV_UNSET_KEYS" in
                    *",${_au_item},"*) ;;
                    *) ENV_UNSET_KEYS="${ENV_UNSET_KEYS}${_au_item}," ;;
                esac
            else
                case "$CLI_UNSET_KEYS" in
                    *",${_au_item},"*) ;;
                    *) CLI_UNSET_KEYS="${CLI_UNSET_KEYS}${_au_item}," ;;
                esac
            fi
        fi
    done
}

is_in_csv() {
    case "$1" in
        *",${2},"*) return 0 ;;
        *) return 1 ;;
    esac
}

posix_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

systemd_quote() {
    printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/%/%%/g; s/\$/$$/g')"
}

detect_platform() {
    OS_RAW="$(uname -s 2>/dev/null || printf 'unknown')"
    case "$OS_RAW" in
        Linux)
            TARGET_OS="linux"
            ;;
        Darwin)
            TARGET_OS="darwin"
            ;;
        *)
            die "unsupported OS '${OS_RAW}'; prebuilt release archives support linux (amd64/386/arm64/armv7/mipsle/mips/riscv64), darwin (arm64/amd64), and windows (amd64/386/arm64)"
            ;;
    esac

    ARCH_RAW="$(uname -m 2>/dev/null || printf 'unknown')"
    if [ "$TARGET_OS" = "darwin" ]; then
        case "$ARCH_RAW" in
            arm64|aarch64)
                TARGET_ARCH="arm64"
                ;;
            x86_64|amd64)
                _sysctl_bin="sysctl"
                if ! command -v sysctl >/dev/null 2>&1 && [ -x /usr/sbin/sysctl ]; then
                    _sysctl_bin="/usr/sbin/sysctl"
                fi
                if [ "$("$_sysctl_bin" -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
                    TARGET_ARCH="arm64"
                else
                    TARGET_ARCH="amd64"
                fi
                ;;
            *)
                die "unsupported macOS architecture '${ARCH_RAW}'; prebuilt macOS releases support darwin-arm64 and darwin-amd64"
                ;;
        esac
        return 0
    fi

    case "$ARCH_RAW" in
        x86_64|amd64)
            TARGET_ARCH="amd64"
            ;;
        i386|i486|i586|i686|x86)
            TARGET_ARCH="386"
            ;;
        aarch64|arm64)
            TARGET_ARCH="arm64"
            ;;
        armv7l|armv7hl|armv8l)
            TARGET_ARCH="armv7"
            ;;
        mipsel|mipsle)
            TARGET_ARCH="mipsle"
            ;;
        mips)
            _elf_endian=""
            for _elf_probe in /proc/self/exe /bin/sh; do
                if [ -r "$_elf_probe" ]; then
                    if command -v od >/dev/null 2>&1; then
                        _elf_endian="$(dd if="$_elf_probe" bs=1 skip=5 count=1 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n\r\t' || true)"
                    fi
                    if [ "$_elf_endian" != "01" ] && [ "$_elf_endian" != "02" ] && command -v hexdump >/dev/null 2>&1; then
                        _elf_endian="$(dd if="$_elf_probe" bs=1 skip=5 count=1 2>/dev/null | hexdump -ve '1/1 "%02x"' 2>/dev/null | tr -d ' \n\r\t' || true)"
                    fi
                    if [ "$_elf_endian" = "01" ] || [ "$_elf_endian" = "02" ]; then
                        break
                    fi
                    _elf_endian=""
                fi
            done
            if [ "$_elf_endian" = "01" ]; then
                TARGET_ARCH="mipsle"
            elif [ "$_elf_endian" = "02" ]; then
                TARGET_ARCH="mips"
            else
                die "unable to determine MIPS endianness for '${ARCH_RAW}'; download and extract the matching linux-mips or linux-mipsle release archive manually"
            fi
            ;;
        riscv64)
            TARGET_ARCH="riscv64"
            ;;
        *)
            die "unsupported Linux architecture '${ARCH_RAW}'; prebuilt Linux releases support amd64, 386, arm64, armv7, mipsle, mips, and riscv64"
            ;;
    esac
}

detect_init_system() {
    if [ -f /etc/openwrt_release ] && [ -f /etc/rc.common ]; then
        INIT_SYSTEM="procd"
    elif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        INIT_SYSTEM="systemd"
    else
        INIT_SYSTEM="none"
    fi
}

detect_downloader() {
    if command -v curl >/dev/null 2>&1; then
        DOWNLOADER="curl"
    elif command -v uclient-fetch >/dev/null 2>&1; then
        DOWNLOADER="uclient-fetch"
    elif command -v wget >/dev/null 2>&1; then
        DOWNLOADER="wget"
    else
        DOWNLOADER=""
    fi
}

download_file() {
    _df_url="$1"
    _df_dst="$2"
    if [ "$DOWNLOADER" = "curl" ]; then
        set -- -fsSL --connect-timeout 15 --max-time 300
        if [ "$INSECURE" = "1" ]; then
            set -- "$@" -k
        fi
        curl "$@" -o "$_df_dst" -- "$_df_url" \
            || die "failed to download ${_df_url} (check network or set https_proxy, or use --base-url <mirror> / --archive <path>)"
    elif [ "$DOWNLOADER" = "uclient-fetch" ]; then
        set -- -q -T 30
        if [ "$INSECURE" = "1" ]; then
            set -- "$@" --no-check-certificate
        fi
        uclient-fetch "$@" -O "$_df_dst" -- "$_df_url" \
            || die "failed to download ${_df_url} (check network or set https_proxy, or use --base-url <mirror> / --archive <path>)"
    elif [ "$DOWNLOADER" = "wget" ]; then
        set -- -q -T 30
        if [ "$INSECURE" = "1" ]; then
            set -- "$@" --no-check-certificate
        fi
        wget "$@" -O "$_df_dst" -- "$_df_url" \
            || die "failed to download ${_df_url} (check network or set https_proxy, or use --base-url <mirror> / --archive <path>)"
    else
        die "none of curl, uclient-fetch, or wget is available; install one or use --archive for offline installation"
    fi
}

extract_tag_from_url() {
    case "$1" in
        */tag/*)
            _et_ver="${1##*/tag/}"
            _et_ver="${_et_ver%% *}"
            _et_ver="${_et_ver%%"$TAB"*}"
            _et_ver="${_et_ver%%\?*}"
            _et_ver="${_et_ver%%#*}"
            _et_ver="${_et_ver%%/*}"
            printf '%s' "$_et_ver"
            ;;
    esac
}

resolve_latest_version() {
    _rl_latest_url="${BASE_URL}/latest"
    _rl_final=""
    _rl_ver=""

    if [ "$DOWNLOADER" = "curl" ]; then
        set -- -fsSL --connect-timeout 15 --max-time 30
        if [ "$INSECURE" = "1" ]; then
            set -- "$@" -k
        fi
        _rl_final="$(curl "$@" -o /dev/null -w '%{url_effective}' -- "$_rl_latest_url" 2>/dev/null || true)"
        _rl_ver="$(extract_tag_from_url "$_rl_final")"
        if [ -z "$_rl_ver" ]; then
            _rl_ver="$(curl "$@" -- "$_rl_latest_url" 2>/dev/null | sed -n 's|.*/releases/tag/\([^"'\''/?#&<>[:space:]]*\).*|\1|p' | head -n 1 || true)"
        fi
    elif [ "$DOWNLOADER" = "uclient-fetch" ]; then
        set -- -T 30
        if [ "$INSECURE" = "1" ]; then
            set -- "$@" --no-check-certificate
        fi
        _rl_final="$(uclient-fetch "$@" -O /dev/null -- "$_rl_latest_url" 2>&1 | sed -n 's/^Redirected to \([^[:space:]]*\).*/\1/p' | tr -d '\r' | tail -n 1 || true)"
        _rl_ver="$(extract_tag_from_url "$_rl_final")"
        if [ -z "$_rl_ver" ]; then
            _rl_ver="$(uclient-fetch -q "$@" -O - -- "$_rl_latest_url" 2>/dev/null | sed -n 's|.*/releases/tag/\([^"'\''/?#&<>[:space:]]*\).*|\1|p' | head -n 1 || true)"
        fi
    elif [ "$DOWNLOADER" = "wget" ]; then
        set -- -T 30
        if [ "$INSECURE" = "1" ]; then
            set -- "$@" --no-check-certificate
        fi
        _rl_final="$(wget -qS "$@" --spider -- "$_rl_latest_url" 2>&1 | sed -n 's/^[[:space:]]*[Ll]ocation:[[:space:]]*//p' | tr -d '\r' | tail -n 1 || true)"
        _rl_ver="$(extract_tag_from_url "$_rl_final")"
        if [ -z "$_rl_ver" ]; then
            _rl_ver="$(wget -q "$@" -O - -- "$_rl_latest_url" 2>/dev/null | sed -n 's|.*/releases/tag/\([^"'\''/?#&<>[:space:]]*\).*|\1|p' | head -n 1 || true)"
        fi
    else
        die "none of curl, uclient-fetch, or wget is available; install one or use --archive for offline installation"
    fi

    if [ -z "$_rl_ver" ]; then
        die "failed to resolve latest release tag from ${_rl_latest_url}; specify --version <tag>, set https_proxy, or use --base-url <mirror> / --archive <path>"
    fi
    check_no_crlf "resolved version" "$_rl_ver"
    RESOLVED_VERSION="$_rl_ver"
}

compute_sha256() {
    _cs_file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$_cs_file" | awk '{print $1}'
    elif command -v busybox >/dev/null 2>&1 && busybox sha256sum /dev/null >/dev/null 2>&1; then
        busybox sha256sum "$_cs_file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$_cs_file" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$_cs_file" | awk '{print $NF}'
    else
        return 1
    fi
}

verify_checksum() {
    _vc_archive="$1"
    _vc_name="$2"
    _vc_sums="$3"

    _vc_expected="$(awk -v name="$_vc_name" '{ sub(/\r$/, "") } $2 == name || $2 == ("*" name) { print $1; exit }' "$_vc_sums")"
    if [ -z "$_vc_expected" ]; then
        die "checksum entry for '${_vc_name}' not found in SHA256SUMS.txt"
    fi

    if ! _vc_actual="$(compute_sha256 "$_vc_archive")"; then
        die "no SHA-256 verification tool found (sha256sum/shasum/openssl); install one or pass --skip-verify"
    fi

    _vc_expected_lc="$(to_lower "$_vc_expected")"
    _vc_actual_lc="$(to_lower "$_vc_actual")"
    if [ "$_vc_expected_lc" != "$_vc_actual_lc" ]; then
        die "SHA-256 checksum mismatch for ${_vc_name} (expected ${_vc_expected_lc}, got ${_vc_actual_lc})"
    fi
    log_info "verified SHA-256 checksum for ${_vc_name}"
}

generate_random_token() {
    _gr_tok=""
    if [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
        _gr_tok="$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n\r\t' || true)"
    fi
    if [ "${#_gr_tok}" -lt 64 ] && [ -r /dev/urandom ] && command -v hexdump >/dev/null 2>&1; then
        _gr_tok="$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | hexdump -ve '1/1 "%02x"' 2>/dev/null | tr -d ' \n\r\t' || true)"
    fi
    if [ "${#_gr_tok}" -lt 64 ] && command -v openssl >/dev/null 2>&1; then
        _gr_tok="$(openssl rand -hex 32 2>/dev/null | tr -d ' \n\r\t' || true)"
    fi

    if [ "${#_gr_tok}" -lt 64 ]; then
        die "failed to generate a random token; specify --token or OPSLET_TOKEN explicitly"
    fi
    printf '%s' "$_gr_tok" | cut -c1-64
}

format_kv_value() {
    _fk_val="$1"
    case "$_fk_val" in
        \"*\" )
            printf "'%s'" "$_fk_val"
            ;;
        \'*\' )
            printf '"%s"' "$_fk_val"
            ;;
        " "*|*" "|"$TAB"*|*"$TAB")
            printf '"%s"' "$_fk_val"
            ;;
        *)
            printf '%s' "$_fk_val"
            ;;
    esac
}

append_kv_line() {
    _ak_key="$1"
    _ak_val="$2"
    _ak_dst="$3"
    if [ -n "$_ak_val" ]; then
        _ak_fmt="$(format_kv_value "$_ak_val")"
        printf '%s = %s\n' "$_ak_key" "$_ak_fmt" >> "$_ak_dst"
    fi
}

is_json_config() {
    _ij_line_no="0"
    while IFS= read -r _ij_line || [ -n "$_ij_line" ]; do
        _ij_line_no=$((_ij_line_no + 1))
        if [ "$_ij_line_no" -eq 1 ]; then
            _ij_line="${_ij_line#"$UTF8_BOM"}"
        fi
        _ij_trim="$(printf '%s' "$_ij_line" | tr -d ' \t\r')"
        if [ -n "$_ij_trim" ]; then
            case "$_ij_trim" in
                "{"*) return 0 ;;
                *) return 1 ;;
            esac
        fi
    done < "$1"
    return 1
}

extract_kv_value() {
    _ek_file="$1"
    _ek_want="$2"
    _ek_found=""
    _ek_line_no="0"
    while IFS= read -r _ek_line || [ -n "$_ek_line" ]; do
        _ek_line_no=$((_ek_line_no + 1))
        if [ "$_ek_line_no" -eq 1 ]; then
            _ek_line="${_ek_line#"$UTF8_BOM"}"
        fi
        _ek_line="${_ek_line%"$CR"}"
        _ek_trim="$(printf '%s' "$_ek_line" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        case "$_ek_trim" in
            ""|"#"*) continue ;;
            *"="*)
                _ek_k="$(printf '%s' "${_ek_trim%%=*}" | sed 's/[[:space:]]*$//')"
                if [ "$_ek_k" = "$_ek_want" ]; then
                    _ek_v="$(printf '%s' "${_ek_trim#*=}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
                    case "$_ek_v" in
                        \"*\")
                            _ek_v="${_ek_v#\"}"
                            _ek_v="${_ek_v%\"}"
                            ;;
                        \'*\')
                            _ek_v="${_ek_v#\'}"
                            _ek_v="${_ek_v%\'}"
                            ;;
                    esac
                    _ek_found="$_ek_v"
                fi
                ;;
        esac
    done < "$_ek_file"
    printf '%s' "$_ek_found"
}

is_default_config_dir() {
    _id_dir="$1"
    while [ "$_id_dir" != "/" ] && [ "${_id_dir%/}" != "$_id_dir" ]; do
        _id_dir="${_id_dir%/}"
    done
    [ "$_id_dir" = "/etc/opslet" ]
}

get_file_uid_gid() {
    _gf_path="$1"
    if [ ! -e "$_gf_path" ]; then
        return 1
    fi
    case "$_gf_path" in
        -*) _gf_path="./${_gf_path}" ;;
    esac
    if _gf_out="$(stat -c '%u:%g' "$_gf_path" 2>/dev/null)" && [ -n "$_gf_out" ]; then
        case "$_gf_out" in
            [0-9]*:[0-9]*)
                printf '%s' "$_gf_out"
                return 0
                ;;
        esac
    fi
    if _gf_out="$(stat -f '%u:%g' "$_gf_path" 2>/dev/null)" && [ -n "$_gf_out" ]; then
        case "$_gf_out" in
            [0-9]*:[0-9]*)
                printf '%s' "$_gf_out"
                return 0
                ;;
        esac
    fi
    # POSIX fallback when stat is unavailable (POSIX find has no portable -printf).
    # shellcheck disable=SC2012
    _gf_out="$(ls -ldn "$_gf_path" 2>/dev/null | awk '{print $3 ":" $4}' || true)"
    case "$_gf_out" in
        [0-9]*:[0-9]*)
            printf '%s' "$_gf_out"
            return 0
            ;;
    esac
    return 1
}

detect_systemd_unit_group() {
    _du_unit="/etc/systemd/system/${SERVICE_NAME}.service"
    if [ "$INIT_SYSTEM" != "systemd" ] || [ ! -r "$_du_unit" ]; then
        return 1
    fi
    _du_user="$(sed -n 's/^[[:space:]]*User[[:space:]]*=[[:space:]]*//p' "$_du_unit" | tail -n 1 | tr -d ' \t\r')"
    _du_group="$(sed -n 's/^[[:space:]]*Group[[:space:]]*=[[:space:]]*//p' "$_du_unit" | tail -n 1 | tr -d ' \t\r')"
    if [ -n "$_du_group" ] && [ "$_du_group" != "root" ] && [ "$_du_group" != "0" ]; then
        printf '%s' "$_du_group"
        return 0
    fi
    if [ -n "$_du_user" ] && [ "$_du_user" != "root" ] && [ "$_du_user" != "0" ]; then
        _du_g="$(id -gn "$_du_user" 2>/dev/null || true)"
        if [ -n "$_du_g" ] && [ "$_du_g" != "root" ] && [ "$_du_g" != "0" ]; then
            printf '%s' "$_du_g"
            return 0
        fi
    fi
    return 1
}

resolve_existing_config_ownership() {
    _re_path="$1"
    CFG_OWNER_SPEC="0:0"
    CFG_DIR_OWNER_SPEC="0:0"
    CFG_FILE_MODE="0600"
    CFG_DIR_MODE="0700"

    if _re_ug="$(get_file_uid_gid "$_re_path")"; then
        _re_uid="${_re_ug%%:*}"
        _re_gid="${_re_ug#*:}"
        if [ "$_re_uid" = "0" ] && [ "$_re_gid" != "0" ]; then
            CFG_OWNER_SPEC="0:${_re_gid}"
            CFG_DIR_OWNER_SPEC="0:${_re_gid}"
            CFG_FILE_MODE="0640"
            CFG_DIR_MODE="0750"
            return 0
        elif [ "$_re_uid" != "0" ]; then
            CFG_OWNER_SPEC="${_re_uid}:${_re_gid}"
            CFG_FILE_MODE="0600"
            if [ "$_re_gid" != "0" ]; then
                CFG_DIR_OWNER_SPEC="0:${_re_gid}"
                CFG_DIR_MODE="0750"
            else
                CFG_DIR_OWNER_SPEC="${_re_uid}:0"
                CFG_DIR_MODE="0700"
            fi
            return 0
        fi
    fi

    if _re_unit_grp="$(detect_systemd_unit_group)"; then
        CFG_OWNER_SPEC="0:${_re_unit_grp}"
        CFG_DIR_OWNER_SPEC="0:${_re_unit_grp}"
        CFG_FILE_MODE="0640"
        CFG_DIR_MODE="0750"
    fi
}

resolve_config_ownership() {
    _rc_mode="$1"
    _rc_path="$2"

    CFG_OWNER_SPEC=""
    CFG_DIR_OWNER_SPEC=""
    CFG_FILE_MODE="0600"
    CFG_DIR_MODE="0700"

    if [ "$(id -u)" -ne 0 ]; then
        return 0
    fi

    if [ "$_rc_mode" = "install" ] && [ "$MANAGE_SERVICE" = "1" ] && [ "$INIT_SYSTEM" = "systemd" ]; then
        if [ "$SERVICE_USER" != "root" ]; then
            CFG_OWNER_SPEC="0:${SERVICE_GROUP}"
            CFG_DIR_OWNER_SPEC="0:${SERVICE_GROUP}"
            CFG_FILE_MODE="0640"
            CFG_DIR_MODE="0750"
        else
            CFG_OWNER_SPEC="0:0"
            CFG_DIR_OWNER_SPEC="0:0"
            CFG_FILE_MODE="0600"
            CFG_DIR_MODE="0700"
        fi
        return 0
    fi

    if [ -f "$_rc_path" ] && [ ! -L "$_rc_path" ]; then
        resolve_existing_config_ownership "$_rc_path"
    else
        CFG_OWNER_SPEC="0:0"
        CFG_DIR_OWNER_SPEC="0:0"
        CFG_FILE_MODE="0600"
        CFG_DIR_MODE="0700"
    fi
}

ensure_config_dir() {
    _ed_dir="$1"
    _ed_created="0"
    if [ ! -d "$_ed_dir" ]; then
        _ed_parent="$(dirname "$_ed_dir")"
        if [ -d "$_ed_parent" ]; then
            (umask 077 && mkdir "$_ed_dir")
        else
            mkdir -p "$_ed_dir"
        fi
        _ed_created="1"
    fi
    if [ "$_ed_created" = "1" ] || is_default_config_dir "$_ed_dir"; then
        if [ ! -L "$_ed_dir" ]; then
            if [ -n "$CFG_DIR_OWNER_SPEC" ]; then
                chown "$CFG_DIR_OWNER_SPEC" "$_ed_dir" || die "failed to set ownership on directory ${_ed_dir}"
            fi
            chmod "$CFG_DIR_MODE" "$_ed_dir" || die "failed to set permissions on directory ${_ed_dir}"
        fi
    fi
}

harden_backup_file() {
    _hb_path="$1"
    if [ ! -f "$_hb_path" ] || [ -L "$_hb_path" ]; then
        return 0
    fi
    if [ "$(id -u)" -eq 0 ]; then
        chown 0:0 "$_hb_path" || die "failed to set ownership on backup ${_hb_path}"
    fi
    chmod 0600 "$_hb_path" || die "failed to set permissions on backup ${_hb_path}"
}

harden_existing_backups() {
    _heb_cfg="$1"
    for _heb_bak in "${_heb_cfg}.bak."*; do
        if [ -f "$_heb_bak" ] && [ ! -L "$_heb_bak" ]; then
            harden_backup_file "$_heb_bak"
        fi
    done
}

harden_existing_config() {
    _hc_path="$1"
    _hc_dir="$(dirname "$_hc_path")"
    if [ -d "$_hc_dir" ] && [ ! -L "$_hc_dir" ] && is_default_config_dir "$_hc_dir"; then
        if [ -n "$CFG_DIR_OWNER_SPEC" ]; then
            chown "$CFG_DIR_OWNER_SPEC" "$_hc_dir" || die "failed to set ownership on directory ${_hc_dir}"
        fi
        chmod "$CFG_DIR_MODE" "$_hc_dir" || die "failed to set permissions on directory ${_hc_dir}"
    fi
    if [ -f "$_hc_path" ] && [ ! -L "$_hc_path" ]; then
        chmod 0600 "$_hc_path" || die "failed to set permissions on configuration file ${_hc_path}"
        if [ -n "$CFG_OWNER_SPEC" ]; then
            chown "$CFG_OWNER_SPEC" "$_hc_path" || die "failed to set ownership on configuration file ${_hc_path}"
        fi
        if [ "$CFG_FILE_MODE" != "0600" ]; then
            chmod "$CFG_FILE_MODE" "$_hc_path" || die "failed to set permissions on configuration file ${_hc_path}"
        fi
    fi
    harden_existing_backups "$_hc_path"
}

backup_config_file() {
    _bc_src="$1"
    [ -r "$_bc_src" ] || die "cannot read existing configuration file ${_bc_src} for backup"
    _bc_base="${_bc_src}.bak.$(date +%Y%m%d%H%M%S)"
    _bc_idx="0"
    BACKUP_PATH="$_bc_base"
    _bc_created="0"
    while [ "$_bc_idx" -lt 100 ]; do
        if (umask 077 && set -C && : > "$BACKUP_PATH") 2>/dev/null; then
            _bc_created="1"
            break
        fi
        if [ ! -e "$BACKUP_PATH" ] && [ ! -L "$BACKUP_PATH" ]; then
            die "failed to create config backup ${BACKUP_PATH}"
        fi
        _bc_idx=$((_bc_idx + 1))
        BACKUP_PATH="${_bc_base}.${_bc_idx}"
    done
    if [ "$_bc_created" != "1" ]; then
        die "failed to allocate unique config backup path for ${_bc_src} after 100 attempts"
    fi
    if ! cat "$_bc_src" > "$BACKUP_PATH"; then
        rm -f "$BACKUP_PATH"
        die "failed to copy config backup to ${BACKUP_PATH}"
    fi
    harden_backup_file "$BACKUP_PATH"
    log_info "backed up existing config to ${BACKUP_PATH}"
}

require_root() {
    _rr_reason="$1"
    if [ "$(id -u)" -ne 0 ]; then
        die "root privileges are required to ${_rr_reason}; rerun with sudo or as root"
    fi
}

ensure_service_user() {
    _eu_user="$1"
    if [ "$_eu_user" = "root" ]; then
        SERVICE_GROUP="$(id -gn root 2>/dev/null || printf 'root')"
        return 0
    fi

    if ! id -u "$_eu_user" >/dev/null 2>&1; then
        _eu_nologin="/sbin/nologin"
        if [ -x /usr/sbin/nologin ]; then
            _eu_nologin="/usr/sbin/nologin"
        elif [ ! -x "$_eu_nologin" ]; then
            _eu_nologin="/bin/false"
        fi
        log_info "creating system user '${_eu_user}'"
        if command -v useradd >/dev/null 2>&1; then
            useradd --system --user-group --no-create-home --shell "$_eu_nologin" "$_eu_user" \
                || die "failed to create user '${_eu_user}'"
        elif command -v adduser >/dev/null 2>&1; then
            _eu_adduser_help="$(adduser --help 2>&1 || true)"
            case "$_eu_adduser_help" in
                *--system*--group*|*--group*--system*)
                    adduser --system --group --no-create-home --shell "$_eu_nologin" "$_eu_user" \
                        || die "failed to create user '${_eu_user}'"
                    ;;
                *)
                    adduser -S -H -D -s "$_eu_nologin" "$_eu_user" \
                        || die "failed to create user '${_eu_user}'"
                    ;;
            esac
        else
            die "user '${_eu_user}' does not exist and neither useradd nor adduser is available"
        fi
    fi

    SERVICE_GROUP="$(id -gn "$_eu_user" 2>/dev/null || printf '%s' "$_eu_user")"
}

atomic_install_binary() {
    _ai_src="$1"
    _ai_dst="$2"
    _ai_dir="$(dirname "$_ai_dst")"
    mkdir -p "$_ai_dir"
    _ai_tmp="$(mktemp "${_ai_dir}/.opslet-bin.XXXXXX")"
    if ! cp "$_ai_src" "$_ai_tmp" || ! chmod 0755 "$_ai_tmp" || ! mv -f "$_ai_tmp" "$_ai_dst"; then
        rm -f "$_ai_tmp"
        die "failed to install binary to ${_ai_dst}"
    fi
}

find_archive_member() {
    _fm_root="$1"
    _fm_name="$2"
    if [ -f "${_fm_root}/${_fm_name}" ]; then
        printf '%s' "${_fm_root}/${_fm_name}"
        return 0
    fi
    for _fm_cand in "${_fm_root}"/*/"${_fm_name}"; do
        if [ -f "$_fm_cand" ]; then
            printf '%s' "$_fm_cand"
            return 0
        fi
    done
    return 1
}

stage_and_replace_config() {
    _sr_src_tmp="$1"
    _sr_path="$2"
    _sr_dir="$(dirname "$_sr_path")"

    [ -r "$_sr_src_tmp" ] || die "cannot read staged configuration source ${_sr_src_tmp}"
    ensure_config_dir "$_sr_dir"

    _sr_idx="0"
    _sr_stage="${_sr_path}.tmp.$$"
    _sr_created="0"
    while [ "$_sr_idx" -lt 100 ]; do
        if (umask 077 && set -C && : > "$_sr_stage") 2>/dev/null; then
            _sr_created="1"
            break
        fi
        if [ ! -e "$_sr_stage" ] && [ ! -L "$_sr_stage" ]; then
            die "failed to stage configuration file ${_sr_path}"
        fi
        _sr_idx=$((_sr_idx + 1))
        _sr_stage="${_sr_path}.tmp.$$.${_sr_idx}"
    done
    if [ "$_sr_created" != "1" ]; then
        die "failed to allocate unique stage file for ${_sr_path} after 100 attempts"
    fi
    if ! cat "$_sr_src_tmp" > "$_sr_stage"; then
        rm -f "$_sr_stage"
        die "failed to write staged configuration file ${_sr_path}"
    fi
    if [ -n "$CFG_OWNER_SPEC" ]; then
        if ! chown "$CFG_OWNER_SPEC" "$_sr_stage"; then
            rm -f "$_sr_stage"
            die "failed to set ownership on configuration file ${_sr_path}"
        fi
    fi
    if ! chmod "$CFG_FILE_MODE" "$_sr_stage"; then
        rm -f "$_sr_stage"
        die "failed to set permissions on configuration file ${_sr_path}"
    fi
    if ! mv -f "$_sr_stage" "$_sr_path"; then
        rm -f "$_sr_stage"
        die "failed to write configuration file ${_sr_path}"
    fi
}

write_config_file() {
    _wc_path="$1"
    _wc_tmp="${TMP_DIR}/opslet.conf.new"

    (umask 077 && printf '# Generated by opslet install.sh\n' > "$_wc_tmp")
    append_kv_line "node_id" "$CFG_NODE_ID" "$_wc_tmp"
    append_kv_line "token" "$CFG_TOKEN" "$_wc_tmp"
    append_kv_line "listen" "$CFG_LISTEN" "$_wc_tmp"
    append_kv_line "console" "$CFG_CONSOLE" "$_wc_tmp"
    append_kv_line "mqtt" "$CFG_MQTT" "$_wc_tmp"
    append_kv_line "mqtt_user" "$CFG_MQTT_USER" "$_wc_tmp"
    append_kv_line "mqtt_pass" "$CFG_MQTT_PASS" "$_wc_tmp"
    append_kv_line "mqtt_prefix" "$CFG_MQTT_PREFIX" "$_wc_tmp"
    append_kv_line "root_dir" "$CFG_ROOT_DIR" "$_wc_tmp"
    append_kv_line "dns" "$CFG_DNS" "$_wc_tmp"
    append_kv_line "log_level" "$CFG_LOG_LEVEL" "$_wc_tmp"
    append_kv_line "cors_origin" "$CFG_CORS_ORIGIN" "$_wc_tmp"
    append_kv_line "tls_server_cert" "$CFG_TLS_SERVER_CERT" "$_wc_tmp"
    append_kv_line "tls_server_key" "$CFG_TLS_SERVER_KEY" "$_wc_tmp"
    append_kv_line "tls_server_ca" "$CFG_TLS_SERVER_CA" "$_wc_tmp"
    append_kv_line "tls_client_ca" "$CFG_TLS_CLIENT_CA" "$_wc_tmp"
    append_kv_line "tls_client_cert" "$CFG_TLS_CLIENT_CERT" "$_wc_tmp"
    append_kv_line "tls_client_key" "$CFG_TLS_CLIENT_KEY" "$_wc_tmp"
    if [ "$CFG_TLS_INSECURE_SRC" != "0" ]; then
        if [ "$CFG_TLS_INSECURE" = "1" ]; then
            printf 'tls_insecure = true\n' >> "$_wc_tmp"
        else
            printf 'tls_insecure = false\n' >> "$_wc_tmp"
        fi
    fi
    if [ "$CFG_ENCRYPT_SRC" != "0" ]; then
        if [ "$CFG_ENCRYPT" = "1" ]; then
            printf 'encrypt = true\n' >> "$_wc_tmp"
        else
            printf 'encrypt = false\n' >> "$_wc_tmp"
        fi
    fi

    stage_and_replace_config "$_wc_tmp" "$_wc_path"
}

lookup_update_override() {
    _lu_key="$1"
    LU_ACTION="keep"
    LU_VALUE=""
    _lu_src="0"
    _lu_val=""

    case "$_lu_key" in
        node_id)         _lu_src="$CFG_NODE_ID_SRC";         _lu_val="$CFG_NODE_ID" ;;
        token)           _lu_src="$CFG_TOKEN_SRC";           _lu_val="$CFG_TOKEN" ;;
        listen)          _lu_src="$CFG_LISTEN_SRC";          _lu_val="$CFG_LISTEN" ;;
        console)         _lu_src="$CFG_CONSOLE_SRC";         _lu_val="$CFG_CONSOLE" ;;
        mqtt)            _lu_src="$CFG_MQTT_SRC";            _lu_val="$CFG_MQTT" ;;
        mqtt_user)       _lu_src="$CFG_MQTT_USER_SRC";       _lu_val="$CFG_MQTT_USER" ;;
        mqtt_pass)       _lu_src="$CFG_MQTT_PASS_SRC";       _lu_val="$CFG_MQTT_PASS" ;;
        mqtt_prefix)     _lu_src="$CFG_MQTT_PREFIX_SRC";     _lu_val="$CFG_MQTT_PREFIX" ;;
        root_dir)        _lu_src="$CFG_ROOT_DIR_SRC";        _lu_val="$CFG_ROOT_DIR" ;;
        dns)             _lu_src="$CFG_DNS_SRC";             _lu_val="$CFG_DNS" ;;
        log_level)       _lu_src="$CFG_LOG_LEVEL_SRC";       _lu_val="$CFG_LOG_LEVEL" ;;
        cors_origin)     _lu_src="$CFG_CORS_ORIGIN_SRC";     _lu_val="$CFG_CORS_ORIGIN" ;;
        tls_server_cert) _lu_src="$CFG_TLS_SERVER_CERT_SRC"; _lu_val="$CFG_TLS_SERVER_CERT" ;;
        tls_server_key)  _lu_src="$CFG_TLS_SERVER_KEY_SRC";  _lu_val="$CFG_TLS_SERVER_KEY" ;;
        tls_server_ca)   _lu_src="$CFG_TLS_SERVER_CA_SRC";   _lu_val="$CFG_TLS_SERVER_CA" ;;
        tls_client_ca)   _lu_src="$CFG_TLS_CLIENT_CA_SRC";   _lu_val="$CFG_TLS_CLIENT_CA" ;;
        tls_client_cert) _lu_src="$CFG_TLS_CLIENT_CERT_SRC"; _lu_val="$CFG_TLS_CLIENT_CERT" ;;
        tls_client_key)  _lu_src="$CFG_TLS_CLIENT_KEY_SRC";  _lu_val="$CFG_TLS_CLIENT_KEY" ;;
        tls_insecure)
            _lu_src="$CFG_TLS_INSECURE_SRC"
            if [ "$CFG_TLS_INSECURE" = "1" ]; then
                _lu_val="true"
            else
                _lu_val="false"
            fi
            ;;
        encrypt)
            _lu_src="$CFG_ENCRYPT_SRC"
            if [ "$CFG_ENCRYPT" = "1" ]; then
                _lu_val="true"
            else
                _lu_val="false"
            fi
            ;;
    esac

    # Precedence: CLI (src=2 / CLI_UNSET_KEYS) > env (src=1 / ENV_UNSET_KEYS)
    if is_in_csv "$CLI_UNSET_KEYS" "$_lu_key"; then
        if [ "$_lu_src" = "2" ] && [ -n "$_lu_val" ]; then
            die "cannot both set and unset '${_lu_key}' on the command line"
        fi
        LU_ACTION="unset"
        return 0
    fi

    if [ "$_lu_src" = "2" ]; then
        if [ -z "$_lu_val" ]; then
            LU_ACTION="unset"
        else
            LU_ACTION="set"
            LU_VALUE="$_lu_val"
        fi
        return 0
    fi

    if is_in_csv "$ENV_UNSET_KEYS" "$_lu_key"; then
        LU_ACTION="unset"
        return 0
    fi

    if [ "$_lu_src" = "1" ] && [ -n "$_lu_val" ]; then
        LU_ACTION="set"
        LU_VALUE="$_lu_val"
    fi
}

validate_update_conflicts() {
    for _vc_k in \
        node_id token listen console mqtt mqtt_user mqtt_pass mqtt_prefix \
        root_dir dns log_level cors_origin tls_server_cert tls_server_key \
        tls_server_ca tls_client_ca tls_client_cert tls_client_key tls_insecure encrypt; do
        lookup_update_override "$_vc_k"
    done
}

has_any_config_change() {
    if [ "$ENV_UNSET_KEYS" != "," ] || [ "$CLI_UNSET_KEYS" != "," ]; then
        return 0
    fi
    for _hc_src in \
        "$CFG_NODE_ID_SRC" "$CFG_TOKEN_SRC" "$CFG_LISTEN_SRC" "$CFG_CONSOLE_SRC" \
        "$CFG_MQTT_SRC" "$CFG_MQTT_USER_SRC" "$CFG_MQTT_PASS_SRC" "$CFG_MQTT_PREFIX_SRC" \
        "$CFG_ROOT_DIR_SRC" "$CFG_DNS_SRC" "$CFG_LOG_LEVEL_SRC" "$CFG_CORS_ORIGIN_SRC" \
        "$CFG_TLS_SERVER_CERT_SRC" "$CFG_TLS_SERVER_KEY_SRC" "$CFG_TLS_SERVER_CA_SRC" \
        "$CFG_TLS_CLIENT_CA_SRC" "$CFG_TLS_CLIENT_CERT_SRC" "$CFG_TLS_CLIENT_KEY_SRC" \
        "$CFG_TLS_INSECURE_SRC" "$CFG_ENCRYPT_SRC"; do
        if [ "$_hc_src" != "0" ]; then
            return 0
        fi
    done
    return 1
}

restart_existing_service() {
    if [ "$INIT_SYSTEM" = "systemd" ]; then
        if [ -f "/etc/systemd/system/${SERVICE_NAME}.service" ]; then
            systemctl restart "${SERVICE_NAME}"
            sleep 1
            if systemctl is-active --quiet "${SERVICE_NAME}"; then
                log_info "restarted systemd service '${SERVICE_NAME}'"
            else
                log_warn "systemd service '${SERVICE_NAME}' is not active after restart; inspect logs with: journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
            fi
        else
            log_warn "systemd unit /etc/systemd/system/${SERVICE_NAME}.service not found; restart opslet manually"
        fi
    elif [ "$INIT_SYSTEM" = "procd" ]; then
        if [ -x "/etc/init.d/${SERVICE_NAME}" ]; then
            if "/etc/init.d/${SERVICE_NAME}" running >/dev/null 2>&1; then
                "/etc/init.d/${SERVICE_NAME}" restart
            else
                "/etc/init.d/${SERVICE_NAME}" start
            fi
            sleep 1
            if "/etc/init.d/${SERVICE_NAME}" running >/dev/null 2>&1; then
                log_info "restarted OpenWrt procd service '${SERVICE_NAME}'"
            else
                log_warn "OpenWrt procd service '${SERVICE_NAME}' is not running after restart; inspect logs with: logread -e opslet"
            fi
        else
            log_warn "OpenWrt init script /etc/init.d/${SERVICE_NAME} not found; restart opslet manually"
        fi
    elif [ "$(uname -s 2>/dev/null || printf 'unknown')" = "Darwin" ]; then
        log_info "macOS service registration (launchd) is not managed by install.sh; restart opslet manually to apply updated config"
    else
        log_warn "no supported init system (systemd/procd) detected; restart opslet manually to apply updated config"
    fi
}

do_update_config() {
    validate_update_conflicts

    if ! has_any_config_change; then
        log_info "no configuration changes specified; nothing to update"
        return 0
    fi

    if [ "$DRY_RUN" = "1" ]; then
        if [ -r "$CONFIG_PATH" ]; then
            if is_json_config "$CONFIG_PATH"; then
                die "--update-config only supports key=value config files; edit JSON ${CONFIG_PATH} manually or use --force-config"
            fi
        fi
        log_info "[dry-run] update-config plan:"
        log_info "  config:       ${CONFIG_PATH}"
        if [ ! -r "$CONFIG_PATH" ]; then
            log_info "  note:         cannot read ${CONFIG_PATH} without elevated privileges; format check skipped in dry-run"
        fi
        log_info "  backup:       ${CONFIG_PATH}.bak.<YYYYMMDDHHMMSS>"
        _du_printed_unset=","
        for _du_k in \
            node_id token listen console mqtt mqtt_user mqtt_pass mqtt_prefix \
            root_dir dns log_level cors_origin tls_server_cert tls_server_key \
            tls_server_ca tls_client_ca tls_client_cert tls_client_key tls_insecure encrypt; do
            lookup_update_override "$_du_k"
            if [ "$LU_ACTION" = "set" ]; then
                if [ "$_du_k" = "token" ] || [ "$_du_k" = "mqtt_pass" ]; then
                    log_info "  set ${_du_k} = <provided>"
                else
                    log_info "  set ${_du_k} = ${LU_VALUE}"
                fi
            elif [ "$LU_ACTION" = "unset" ]; then
                log_info "  unset ${_du_k}"
                _du_printed_unset="${_du_printed_unset}${_du_k},"
            fi
        done
        _du_extra="${ENV_UNSET_KEYS}${CLI_UNSET_KEYS#,}"
        _du_rest="${_du_extra#,}"
        while [ -n "$_du_rest" ]; do
            _du_uk="${_du_rest%%,*}"
            _du_rest="${_du_rest#*,}"
            if [ -n "$_du_uk" ] && ! is_in_csv "$_du_printed_unset" "$_du_uk"; then
                log_info "  unset ${_du_uk}"
                _du_printed_unset="${_du_printed_unset}${_du_uk},"
            fi
        done
        if [ "$MANAGE_SERVICE" = "1" ]; then
            if [ "$INIT_SYSTEM" = "none" ]; then
                if [ "$(uname -s 2>/dev/null || printf 'unknown')" = "Darwin" ]; then
                    log_info "  service:      skipped (macOS does not register a system service)"
                else
                    log_info "  service:      skipped (no supported init system detected)"
                fi
            else
                log_info "  service:      restart ${SERVICE_NAME} (${INIT_SYSTEM})"
            fi
        else
            log_info "  service:      skip restart (--no-service)"
        fi
        return 0
    fi

    _uc_dir="$(dirname "$CONFIG_PATH")"
    if [ "$(id -u)" -ne 0 ]; then
        if [ -d "$_uc_dir" ] && [ ! -x "$_uc_dir" ]; then
            require_root "access configuration directory ${_uc_dir}"
        fi
        if [ -e "$CONFIG_PATH" ] && { [ ! -r "$CONFIG_PATH" ] || [ ! -w "$CONFIG_PATH" ]; }; then
            require_root "update configuration file ${CONFIG_PATH}"
        fi
        if [ -d "$_uc_dir" ] && [ ! -w "$_uc_dir" ]; then
            require_root "write backup and updated config in ${_uc_dir}"
        fi
    fi
    if [ "$MANAGE_SERVICE" = "1" ] && [ "$INIT_SYSTEM" != "none" ]; then
        require_root "restart ${INIT_SYSTEM} service '${SERVICE_NAME}'"
    fi

    if [ ! -f "$CONFIG_PATH" ]; then
        die "config file not found: ${CONFIG_PATH}; run normal installation first"
    fi
    if is_json_config "$CONFIG_PATH"; then
        die "--update-config only supports key=value config files; edit JSON ${CONFIG_PATH} manually or use --force-config"
    fi

    TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d /tmp/opslet-install.XXXXXX)"
    chmod 0700 "$TMP_DIR"
    _mc_tmp="${TMP_DIR}/opslet.conf.merged"
    (umask 077 && : > "$_mc_tmp")

    _mc_seen=","
    _mc_line_no="0"
    while IFS= read -r _mc_line || [ -n "$_mc_line" ]; do
        _mc_line_no=$((_mc_line_no + 1))
        if [ "$_mc_line_no" -eq 1 ]; then
            _mc_line="${_mc_line#"$UTF8_BOM"}"
        fi
        _mc_line="${_mc_line%"$CR"}"
        _mc_trim="$(printf '%s' "$_mc_line" | sed 's/^[[:space:]]*//')"
        case "$_mc_trim" in
            ""|"#"*)
                printf '%s\n' "$_mc_line" >> "$_mc_tmp"
                ;;
            *"="*)
                _mc_k="$(printf '%s' "${_mc_trim%%=*}" | sed 's/[[:space:]]*$//')"
                lookup_update_override "$_mc_k"
                if [ "$LU_ACTION" = "unset" ]; then
                    _mc_seen="${_mc_seen}${_mc_k},"
                elif [ "$LU_ACTION" = "set" ]; then
                    case "$_mc_seen" in
                        *",${_mc_k},"*) ;;
                        *)
                            printf '%s = %s\n' "$_mc_k" "$(format_kv_value "$LU_VALUE")" >> "$_mc_tmp"
                            _mc_seen="${_mc_seen}${_mc_k},"
                            ;;
                    esac
                else
                    printf '%s\n' "$_mc_line" >> "$_mc_tmp"
                    _mc_seen="${_mc_seen}${_mc_k},"
                fi
                ;;
            *)
                printf '%s\n' "$_mc_line" >> "$_mc_tmp"
                ;;
        esac
    done < "$CONFIG_PATH"

    for _mc_k in \
        node_id token listen console mqtt mqtt_user mqtt_pass mqtt_prefix \
        root_dir dns log_level cors_origin tls_server_cert tls_server_key \
        tls_server_ca tls_client_ca tls_client_cert tls_client_key tls_insecure encrypt; do
        lookup_update_override "$_mc_k"
        if [ "$LU_ACTION" = "set" ]; then
            case "$_mc_seen" in
                *",${_mc_k},"*) ;;
                *)
                    printf '%s = %s\n' "$_mc_k" "$(format_kv_value "$LU_VALUE")" >> "$_mc_tmp"
                    _mc_seen="${_mc_seen}${_mc_k},"
                    ;;
            esac
        fi
    done

    _mc_tok="$(extract_kv_value "$_mc_tmp" "token")"
    if [ -z "$_mc_tok" ]; then
        die "resulting configuration has no token; opslet requires a non-empty token"
    fi

    resolve_config_ownership "update" "$CONFIG_PATH"
    backup_config_file "$CONFIG_PATH"
    harden_existing_backups "$CONFIG_PATH"
    stage_and_replace_config "$_mc_tmp" "$CONFIG_PATH"
    log_info "updated config file ${CONFIG_PATH}"

    if [ "$MANAGE_SERVICE" = "1" ]; then
        restart_existing_service
    fi
}

install_systemd_service() {
    _is_unit="/etc/systemd/system/${SERVICE_NAME}.service"
    _is_bin_q="$(systemd_quote "${BIN_DIR}/opslet")"
    _is_cfg_q="$(systemd_quote "${CONFIG_PATH}")"
    log_info "writing systemd service unit ${_is_unit} (user=${SERVICE_USER})"
    cat > "$_is_unit" <<EOF
[Unit]
Description=opslet remote agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_GROUP}
ExecStart=${_is_bin_q} -c ${_is_cfg_q}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "$_is_unit"
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || systemctl enable "${SERVICE_NAME}"
    systemctl restart "${SERVICE_NAME}"
    sleep 1
    if systemctl is-active --quiet "${SERVICE_NAME}"; then
        log_info "systemd service '${SERVICE_NAME}' is active"
    else
        log_warn "systemd service '${SERVICE_NAME}' is not active; inspect logs with: journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
    fi
}

install_procd_service() {
    _ip_init="/etc/init.d/${SERVICE_NAME}"
    _ip_bin_q="$(posix_quote "${BIN_DIR}/opslet")"
    _ip_cfg_q="$(posix_quote "${CONFIG_PATH}")"
    _ip_svc_q="$(posix_quote "${SERVICE_NAME}")"
    if [ "$SERVICE_USER" != "root" ]; then
        log_warn "--user '${SERVICE_USER}' is ignored under OpenWrt procd"
    fi
    log_info "writing OpenWrt procd init script ${_ip_init}"
    cat > "$_ip_init" <<EOF
#!/bin/sh /etc/rc.common

START=99
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command ${_ip_bin_q} -c ${_ip_cfg_q}
    procd_set_param respawn 3600 5 5
    procd_set_param stderr 1
    procd_close_instance
}

reload_service() {
    procd_send_signal ${_ip_svc_q} '' HUP
}
EOF
    chmod 0755 "$_ip_init"
    "$_ip_init" enable
    if "$_ip_init" running >/dev/null 2>&1; then
        "$_ip_init" restart
    else
        "$_ip_init" start
    fi
    sleep 1
    if "$_ip_init" running >/dev/null 2>&1; then
        log_info "OpenWrt procd service '${SERVICE_NAME}' is running"
    else
        log_warn "OpenWrt procd service '${SERVICE_NAME}' is not running; inspect logs with: logread -e opslet"
    fi
}

do_uninstall() {
    if [ "$DRY_RUN" = "1" ]; then
        log_info "[dry-run] uninstall plan:"
        log_info "  init system:  ${INIT_SYSTEM}"
        log_info "  service name: ${SERVICE_NAME}"
        log_info "  bin dir:      ${BIN_DIR}"
        log_info "  remove bins:  ${BIN_DIR}/opslet, ${BIN_DIR}/opsctl (if present)"
        if [ "$PURGE" = "1" ]; then
            log_info "  purge config: ${CONFIG_PATH}, ${CONFIG_PATH}.bak.* (and parent directory if empty)"
        else
            log_info "  keep config:  ${CONFIG_PATH}"
        fi
        return 0
    fi

    if [ "$INIT_SYSTEM" = "systemd" ] && [ -f "/etc/systemd/system/${SERVICE_NAME}.service" ]; then
        require_root "remove systemd service '${SERVICE_NAME}'"
        log_info "stopping and removing systemd service '${SERVICE_NAME}'"
        systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
        systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
        rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
        systemctl daemon-reload 2>/dev/null || true
    elif [ "$INIT_SYSTEM" = "procd" ] && [ -f "/etc/init.d/${SERVICE_NAME}" ]; then
        require_root "remove OpenWrt procd service '${SERVICE_NAME}'"
        log_info "stopping and removing OpenWrt procd service '${SERVICE_NAME}'"
        "/etc/init.d/${SERVICE_NAME}" stop 2>/dev/null || true
        "/etc/init.d/${SERVICE_NAME}" disable 2>/dev/null || true
        rm -f "/etc/init.d/${SERVICE_NAME}"
    fi

    for _du_bin in "${BIN_DIR}/opslet" "${BIN_DIR}/opsctl"; do
        if [ -e "$_du_bin" ]; then
            if [ ! -w "$(dirname "$_du_bin")" ]; then
                require_root "remove ${_du_bin}"
            fi
            rm -f "$_du_bin"
            log_info "removed ${_du_bin}"
        fi
    done

    if [ "$PURGE" = "1" ]; then
        _du_cfg_dir="$(dirname "$CONFIG_PATH")"
        if [ -d "$_du_cfg_dir" ] && [ ! -w "$_du_cfg_dir" ]; then
            require_root "purge ${CONFIG_PATH}"
        fi
        if [ -e "$CONFIG_PATH" ]; then
            rm -f "$CONFIG_PATH"
            log_info "removed config file ${CONFIG_PATH}"
        fi
        for _du_bak in "${CONFIG_PATH}.bak."*; do
            if [ -f "$_du_bak" ]; then
                rm -f "$_du_bak"
                log_info "removed config backup ${_du_bak}"
            fi
        done
        if [ -d "$_du_cfg_dir" ]; then
            rmdir "$_du_cfg_dir" 2>/dev/null || true
        fi
    elif [ -e "$CONFIG_PATH" ]; then
        log_info "kept existing config file ${CONFIG_PATH} (pass --purge to remove)"
    fi

    log_info "uninstall completed"
}

print_dry_run() {
    log_info "[dry-run] install plan:"
    log_info "  platform:      ${TARGET_OS}-${TARGET_ARCH}"
    log_info "  init system:   ${INIT_SYSTEM}"
    if [ -n "$ARCHIVE_PATH" ]; then
        log_info "  source:        local archive ${ARCHIVE_PATH}"
    else
        log_info "  source:        ${BASE_URL} (version=${VERSION})"
        if [ "$INSECURE" = "1" ]; then
            log_info "  https verify:  disabled (--insecure)"
        fi
        if [ "$SKIP_VERIFY" = "1" ]; then
            log_info "  verify:        skipped (--skip-verify)"
        else
            log_info "  verify:        SHA256SUMS.txt"
        fi
    fi
    log_info "  tls variant:   ${TLS_VARIANT}"
    log_info "  install agent: ${INSTALL_AGENT} -> ${BIN_DIR}/opslet"
    log_info "  install cli:   ${INSTALL_CLI} -> ${BIN_DIR}/opsctl"
    if [ "$INSTALL_AGENT" = "1" ]; then
        if [ -f "$CONFIG_PATH" ] && [ "$FORCE_CONFIG" != "1" ]; then
            log_info "  config:        preserve existing ${CONFIG_PATH}"
        else
            if [ -f "$CONFIG_PATH" ]; then
                log_info "  backup:        ${CONFIG_PATH}.bak.<YYYYMMDDHHMMSS>"
            fi
            log_info "  config:        write ${CONFIG_PATH}"
            if [ -n "$CFG_TOKEN" ]; then
                log_info "    token       = <provided>"
            elif [ -f "$CONFIG_PATH" ] && [ "$FORCE_CONFIG" = "1" ] && [ "$CFG_TOKEN_SRC" = "0" ]; then
                log_info "    token       = <inherit from existing config or auto-generate 64-hex>"
            else
                log_info "    token       = <auto-generated 64-hex>"
            fi
            if [ -n "$CFG_NODE_ID" ]; then log_info "    node_id     = ${CFG_NODE_ID}"; fi
            if [ -n "$CFG_LISTEN" ]; then log_info "    listen      = ${CFG_LISTEN}"; fi
            if [ -n "$CFG_CONSOLE" ]; then log_info "    console     = ${CFG_CONSOLE}"; fi
            if [ -n "$CFG_MQTT" ]; then log_info "    mqtt        = ${CFG_MQTT}"; fi
            if [ -n "$CFG_MQTT_USER" ]; then log_info "    mqtt_user   = ${CFG_MQTT_USER}"; fi
            if [ -n "$CFG_MQTT_PASS" ]; then log_info "    mqtt_pass   = <provided>"; fi
            if [ -n "$CFG_MQTT_PREFIX" ]; then log_info "    mqtt_prefix = ${CFG_MQTT_PREFIX}"; fi
            if [ -n "$CFG_ROOT_DIR" ]; then log_info "    root_dir    = ${CFG_ROOT_DIR}"; fi
            if [ -n "$CFG_DNS" ]; then log_info "    dns         = ${CFG_DNS}"; fi
            if [ -n "$CFG_LOG_LEVEL" ]; then log_info "    log_level   = ${CFG_LOG_LEVEL}"; fi
            if [ -n "$CFG_CORS_ORIGIN" ]; then log_info "    cors_origin = ${CFG_CORS_ORIGIN}"; fi
            if [ -n "$CFG_TLS_SERVER_CERT" ]; then log_info "    tls_server_cert = ${CFG_TLS_SERVER_CERT}"; fi
            if [ -n "$CFG_TLS_SERVER_KEY" ]; then log_info "    tls_server_key  = ${CFG_TLS_SERVER_KEY}"; fi
            if [ -n "$CFG_TLS_SERVER_CA" ]; then log_info "    tls_server_ca   = ${CFG_TLS_SERVER_CA}"; fi
            if [ -n "$CFG_TLS_CLIENT_CA" ]; then log_info "    tls_client_ca   = ${CFG_TLS_CLIENT_CA}"; fi
            if [ -n "$CFG_TLS_CLIENT_CERT" ]; then log_info "    tls_client_cert = ${CFG_TLS_CLIENT_CERT}"; fi
            if [ -n "$CFG_TLS_CLIENT_KEY" ]; then log_info "    tls_client_key  = ${CFG_TLS_CLIENT_KEY}"; fi
            if [ "$CFG_TLS_INSECURE_SRC" != "0" ]; then
                if [ "$CFG_TLS_INSECURE" = "1" ]; then
                    log_info "    tls_insecure    = true"
                else
                    log_info "    tls_insecure    = false"
                fi
            fi
            if [ "$CFG_ENCRYPT_SRC" != "0" ]; then
                if [ "$CFG_ENCRYPT" = "1" ]; then
                    log_info "    encrypt         = true"
                else
                    log_info "    encrypt         = false"
                fi
            fi
        fi
        if [ "$MANAGE_SERVICE" = "1" ]; then
            if [ "$INIT_SYSTEM" = "systemd" ]; then
                log_info "  service:       systemd ${SERVICE_NAME}.service (user=${SERVICE_USER})"
            elif [ "$INIT_SYSTEM" = "procd" ]; then
                log_info "  service:       OpenWrt /etc/init.d/${SERVICE_NAME}"
            elif [ "$TARGET_OS" = "darwin" ]; then
                log_info "  service:       skipped (macOS installs binaries/config only)"
            else
                log_info "  service:       skipped (no supported init system detected)"
            fi
        else
            log_info "  service:       disabled (--no-service)"
        fi
    fi
}

# --- Initialize defaults from environment variables ---

VERSION="${OPSLET_INSTALL_VERSION:-latest}"
TLS_VARIANT="${OPSLET_INSTALL_TLS:-builtin}"
INSTALL_AGENT="1"
_env_raw="${OPSLET_INSTALL_AGENT:-}"
if [ -n "$_env_raw" ]; then
    INSTALL_AGENT="$(parse_bool OPSLET_INSTALL_AGENT "$_env_raw")"
fi
INSTALL_CLI="0"
_env_raw="${OPSLET_INSTALL_CLI:-}"
if [ -n "$_env_raw" ]; then
    INSTALL_CLI="$(parse_bool OPSLET_INSTALL_CLI "$_env_raw")"
fi
BIN_DIR="${OPSLET_INSTALL_BIN_DIR:-}"
CONFIG_PATH="${OPSLET_INSTALL_CONFIG:-/etc/opslet/opslet.conf}"
UPDATE_CONFIG="0"
_env_raw="${OPSLET_INSTALL_UPDATE_CONFIG:-}"
if [ -n "$_env_raw" ]; then
    UPDATE_CONFIG="$(parse_bool OPSLET_INSTALL_UPDATE_CONFIG "$_env_raw")"
fi
ENV_UNSET_KEYS=","
CLI_UNSET_KEYS=","
_env_raw="${OPSLET_INSTALL_UNSET:-}"
if [ -n "$_env_raw" ]; then
    append_unset_list "env" "$_env_raw"
fi
FORCE_CONFIG="0"
_env_raw="${OPSLET_INSTALL_FORCE_CONFIG:-}"
if [ -n "$_env_raw" ]; then
    FORCE_CONFIG="$(parse_bool OPSLET_INSTALL_FORCE_CONFIG "$_env_raw")"
fi
MANAGE_SERVICE=""
_env_raw="${OPSLET_INSTALL_SERVICE:-}"
if [ -n "$_env_raw" ]; then
    MANAGE_SERVICE="$(parse_bool OPSLET_INSTALL_SERVICE "$_env_raw")"
fi
SERVICE_NAME="${OPSLET_INSTALL_SERVICE_NAME:-opslet}"
SERVICE_USER="${OPSLET_INSTALL_USER:-root}"
SERVICE_GROUP="root"
BASE_URL="${OPSLET_INSTALL_BASE_URL:-$DEFAULT_BASE_URL}"
ARCHIVE_PATH="${OPSLET_INSTALL_ARCHIVE:-}"
SKIP_VERIFY="0"
_env_raw="${OPSLET_INSTALL_SKIP_VERIFY:-}"
if [ -n "$_env_raw" ]; then
    SKIP_VERIFY="$(parse_bool OPSLET_INSTALL_SKIP_VERIFY "$_env_raw")"
fi
INSECURE="0"
_env_raw="${OPSLET_INSTALL_INSECURE:-}"
if [ -n "$_env_raw" ]; then
    INSECURE="$(parse_bool OPSLET_INSTALL_INSECURE "$_env_raw")"
fi
UNINSTALL="0"
_env_raw="${OPSLET_INSTALL_UNINSTALL:-}"
if [ -n "$_env_raw" ]; then
    UNINSTALL="$(parse_bool OPSLET_INSTALL_UNINSTALL "$_env_raw")"
fi
PURGE="0"
_env_raw="${OPSLET_INSTALL_PURGE:-}"
if [ -n "$_env_raw" ]; then
    PURGE="$(parse_bool OPSLET_INSTALL_PURGE "$_env_raw")"
fi
DRY_RUN="0"
_env_raw="${OPSLET_INSTALL_DRY_RUN:-}"
if [ -n "$_env_raw" ]; then
    DRY_RUN="$(parse_bool OPSLET_INSTALL_DRY_RUN "$_env_raw")"
fi

# Config sources: 0 = unset, 1 = environment variable, 2 = CLI option
CFG_TOKEN="${OPSLET_TOKEN:-}"; CFG_TOKEN_SRC="0"; if [ -n "$CFG_TOKEN" ]; then CFG_TOKEN_SRC="1"; fi
CFG_NODE_ID="${OPSLET_NODE_ID:-}"; CFG_NODE_ID_SRC="0"; if [ -n "$CFG_NODE_ID" ]; then CFG_NODE_ID_SRC="1"; fi
CFG_LISTEN="${OPSLET_LISTEN:-}"; CFG_LISTEN_SRC="0"; if [ -n "$CFG_LISTEN" ]; then CFG_LISTEN_SRC="1"; fi
CFG_CONSOLE="${OPSLET_CONSOLE:-}"; CFG_CONSOLE_SRC="0"; if [ -n "$CFG_CONSOLE" ]; then CFG_CONSOLE_SRC="1"; fi
CFG_MQTT="${OPSLET_MQTT:-}"; CFG_MQTT_SRC="0"; if [ -n "$CFG_MQTT" ]; then CFG_MQTT_SRC="1"; fi
CFG_MQTT_USER="${OPSLET_MQTT_USER:-}"; CFG_MQTT_USER_SRC="0"; if [ -n "$CFG_MQTT_USER" ]; then CFG_MQTT_USER_SRC="1"; fi
CFG_MQTT_PASS="${OPSLET_MQTT_PASS:-}"; CFG_MQTT_PASS_SRC="0"; if [ -n "$CFG_MQTT_PASS" ]; then CFG_MQTT_PASS_SRC="1"; fi
CFG_MQTT_PREFIX="${OPSLET_MQTT_PREFIX:-}"; CFG_MQTT_PREFIX_SRC="0"; if [ -n "$CFG_MQTT_PREFIX" ]; then CFG_MQTT_PREFIX_SRC="1"; fi
CFG_ROOT_DIR="${OPSLET_ROOT_DIR:-}"; CFG_ROOT_DIR_SRC="0"; if [ -n "$CFG_ROOT_DIR" ]; then CFG_ROOT_DIR_SRC="1"; fi
CFG_DNS="${OPSLET_DNS:-}"; CFG_DNS_SRC="0"; if [ -n "$CFG_DNS" ]; then CFG_DNS_SRC="1"; fi
CFG_LOG_LEVEL="${OPSLET_LOG_LEVEL:-}"; CFG_LOG_LEVEL_SRC="0"; if [ -n "$CFG_LOG_LEVEL" ]; then CFG_LOG_LEVEL_SRC="1"; fi
CFG_CORS_ORIGIN="${OPSLET_CORS_ORIGIN:-}"; CFG_CORS_ORIGIN_SRC="0"; if [ -n "$CFG_CORS_ORIGIN" ]; then CFG_CORS_ORIGIN_SRC="1"; fi
CFG_TLS_SERVER_CERT="${OPSLET_TLS_SERVER_CERT:-}"; CFG_TLS_SERVER_CERT_SRC="0"; if [ -n "$CFG_TLS_SERVER_CERT" ]; then CFG_TLS_SERVER_CERT_SRC="1"; fi
CFG_TLS_SERVER_KEY="${OPSLET_TLS_SERVER_KEY:-}"; CFG_TLS_SERVER_KEY_SRC="0"; if [ -n "$CFG_TLS_SERVER_KEY" ]; then CFG_TLS_SERVER_KEY_SRC="1"; fi
CFG_TLS_SERVER_CA="${OPSLET_TLS_SERVER_CA:-}"; CFG_TLS_SERVER_CA_SRC="0"; if [ -n "$CFG_TLS_SERVER_CA" ]; then CFG_TLS_SERVER_CA_SRC="1"; fi
CFG_TLS_CLIENT_CA="${OPSLET_TLS_CLIENT_CA:-}"; CFG_TLS_CLIENT_CA_SRC="0"; if [ -n "$CFG_TLS_CLIENT_CA" ]; then CFG_TLS_CLIENT_CA_SRC="1"; fi
CFG_TLS_CLIENT_CERT="${OPSLET_TLS_CLIENT_CERT:-}"; CFG_TLS_CLIENT_CERT_SRC="0"; if [ -n "$CFG_TLS_CLIENT_CERT" ]; then CFG_TLS_CLIENT_CERT_SRC="1"; fi
CFG_TLS_CLIENT_KEY="${OPSLET_TLS_CLIENT_KEY:-}"; CFG_TLS_CLIENT_KEY_SRC="0"; if [ -n "$CFG_TLS_CLIENT_KEY" ]; then CFG_TLS_CLIENT_KEY_SRC="1"; fi
CFG_TLS_INSECURE="0"
CFG_TLS_INSECURE_SRC="0"
_env_raw="${OPSLET_TLS_INSECURE:-}"
if [ -n "$_env_raw" ]; then
    CFG_TLS_INSECURE="$(parse_bool OPSLET_TLS_INSECURE "$_env_raw")"
    CFG_TLS_INSECURE_SRC="1"
fi
CFG_ENCRYPT="0"
CFG_ENCRYPT_SRC="0"
CLI_ENCRYPT_ON="0"
CLI_ENCRYPT_OFF="0"
_env_raw="${OPSLET_ENCRYPT:-}"
if [ -n "$_env_raw" ]; then
    CFG_ENCRYPT="$(parse_bool OPSLET_ENCRYPT "$_env_raw")"
    CFG_ENCRYPT_SRC="1"
fi

# --- Parse CLI arguments (override environment variables) ---

require_arg() {
    if [ "$2" -lt 2 ]; then
        die "option $1 requires a value"
    fi
}

reject_flag_value() {
    if [ "$2" = "1" ]; then
        die "option $1 does not take a value"
    fi
}

while [ "$#" -gt 0 ]; do
    _opt="$1"
    _has_eq="0"
    _val=""
    case "$_opt" in
        --*=*)
            _val="${_opt#*=}"
            _opt="${_opt%%=*}"
            _has_eq="1"
            ;;
    esac

    case "$_opt" in
        -h|--help)
            reject_flag_value "$_opt" "$_has_eq"
            print_help
            exit 0
            ;;
        --version)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            VERSION="$_val"
            ;;
        --tls)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            TLS_VARIANT="$_val"
            ;;
        --install-agent)
            reject_flag_value "$_opt" "$_has_eq"
            INSTALL_AGENT="1"
            ;;
        --no-agent)
            reject_flag_value "$_opt" "$_has_eq"
            INSTALL_AGENT="0"
            ;;
        --install-cli)
            reject_flag_value "$_opt" "$_has_eq"
            INSTALL_CLI="1"
            ;;
        --no-cli)
            reject_flag_value "$_opt" "$_has_eq"
            INSTALL_CLI="0"
            ;;
        --bin-dir)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            BIN_DIR="$_val"
            ;;
        --config)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CONFIG_PATH="$_val"
            ;;
        --update-config)
            reject_flag_value "$_opt" "$_has_eq"
            UPDATE_CONFIG="1"
            ;;
        --unset)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            append_unset_list "cli" "$_val"
            ;;
        --force-config)
            reject_flag_value "$_opt" "$_has_eq"
            FORCE_CONFIG="1"
            ;;
        --service)
            reject_flag_value "$_opt" "$_has_eq"
            MANAGE_SERVICE="1"
            ;;
        --no-service)
            reject_flag_value "$_opt" "$_has_eq"
            MANAGE_SERVICE="0"
            ;;
        --service-name)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            SERVICE_NAME="$_val"
            ;;
        --user)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            SERVICE_USER="$_val"
            ;;
        --base-url)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            BASE_URL="$_val"
            ;;
        --archive)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            ARCHIVE_PATH="$_val"
            ;;
        --skip-verify)
            reject_flag_value "$_opt" "$_has_eq"
            SKIP_VERIFY="1"
            ;;
        --insecure)
            reject_flag_value "$_opt" "$_has_eq"
            INSECURE="1"
            ;;
        --uninstall)
            reject_flag_value "$_opt" "$_has_eq"
            UNINSTALL="1"
            ;;
        --purge)
            reject_flag_value "$_opt" "$_has_eq"
            PURGE="1"
            ;;
        --dry-run)
            reject_flag_value "$_opt" "$_has_eq"
            DRY_RUN="1"
            ;;
        --token)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_TOKEN="$_val"; CFG_TOKEN_SRC="2"
            ;;
        --id|--node-id)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_NODE_ID="$_val"; CFG_NODE_ID_SRC="2"
            ;;
        --listen)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_LISTEN="$_val"; CFG_LISTEN_SRC="2"
            ;;
        --console)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_CONSOLE="$_val"; CFG_CONSOLE_SRC="2"
            ;;
        --mqtt)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_MQTT="$_val"; CFG_MQTT_SRC="2"
            ;;
        --mqtt-user)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_MQTT_USER="$_val"; CFG_MQTT_USER_SRC="2"
            ;;
        --mqtt-pass)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_MQTT_PASS="$_val"; CFG_MQTT_PASS_SRC="2"
            ;;
        --mqtt-prefix)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_MQTT_PREFIX="$_val"; CFG_MQTT_PREFIX_SRC="2"
            ;;
        --root-dir)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_ROOT_DIR="$_val"; CFG_ROOT_DIR_SRC="2"
            ;;
        --dns)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_DNS="$_val"; CFG_DNS_SRC="2"
            ;;
        --log-level)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_LOG_LEVEL="$_val"; CFG_LOG_LEVEL_SRC="2"
            ;;
        --cors-origin)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_CORS_ORIGIN="$_val"; CFG_CORS_ORIGIN_SRC="2"
            ;;
        --tls-server-cert)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_TLS_SERVER_CERT="$_val"; CFG_TLS_SERVER_CERT_SRC="2"
            ;;
        --tls-server-key)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_TLS_SERVER_KEY="$_val"; CFG_TLS_SERVER_KEY_SRC="2"
            ;;
        --tls-server-ca)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_TLS_SERVER_CA="$_val"; CFG_TLS_SERVER_CA_SRC="2"
            ;;
        --tls-client-ca)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_TLS_CLIENT_CA="$_val"; CFG_TLS_CLIENT_CA_SRC="2"
            ;;
        --tls-client-cert)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_TLS_CLIENT_CERT="$_val"; CFG_TLS_CLIENT_CERT_SRC="2"
            ;;
        --tls-client-key)
            if [ "$_has_eq" = "0" ]; then require_arg "$_opt" "$#"; _val="$2"; shift; fi
            CFG_TLS_CLIENT_KEY="$_val"; CFG_TLS_CLIENT_KEY_SRC="2"
            ;;
        --tls-insecure)
            reject_flag_value "$_opt" "$_has_eq"
            CFG_TLS_INSECURE="1"
            CFG_TLS_INSECURE_SRC="2"
            ;;
        --no-tls-insecure)
            reject_flag_value "$_opt" "$_has_eq"
            CFG_TLS_INSECURE="0"
            CFG_TLS_INSECURE_SRC="2"
            ;;
        --encrypt)
            reject_flag_value "$_opt" "$_has_eq"
            CLI_ENCRYPT_ON="1"
            CFG_ENCRYPT="1"
            CFG_ENCRYPT_SRC="2"
            ;;
        --no-encrypt)
            reject_flag_value "$_opt" "$_has_eq"
            CLI_ENCRYPT_OFF="1"
            CFG_ENCRYPT="0"
            CFG_ENCRYPT_SRC="2"
            ;;
        *)
            die "unknown option: $1 (use --help for usage)"
            ;;
    esac
    shift
done

# --- Normalize and validate inputs ---

detect_init_system

if [ -z "$BIN_DIR" ]; then
    if [ "$INIT_SYSTEM" = "procd" ]; then
        BIN_DIR="/usr/bin"
    else
        BIN_DIR="/usr/local/bin"
    fi
fi

check_non_empty "--bin-dir" "$BIN_DIR"
check_non_empty "--config" "$CONFIG_PATH"
check_no_crlf "--bin-dir" "$BIN_DIR"
check_no_crlf "--config" "$CONFIG_PATH"
validate_identifier "service name" "$SERVICE_NAME"
validate_identifier "service user" "$SERVICE_USER"

if [ "$UNINSTALL" = "1" ] && [ "$UPDATE_CONFIG" = "1" ]; then
    die "cannot combine --uninstall with --update-config"
fi
if [ "$CLI_ENCRYPT_ON" = "1" ] && [ "$CLI_ENCRYPT_OFF" = "1" ]; then
    die "cannot specify both --encrypt and --no-encrypt"
fi
if [ "$UPDATE_CONFIG" = "1" ] && [ "$FORCE_CONFIG" = "1" ]; then
    die "cannot combine --update-config with --force-config"
fi

if [ "$UNINSTALL" = "1" ]; then
    do_uninstall
    exit 0
fi

check_no_crlf "token" "$CFG_TOKEN"
check_no_crlf "node_id" "$CFG_NODE_ID"
check_no_crlf "listen" "$CFG_LISTEN"
check_no_crlf "console" "$CFG_CONSOLE"
check_no_crlf "mqtt" "$CFG_MQTT"
check_no_crlf "mqtt_user" "$CFG_MQTT_USER"
check_no_crlf "mqtt_pass" "$CFG_MQTT_PASS"
check_no_crlf "mqtt_prefix" "$CFG_MQTT_PREFIX"
check_no_crlf "root_dir" "$CFG_ROOT_DIR"
check_no_crlf "dns" "$CFG_DNS"
check_no_crlf "log_level" "$CFG_LOG_LEVEL"
check_no_crlf "cors_origin" "$CFG_CORS_ORIGIN"
check_no_crlf "tls_server_cert" "$CFG_TLS_SERVER_CERT"
check_no_crlf "tls_server_key" "$CFG_TLS_SERVER_KEY"
check_no_crlf "tls_server_ca" "$CFG_TLS_SERVER_CA"
check_no_crlf "tls_client_ca" "$CFG_TLS_CLIENT_CA"
check_no_crlf "tls_client_cert" "$CFG_TLS_CLIENT_CERT"
check_no_crlf "tls_client_key" "$CFG_TLS_CLIENT_KEY"

if [ "$UPDATE_CONFIG" = "1" ]; then
    if [ -z "$MANAGE_SERVICE" ]; then
        MANAGE_SERVICE="1"
    fi
    do_update_config
    exit 0
fi

if [ "$ENV_UNSET_KEYS" != "," ] || [ "$CLI_UNSET_KEYS" != "," ]; then
    log_warn "--unset is only used with --update-config; ignoring"
fi

detect_platform

check_non_empty "--version" "$VERSION"
while [ "${BASE_URL%/}" != "$BASE_URL" ]; do
    BASE_URL="${BASE_URL%/}"
done
check_non_empty "--base-url" "$BASE_URL"
check_no_crlf "--version" "$VERSION"
validate_version_tag "--version" "$VERSION"
check_no_crlf "--base-url" "$BASE_URL"
validate_http_url "--base-url" "$BASE_URL"
check_no_crlf "--archive" "$ARCHIVE_PATH"

TLS_VARIANT="$(to_lower "$TLS_VARIANT")"
case "$TLS_VARIANT" in
    none|builtin|mbedtls) ;;
    *)
        die "invalid --tls variant '${TLS_VARIANT}' (expected none, builtin, or mbedtls)"
        ;;
esac

if [ "$INSTALL_AGENT" != "1" ] && [ "$INSTALL_CLI" != "1" ]; then
    die "nothing to install: both opslet agent and opsctl CLI are disabled"
fi

if [ -z "$MANAGE_SERVICE" ]; then
    if [ "$INSTALL_AGENT" = "1" ]; then
        MANAGE_SERVICE="1"
    else
        MANAGE_SERVICE="0"
    fi
elif [ "$INSTALL_AGENT" != "1" ] && [ "$MANAGE_SERVICE" = "1" ]; then
    log_warn "ignoring --service because opslet agent installation is disabled"
    MANAGE_SERVICE="0"
fi

if [ "$MANAGE_SERVICE" = "1" ] && [ "$INIT_SYSTEM" != "none" ]; then
    case "$BIN_DIR" in
        /*) ;;
        *) die "--bin-dir must be an absolute path when service management is enabled" ;;
    esac
    case "$CONFIG_PATH" in
        /*) ;;
        *) die "--config must be an absolute path when service management is enabled" ;;
    esac
fi

if [ -z "$CFG_LISTEN" ] && [ -z "$CFG_CONSOLE" ] && [ -z "$CFG_MQTT" ]; then
    CFG_LISTEN="$DEFAULT_LISTEN_ADDR"
fi

if [ "$DRY_RUN" = "1" ]; then
    print_dry_run
    exit 0
fi

# --- Check runtime prerequisites & privileges ---

if ! command -v tar >/dev/null 2>&1; then
    die "tar is required to extract release archives"
fi

if [ "$MANAGE_SERVICE" = "1" ] && [ "$INIT_SYSTEM" != "none" ]; then
    require_root "register and start ${INIT_SYSTEM} service '${SERVICE_NAME}'"
fi

if [ -d "$BIN_DIR" ]; then
    if [ ! -w "$BIN_DIR" ]; then
        require_root "install binaries into ${BIN_DIR}"
    fi
else
    _parent_dir="$(dirname "$BIN_DIR")"
    while [ ! -d "$_parent_dir" ] && [ "$_parent_dir" != "/" ]; do
        _parent_dir="$(dirname "$_parent_dir")"
    done
    if [ ! -w "$_parent_dir" ]; then
        require_root "create ${BIN_DIR}"
    fi
fi

if [ "$INSTALL_AGENT" = "1" ]; then
    if [ ! -f "$CONFIG_PATH" ] || [ "$FORCE_CONFIG" = "1" ]; then
        _cfg_parent="$(dirname "$CONFIG_PATH")"
        while [ ! -d "$_cfg_parent" ] && [ "$_cfg_parent" != "/" ]; do
            _cfg_parent="$(dirname "$_cfg_parent")"
        done
        if [ ! -w "$_cfg_parent" ]; then
            require_root "write configuration to ${CONFIG_PATH}"
        fi
    fi
    if [ "$FORCE_CONFIG" = "1" ] && [ -e "$CONFIG_PATH" ] && [ ! -r "$CONFIG_PATH" ]; then
        require_root "read existing configuration ${CONFIG_PATH}"
    fi
fi

# --- Obtain and verify release archive ---

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d /tmp/opslet-install.XXXXXX)"
chmod 0700 "$TMP_DIR"
EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"

if [ -n "$ARCHIVE_PATH" ]; then
    if [ ! -f "$ARCHIVE_PATH" ]; then
        die "local archive not found: ${ARCHIVE_PATH}"
    fi
    ARCHIVE_FILE="$ARCHIVE_PATH"
    log_warn "installing from local archive ${ARCHIVE_FILE}; skipping remote SHA256SUMS.txt verification"
else
    detect_downloader
    if [ "$INSECURE" = "1" ]; then
        log_warn "HTTPS certificate verification is disabled (--insecure)"
    fi
    if [ "$VERSION" = "latest" ]; then
        resolve_latest_version
    else
        RESOLVED_VERSION="$VERSION"
    fi
    validate_version_tag "resolved version" "$RESOLVED_VERSION"
    ARCHIVE_NAME="opslet-${RESOLVED_VERSION}-${TARGET_OS}-${TARGET_ARCH}.tar.gz"
    ARCHIVE_URL="${BASE_URL}/download/${RESOLVED_VERSION}/${ARCHIVE_NAME}"
    SUMS_URL="${BASE_URL}/download/${RESOLVED_VERSION}/SHA256SUMS.txt"
    ARCHIVE_FILE="${TMP_DIR}/${ARCHIVE_NAME}"
    SUMS_FILE="${TMP_DIR}/SHA256SUMS.txt"

    log_info "downloading ${ARCHIVE_URL}"
    download_file "$ARCHIVE_URL" "$ARCHIVE_FILE"

    if [ "$SKIP_VERIFY" = "1" ]; then
        log_warn "skipping SHA-256 verification (--skip-verify)"
    else
        log_info "downloading ${SUMS_URL}"
        download_file "$SUMS_URL" "$SUMS_FILE"
        verify_checksum "$ARCHIVE_FILE" "$ARCHIVE_NAME" "$SUMS_FILE"
    fi
fi

log_info "extracting archive"
tar -xzf "$ARCHIVE_FILE" -C "$EXTRACT_DIR" || die "failed to extract ${ARCHIVE_FILE}"

# --- Install binaries atomically ---

if [ "$INSTALL_AGENT" = "1" ]; then
    AGENT_MEMBER="opslet-${TARGET_OS}-${TARGET_ARCH}-tls-${TLS_VARIANT}"
    if ! AGENT_SRC="$(find_archive_member "$EXTRACT_DIR" "$AGENT_MEMBER")"; then
        die "expected agent binary '${AGENT_MEMBER}' not found in archive"
    fi
    atomic_install_binary "$AGENT_SRC" "${BIN_DIR}/opslet"
    log_info "installed opslet (${TLS_VARIANT}) to ${BIN_DIR}/opslet"
fi

if [ "$INSTALL_CLI" = "1" ]; then
    if ! CLI_SRC="$(find_archive_member "$EXTRACT_DIR" "opsctl")"; then
        die "expected CLI binary 'opsctl' not found in archive"
    fi
    atomic_install_binary "$CLI_SRC" "${BIN_DIR}/opsctl"
    log_info "installed opsctl to ${BIN_DIR}/opsctl"
fi

# --- Write or preserve config file ---

GENERATED_TOKEN=""
CONFIG_ACTION=""
if [ "$INSTALL_AGENT" = "1" ]; then
    if [ "$MANAGE_SERVICE" = "1" ] && [ "$INIT_SYSTEM" = "systemd" ]; then
        ensure_service_user "$SERVICE_USER"
    fi
    resolve_config_ownership "install" "$CONFIG_PATH"

    if [ -f "$CONFIG_PATH" ] && [ "$FORCE_CONFIG" != "1" ]; then
        CONFIG_ACTION="preserved"
        if [ "$(id -u)" -eq 0 ] || [ -w "$CONFIG_PATH" ]; then
            harden_existing_config "$CONFIG_PATH"
        fi
        log_info "preserving existing config file ${CONFIG_PATH} (pass --update-config or --force-config to modify)"
    else
        if [ -f "$CONFIG_PATH" ]; then
            if [ "$CFG_TOKEN_SRC" = "0" ]; then
                if is_json_config "$CONFIG_PATH"; then
                    log_warn "existing config ${CONFIG_PATH} is JSON; cannot inherit token automatically, generating a new random token"
                else
                    _old_tok="$(extract_kv_value "$CONFIG_PATH" "token")"
                    if [ -n "$_old_tok" ]; then
                        CFG_TOKEN="$_old_tok"
                        log_info "reusing existing token from ${CONFIG_PATH}"
                    fi
                fi
            fi
            backup_config_file "$CONFIG_PATH"
            harden_existing_backups "$CONFIG_PATH"
        fi
        if [ -z "$CFG_TOKEN" ]; then
            GENERATED_TOKEN="$(generate_random_token)"
            CFG_TOKEN="$GENERATED_TOKEN"
        fi
        write_config_file "$CONFIG_PATH"
        CONFIG_ACTION="written"
        log_info "wrote config file ${CONFIG_PATH}"
    fi
fi

# --- Register and start service ---

if [ "$INSTALL_AGENT" = "1" ] && [ "$MANAGE_SERVICE" = "1" ]; then
    if [ "$INIT_SYSTEM" = "systemd" ]; then
        install_systemd_service
    elif [ "$INIT_SYSTEM" = "procd" ]; then
        install_procd_service
    elif [ "$TARGET_OS" = "darwin" ]; then
        log_info "macOS service registration (launchd) is not managed by install.sh; start manually with: ${BIN_DIR}/opslet -c ${CONFIG_PATH}"
    else
        log_warn "no supported init system (systemd/procd) detected; start manually with: ${BIN_DIR}/opslet -c ${CONFIG_PATH}"
    fi
fi

# --- Post-install verification & summary ---

if [ "$INSTALL_AGENT" = "1" ]; then
    AGENT_VER="$(env -i PATH="$PATH" HOME="${HOME:-/tmp}" "${BIN_DIR}/opslet" --version 2>/dev/null || true)"
    if [ -n "$AGENT_VER" ]; then
        log_info "agent version: ${AGENT_VER}"
    fi
fi

if [ "$INSTALL_CLI" = "1" ]; then
    CLI_VER="$(env -i PATH="$PATH" HOME="${HOME:-/tmp}" "${BIN_DIR}/opsctl" --version 2>/dev/null || true)"
    if [ -n "$CLI_VER" ]; then
        log_info "cli version:   ${CLI_VER}"
    fi
fi

log_info "installation complete"
if [ "$INSTALL_AGENT" = "1" ]; then
    log_info "config path:   ${CONFIG_PATH} (${CONFIG_ACTION})"
    if [ "$MANAGE_SERVICE" = "1" ] && [ "$INIT_SYSTEM" = "systemd" ]; then
        log_info "service cmds:  systemctl status ${SERVICE_NAME} | journalctl -u ${SERVICE_NAME} -f"
    elif [ "$MANAGE_SERVICE" = "1" ] && [ "$INIT_SYSTEM" = "procd" ]; then
        log_info "service cmds:  /etc/init.d/${SERVICE_NAME} status | logread -e opslet"
    fi
    if [ -n "$GENERATED_TOKEN" ]; then
        printf '\n'
        log_info "generated random token (saved to ${CONFIG_PATH}, shown once):"
        printf '  %s\n' "$GENERATED_TOKEN"
    fi
fi
