/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "args.h"

#include "opslet/fmt.h"
#include "opslet/conf.h"
#include "opslet/config_defs.h"
#include "opslet/dns.h"
#include "opslet/pal.h"
#include "opslet/sec.h"
#include "opslet/util.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static void set_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf != NULL && err_cap > 0u) {
        opslet_snprintf(err_buf, err_cap, "%s", msg != NULL ? msg : "invalid arguments");
    }
}

OPSLET_PRINTF_ATTR(3, 4)
static void set_errf(char *err_buf, size_t err_cap, const char *fmt, ...) {
    va_list ap;
    if (err_buf == NULL || err_cap == 0u) {
        return;
    }
    va_start(ap, fmt);
    opslet_vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

static int copy_cstr_opt(char *dst, size_t cap, const char *val, const char *opt_name,
                         char *err_buf, size_t err_cap) {
    if (opslet_str_copy(dst, cap, val) != 0) {
        set_errf(err_buf, err_cap, "value for %s is too long", opt_name);
        return -1;
    }
    return 0;
}

int cli_parse_octal_mode(const char *s, uint32_t *out) {
    char *end = NULL;
    unsigned long v;
    size_t i;
    if (s == NULL || s[0] == '\0') {
        return -1;
    }
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '7') {
            return -1;
        }
    }
    errno = 0;
    v = strtoul(s, &end, 8);
    if (errno != 0 || end == s || *end != '\0' || v > 07777UL) {
        return -1;
    }
    *out = (uint32_t) v;
    return 0;
}

static int parse_proto_str(const char *s, cli_proto_t *out) {
    if (s == NULL || s[0] == '\0' || strcmp(s, "auto") == 0) {
        *out = CLI_PROTO_AUTO;
        return 0;
    }
    if (strcmp(s, "http") == 0) {
        *out = CLI_PROTO_HTTP;
        return 0;
    }
    if (strcmp(s, "ws") == 0) {
        *out = CLI_PROTO_WS;
        return 0;
    }
    if (strcmp(s, "mqtt") == 0) {
        *out = CLI_PROTO_MQTT;
        return 0;
    }
    return -1;
}

static int add_env_pair(cli_args_t *args, const char *kv, char *err_buf, size_t err_cap) {
    const char *eq;
    size_t klen;
    size_t vlen;
    size_t i;
    char *kcopy;
    char *vcopy;

    if (kv == NULL || kv[0] == '\0') {
        set_err(err_buf, err_cap, "invalid -e/--env value (expected KEY=VAL)");
        return -1;
    }
    eq = strchr(kv, '=');
    if (eq == NULL || eq == kv) {
        set_err(err_buf, err_cap, "invalid -e/--env value (expected KEY=VAL)");
        return -1;
    }

    klen = (size_t) (eq - kv);
    vlen = strlen(eq + 1);

    /* Replace if key already present */
    for (i = 0; i < args->env_count; i++) {
        if (strlen(args->envs[i].key) == klen && memcmp(args->envs[i].key, kv, klen) == 0) {
            vcopy = (char *) malloc(vlen + 1u);
            if (vcopy == NULL) {
                set_err(err_buf, err_cap, "out of memory");
                return -1;
            }
            memcpy(vcopy, eq + 1, vlen + 1u);
            free(args->envs[i].val);
            args->envs[i].val = vcopy;
            return 0;
        }
    }

    if (args->env_count >= CLI_MAX_ENV_PAIRS) {
        set_err(err_buf, err_cap, "too many -e/--env entries");
        return -1;
    }

    kcopy = (char *) malloc(klen + 1u);
    vcopy = (char *) malloc(vlen + 1u);
    if (kcopy == NULL || vcopy == NULL) {
        free(kcopy);
        free(vcopy);
        set_err(err_buf, err_cap, "out of memory");
        return -1;
    }
    memcpy(kcopy, kv, klen);
    kcopy[klen] = '\0';
    memcpy(vcopy, eq + 1, vlen + 1u);
    args->envs[args->env_count].key = kcopy;
    args->envs[args->env_count].val = vcopy;
    args->env_count++;
    return 0;
}

static bool arg_needs_shell_quote(const char *s) {
    size_t i;
    if (s == NULL || s[0] == '\0') {
        return true;
    }
    for (i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char) s[i];
        bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '_' || c == '.' ||
                    c == '/' || c == ':' || c == '=' || c == '+' ||
                    c == '-' || c == '@' || c == ',' || c == '%';
        if (!safe) {
            return true;
        }
    }
    return false;
}

static char *join_exec_argv(int count, char **words) {
    size_t cap = 64u;
    size_t len = 0u;
    char *out;
    int i;

    if (count <= 0 || words == NULL) {
        return NULL;
    }

    /* Single argument: pass through verbatim so shell syntax (pipes, &&, $VAR) works */
    if (count == 1) {
        size_t slen = strlen(words[0]);
        out = (char *) malloc(slen + 1u);
        if (out == NULL) {
            return NULL;
        }
        memcpy(out, words[0], slen + 1u);
        return out;
    }

    out = (char *) malloc(cap);
    if (out == NULL) {
        return NULL;
    }

    for (i = 0; i < count; i++) {
        const char *w = words[i] != NULL ? words[i] : "";
        bool quote = arg_needs_shell_quote(w);
        size_t wlen = strlen(w);
        /* Worst case: every char is '\'' -> 4 bytes each, plus quotes and space */
        size_t need = len + 1u + 2u + wlen * 4u + 1u;
        if (need > cap) {
            char *grown;
            while (cap < need) {
                cap *= 2u;
            }
            grown = (char *) realloc(out, cap);
            if (grown == NULL) {
                free(out);
                return NULL;
            }
            out = grown;
        }
        if (i > 0) {
            out[len++] = ' ';
        }
        if (!quote) {
            memcpy(out + len, w, wlen);
            len += wlen;
        } else {
            size_t j;
            out[len++] = '\'';
            for (j = 0; j < wlen; j++) {
                if (w[j] == '\'') {
                    memcpy(out + len, "'\\''", 4u);
                    len += 4u;
                } else {
                    out[len++] = w[j];
                }
            }
            out[len++] = '\'';
        }
    }

    out[len] = '\0';
    return out;
}

static bool match_opt_val(const char *arg, const char *short_opt, const char *long_opt,
                          int *idx, int argc, char **argv, const char **out_val,
                          bool *missing_val) {
    *missing_val = false;
    *out_val = NULL;

    if (short_opt != NULL && strcmp(arg, short_opt) == 0) {
        if (*idx + 1 >= argc) {
            *missing_val = true;
            return true;
        }
        *out_val = argv[++(*idx)];
        return true;
    }
    if (long_opt != NULL) {
        size_t llen = strlen(long_opt);
        if (strcmp(arg, long_opt) == 0) {
            if (*idx + 1 >= argc) {
                *missing_val = true;
                return true;
            }
            *out_val = argv[++(*idx)];
            return true;
        }
        if (strncmp(arg, long_opt, llen) == 0 && arg[llen] == '=') {
            *out_val = arg + llen + 1u;
            return true;
        }
    }
    return false;
}

typedef enum {
    COPT_STR = 0,
    COPT_PROTO,
    COPT_TIMEOUT,
    COPT_BOOL,
    COPT_LOG_LEVEL,
} cli_opt_kind_t;

enum {
    COPT_F_WIPE_SECRET = 1u << 0,
    COPT_F_MQTT_ONLY   = 1u << 1,
};

typedef struct {
    char     cfg_key[14];
    char     short_opt;
    uint8_t  kind;
    uint16_t offset;
    uint16_t cap;
    uint16_t flag_offset;
    uint8_t  flags;
} cli_opt_spec_t;

#define COPT_STR_SPEC(sopt, key, field, ovf_field, flg) \
    { key, (sopt), COPT_STR, \
      (uint16_t) offsetof(cli_args_t, field), \
      (uint16_t) sizeof(((cli_args_t *) 0)->field), \
      (uint16_t) offsetof(cli_args_t, ovf_field), \
      (flg) }

/* Pointer-free descriptor table (pure .rodata, zero PIE relocations).
 * Long CLI flag derives from "--" + cfg_key ('_' -> '-');
 * env var name derives from "OPSLET_" + uppercase(cfg_key). */
static const cli_opt_spec_t g_cli_opts[] = {
    COPT_STR_SPEC('H', "host", host, host_overflow, COPT_F_WIPE_SECRET),
    COPT_STR_SPEC('t', "token", token, token_overflow, COPT_F_WIPE_SECRET),
    { "proto", '\0', COPT_PROTO,
      (uint16_t) offsetof(cli_args_t, proto), 0u,
      (uint16_t) offsetof(cli_args_t, proto_env_invalid), 0u },
    { "timeout", '\0', COPT_TIMEOUT,
      (uint16_t) offsetof(cli_args_t, timeout_sec), 0u,
      (uint16_t) offsetof(cli_args_t, timeout_env_invalid), 0u },
    COPT_STR_SPEC('\0', "tls_ca", tls_ca, tls_ca_overflow, 0u),
    COPT_STR_SPEC('\0', "tls_cert", tls_cert, tls_cert_overflow, 0u),
    COPT_STR_SPEC('\0', "tls_key", tls_key, tls_key_overflow, 0u),
    COPT_STR_SPEC('n', "node_id", node_id, node_id_overflow, COPT_F_MQTT_ONLY),
    COPT_STR_SPEC('\0', "mqtt_prefix", mqtt_prefix, mqtt_prefix_overflow, COPT_F_MQTT_ONLY),
    COPT_STR_SPEC('\0', "mqtt_user", mqtt_user, mqtt_user_overflow, COPT_F_MQTT_ONLY),
    COPT_STR_SPEC('\0', "mqtt_pass", mqtt_pass, mqtt_pass_overflow,
                  (uint8_t) (COPT_F_WIPE_SECRET | COPT_F_MQTT_ONLY)),
    { "tls_insecure", '\0', COPT_BOOL,
      (uint16_t) offsetof(cli_args_t, tls_insecure), 0u, 0u, 0u },
    { "encrypt", '\0', COPT_BOOL,
      (uint16_t) offsetof(cli_args_t, encrypt), 0u, 0u, 0u },
    COPT_STR_SPEC('\0', "dns", dns_server, dns_overflow, 0u),
    { "log_level", '\0', COPT_LOG_LEVEL,
      0u, 0u, (uint16_t) offsetof(cli_args_t, log_level_env_invalid), 0u },
};

#define CLI_OPT_COUNT (sizeof(g_cli_opts) / sizeof(g_cli_opts[0]))

static void cli_fmt_long_opt(const char *cfg_key, char out[20]) {
    size_t i;
    out[0] = '-';
    out[1] = '-';
    for (i = 0u; i + 3u < 20u && cfg_key[i] != '\0'; i++) {
        out[2u + i] = (cfg_key[i] == '_') ? '-' : cfg_key[i];
    }
    out[2u + i] = '\0';
}

static void cli_fmt_label(const cli_opt_spec_t *spec, const char *long_opt, char out[24]) {
    if (spec->short_opt != '\0') {
        (void) opslet_snprintf(out, 24u, "-%c/%s", spec->short_opt, long_opt);
    } else {
        (void) opslet_str_copy(out, 24u, long_opt);
    }
}

static void cli_fmt_env_name(const char *cfg_key, char out[24]) {
    static const char k_pfx[] = "OPSLET_";
    size_t i;
    memcpy(out, k_pfx, sizeof(k_pfx) - 1u);
    for (i = 0u; i + sizeof(k_pfx) < 24u && cfg_key[i] != '\0'; i++) {
        char c = cfg_key[i];
        out[sizeof(k_pfx) - 1u + i] = (c >= 'a' && c <= 'z') ? (char) (c - 'a' + 'A') : c;
    }
    out[sizeof(k_pfx) - 1u + i] = '\0';
}

static int apply_cli_opt_value(cli_args_t *args, const cli_opt_spec_t *spec,
                               const char *val, const char *label, bool from_cli,
                               char *err_buf, size_t err_cap) {
    switch ((cli_opt_kind_t) spec->kind) {
    case COPT_STR:
        if (copy_cstr_opt((char *) args + spec->offset, spec->cap, val, label,
                          err_buf, err_cap) != 0) {
            return -1;
        }
        *(bool *) (void *) ((char *) args + spec->flag_offset) = false;
        return 0;
    case COPT_PROTO: {
        cli_proto_t p = CLI_PROTO_AUTO;
        if (parse_proto_str(val, &p) != 0) {
            set_errf(err_buf, err_cap, "invalid %s value (expected: auto, http, ws, mqtt)", label);
            return -1;
        }
        args->proto = p;
        if (from_cli) {
            args->proto_env_invalid = false;
        }
        return 0;
    }
    case COPT_TIMEOUT: {
        uint32_t t = 0u;
        if (!opslet_parse_u32_cstr(val, &t) || t == 0u || t > 86400u) {
            set_errf(err_buf, err_cap, "invalid %s value (expected 1..86400 seconds)", label);
            return -1;
        }
        args->timeout_sec = t;
        if (from_cli) {
            args->timeout_env_invalid = false;
        }
        return 0;
    }
    case COPT_BOOL: {
        bool b = false;
        if (!opslet_parse_bool_strict(val, &b)) {
            set_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            return -1;
        }
        *(bool *) (void *) ((char *) args + spec->offset) = b;
        return 0;
    }
    case COPT_LOG_LEVEL: {
        opslet_log_level_t lv = OPSLET_LOG_INFO;
        if (!opslet_log_parse_level(val, &lv)) {
            if (from_cli) {
                set_err(err_buf, err_cap,
                        "invalid --log-level value (expected: off, error, warn, info, debug)");
            } else {
                set_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            }
            return -1;
        }
        args->log_level = lv;
        args->log_level_explicit = true;
        if (from_cli) {
            args->log_level_env_invalid = false;
            args->log_level_env_raw[0] = '\0';
        }
        return 0;
    }
    }
    return -1;
}

/* Returns: 1 if consumed as global option, 0 if not a global option, -1 on error */
static int try_parse_global_opt(cli_args_t *args, int *idx, int argc, char **argv,
                                char *err_buf, size_t err_cap) {
    const char *arg = argv[*idx];
    const char *val = NULL;
    bool missing = false;
    size_t i;

    if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
        args->show_help = true;
        return 1;
    }
    if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
        args->show_version = true;
        return 1;
    }
    if (match_opt_val(arg, "-c", "--config", idx, argc, argv, &val, &missing)) {
        if (missing || val[0] == '\0') {
            set_err(err_buf, err_cap, "option -c/--config requires a file path");
            return -1;
        }
        return 1;
    }
    if (strcmp(arg, "-j") == 0 || strcmp(arg, "--json") == 0) {
        args->json_output = true;
        return 1;
    }

    for (i = 0u; i < CLI_OPT_COUNT; i++) {
        const cli_opt_spec_t *spec = &g_cli_opts[i];
        char long_opt[20];
        char short_opt[3];
        const char *sopt = NULL;

        cli_fmt_long_opt(spec->cfg_key, long_opt);
        if (spec->kind == COPT_BOOL) {
            if (strcmp(arg, long_opt) == 0) {
                *(bool *) (void *) ((char *) args + spec->offset) = true;
                return 1;
            }
            continue;
        }
        if (spec->short_opt != '\0') {
            short_opt[0] = '-';
            short_opt[1] = spec->short_opt;
            short_opt[2] = '\0';
            sopt = short_opt;
        }
        if (match_opt_val(arg, sopt, long_opt, idx, argc, argv, &val, &missing)) {
            char label[24];
            cli_fmt_label(spec, long_opt, label);
            if (missing) {
                switch ((cli_opt_kind_t) spec->kind) {
                case COPT_PROTO:
                    set_err(err_buf, err_cap,
                            "invalid --proto value (expected: auto, http, ws, mqtt)");
                    break;
                case COPT_TIMEOUT:
                    set_err(err_buf, err_cap,
                            "invalid --timeout value (expected 1..86400 seconds)");
                    break;
                case COPT_LOG_LEVEL:
                    set_err(err_buf, err_cap,
                            "invalid --log-level value (expected: off, error, warn, info, debug)");
                    break;
                default:
                    set_errf(err_buf, err_cap, "option %s requires a value", label);
                    break;
                }
                return -1;
            }
            if (apply_cli_opt_value(args, spec, val, label, true, err_buf, err_cap) != 0) {
                return -1;
            }
            return 1;
        }
    }

    return 0;
}

static cli_cmd_t parse_cmd_name(const char *s) {
    static const struct {
        char    name[8];
        uint8_t cmd;
    } k_cmds[] = {
        {"info",    (uint8_t) CLI_CMD_INFO},
        {"ping",    (uint8_t) CLI_CMD_PING},
        {"exec",    (uint8_t) CLI_CMD_EXEC},
        {"put",     (uint8_t) CLI_CMD_PUT},
        {"get",     (uint8_t) CLI_CMD_GET},
        {"status",  (uint8_t) CLI_CMD_STATUS},
        {"log",     (uint8_t) CLI_CMD_LOG},
        {"kill",    (uint8_t) CLI_CMD_KILL},
        {"shell",   (uint8_t) CLI_CMD_SHELL},
        {"reload",  (uint8_t) CLI_CMD_RELOAD},
        {"restart", (uint8_t) CLI_CMD_RESTART},
    };
    size_t i;
    for (i = 0u; i < sizeof(k_cmds) / sizeof(k_cmds[0]); i++) {
        if (strcmp(s, k_cmds[i].name) == 0) {
            return (cli_cmd_t) k_cmds[i].cmd;
        }
    }
    return CLI_CMD_NONE;
}

void cli_args_init(cli_args_t *args) {
    memset(args, 0, sizeof(*args));
    (void) opslet_str_copy(args->host, sizeof(args->host), "http://127.0.0.1:8380");
    (void) opslet_str_copy(args->mqtt_prefix, sizeof(args->mqtt_prefix), "opslet");
    args->proto = CLI_PROTO_AUTO;
    args->timeout_sec = 60u;
    args->overwrite = true;
    args->log_level = OPSLET_LOG_INFO;
    args->reload_confirm_timeout_sec = 60u;
}

static int apply_cli_config_kv(const char *key, const char *val, void *user_data,
                               char *err_buf, size_t err_cap) {
    cli_args_t *args = (cli_args_t *) user_data;
    size_t i;
    for (i = 0u; i < CLI_OPT_COUNT; i++) {
        if (strcmp(key, g_cli_opts[i].cfg_key) == 0) {
            return apply_cli_opt_value(args, &g_cli_opts[i], val, g_cli_opts[i].cfg_key,
                                       false, err_buf, err_cap);
        }
    }
    set_errf(err_buf, err_cap, "unknown config key '%s'", key);
    return -1;
}

static int apply_cli_json_config(const char *buf, size_t len, void *user_data,
                                 char *err_buf, size_t err_cap) {
    cli_args_t *args = (cli_args_t *) user_data;
    char tmp[64];
    size_t i;
    int rc = -1;

    memset(tmp, 0, sizeof(tmp));

    for (i = 0u; i < CLI_OPT_COUNT; i++) {
        const cli_opt_spec_t *spec = &g_cli_opts[i];
        bool found = false;

        switch ((cli_opt_kind_t) spec->kind) {
        case COPT_STR:
            if (opslet_conf_json_str(buf, len, spec->cfg_key,
                                     (char *) args + spec->offset, spec->cap,
                                     &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found) {
                *(bool *) (void *) ((char *) args + spec->flag_offset) = false;
            }
            break;
        case COPT_PROTO:
            if (opslet_conf_json_str(buf, len, spec->cfg_key, tmp, sizeof(tmp),
                                     &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found && apply_cli_opt_value(args, spec, tmp, spec->cfg_key, false,
                                             err_buf, err_cap) != 0) {
                goto out;
            }
            break;
        case COPT_TIMEOUT: {
            uint32_t u = 0u;
            if (opslet_conf_json_u32(buf, len, spec->cfg_key, &u,
                                     &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found) {
                if (u == 0u || u > 86400u) {
                    set_err(err_buf, err_cap, "invalid timeout value (expected 1..86400 seconds)");
                    goto out;
                }
                args->timeout_sec = u;
            }
            break;
        }
        case COPT_BOOL: {
            bool b = false;
            if (opslet_conf_json_bool(buf, len, spec->cfg_key, &b,
                                      &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found) {
                *(bool *) (void *) ((char *) args + spec->offset) = b;
            }
            break;
        }
        case COPT_LOG_LEVEL:
            if (opslet_conf_json_str(buf, len, spec->cfg_key, tmp, sizeof(tmp),
                                     &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found && apply_cli_opt_value(args, spec, tmp, spec->cfg_key, false,
                                             err_buf, err_cap) != 0) {
                goto out;
            }
            break;
        }
    }

    rc = 0;

out:
    opslet_sec_wipe(tmp, sizeof(tmp));
    return rc;
}

static void read_str_env_with_overflow(const char *env_name, char *dst, size_t cap,
                                       bool *overflow_flag, bool wipe_on_overflow) {
    char tmp[512];
    size_t read_cap = (cap <= sizeof(tmp)) ? cap : sizeof(tmp);
    int env_rc = pal_getenv_utf8(env_name, tmp, read_cap);
    if (env_rc == -2) {
        if (wipe_on_overflow) {
            opslet_sec_wipe(dst, cap);
        } else {
            dst[0] = '\0';
        }
        *overflow_flag = true;
    } else if (env_rc == 1) {
        (void) opslet_str_copy(dst, cap, tmp);
        *overflow_flag = false;
    }
    if (wipe_on_overflow) {
        opslet_sec_wipe(tmp, sizeof(tmp));
    }
}

static int apply_cli_env_vars(cli_args_t *args, char *err_buf, size_t err_cap) {
    char env_buf[64];
    char env_name[24];
    size_t i;
    int env_rc;

    for (i = 0u; i < CLI_OPT_COUNT; i++) {
        const cli_opt_spec_t *spec = &g_cli_opts[i];
        cli_fmt_env_name(spec->cfg_key, env_name);

        if (spec->kind == COPT_STR) {
            read_str_env_with_overflow(env_name,
                                       (char *) args + spec->offset, spec->cap,
                                       (bool *) (void *) ((char *) args + spec->flag_offset),
                                       (spec->flags & COPT_F_WIPE_SECRET) != 0u);
            continue;
        }

        env_buf[0] = '\0';
        env_rc = pal_getenv_utf8(env_name, env_buf, sizeof(env_buf));
        if (env_rc != 1 && env_rc != -2) {
            continue;
        }

        switch ((cli_opt_kind_t) spec->kind) {
        case COPT_PROTO: {
            cli_proto_t p = CLI_PROTO_AUTO;
            if (env_rc == 1 && parse_proto_str(env_buf, &p) == 0) {
                args->proto = p;
                args->proto_env_invalid = false;
            } else {
                args->proto_env_invalid = true;
            }
            break;
        }
        case COPT_TIMEOUT: {
            uint32_t t = 0u;
            if (env_rc == 1 && opslet_parse_u32_cstr(env_buf, &t) && t > 0u && t <= 86400u) {
                args->timeout_sec = t;
                args->timeout_env_invalid = false;
            } else {
                args->timeout_env_invalid = true;
            }
            break;
        }
        case COPT_BOOL: {
            bool b = false;
            if (env_rc != 1 || !opslet_parse_bool_strict(env_buf, &b)) {
                set_errf(err_buf, err_cap,
                         "invalid %s '%s' (expected: 1/0, true/false, yes/no, on/off)",
                         env_name, env_buf);
                return -1;
            }
            *(bool *) (void *) ((char *) args + spec->offset) = b;
            break;
        }
        case COPT_LOG_LEVEL: {
            opslet_log_level_t lv = OPSLET_LOG_INFO;
            if (env_rc == 1 && opslet_log_parse_level(env_buf, &lv)) {
                args->log_level = lv;
                args->log_level_explicit = true;
                args->log_level_env_invalid = false;
                args->log_level_env_raw[0] = '\0';
            } else {
                args->log_level_env_invalid = true;
                (void) opslet_snprintf(args->log_level_env_raw, sizeof(args->log_level_env_raw),
                                       "%s", env_buf);
            }
            break;
        }
        case COPT_STR:
            break;
        }
    }

    return 0;
}

static bool is_known_global_val_opt(const char *arg) {
    size_t i;
    for (i = 0u; i < CLI_OPT_COUNT; i++) {
        char long_opt[20];
        if (g_cli_opts[i].kind == COPT_BOOL) {
            continue;
        }
        if (g_cli_opts[i].short_opt != '\0' &&
            arg[0] == '-' && arg[1] == g_cli_opts[i].short_opt && arg[2] == '\0') {
            return true;
        }
        cli_fmt_long_opt(g_cli_opts[i].cfg_key, long_opt);
        if (strcmp(arg, long_opt) == 0) {
            return true;
        }
    }
    return false;
}

static int check_cli_str_overflows(const cli_args_t *args, bool mqtt_only,
                                   char *err_buf, size_t err_cap) {
    size_t i;
    for (i = 0u; i < CLI_OPT_COUNT; i++) {
        const cli_opt_spec_t *spec = &g_cli_opts[i];
        bool is_mqtt = (spec->flags & COPT_F_MQTT_ONLY) != 0u;
        if (spec->kind != COPT_STR || is_mqtt != mqtt_only) {
            continue;
        }
        if (*(const bool *) (const void *) ((const char *) args + spec->flag_offset)) {
            char env_name[24];
            cli_fmt_env_name(spec->cfg_key, env_name);
            set_errf(err_buf, err_cap, "%s value is too long", env_name);
            return -1;
        }
    }
    return 0;
}

/* Pre-scan argv for -h/-V, -j/--json, and -c/--config before loading config
 * and env vars. Continues scanning for -j/-h/-V on -c errors so --json error
 * formatting still applies regardless of option order. */
static int prescan_cli_meta_opts(cli_args_t *args, int argc, char **argv,
                                 char *err_buf, size_t err_cap) {
    int i = 1;
    cli_cmd_t cmd = CLI_CMD_NONE;
    bool has_c_err = false;
    char c_err[256];

    c_err[0] = '\0';

    while (i < argc) {
        const char *arg = argv[i];
        const char *val = NULL;
        bool missing = false;

        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            args->show_help = true;
            return 0;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            args->show_version = true;
            return 0;
        }
        if (strcmp(arg, "-j") == 0 || strcmp(arg, "--json") == 0) {
            args->json_output = true;
            i++;
            continue;
        }
        if (match_opt_val(arg, "-c", "--config", &i, argc, argv, &val, &missing)) {
            if (missing || val[0] == '\0') {
                if (!has_c_err) {
                    set_err(c_err, sizeof(c_err), "option -c/--config requires a file path");
                    has_c_err = true;
                }
            } else if (copy_cstr_opt(args->config_path, sizeof(args->config_path), val,
                                     "-c/--config",
                                     has_c_err ? NULL : c_err,
                                     has_c_err ? 0u : sizeof(c_err)) != 0) {
                has_c_err = true;
            }
            i++;
            continue;
        }

        if (cmd == CLI_CMD_NONE) {
            if (arg[0] == '-') {
                if (is_known_global_val_opt(arg) && i + 1 < argc) {
                    i++;
                }
                i++;
                continue;
            }
            cmd = parse_cmd_name(arg);
            if (cmd == CLI_CMD_NONE) {
                break;
            }
            i++;
            continue;
        }

        if (cmd == CLI_CMD_EXEC) {
            if (strcmp(arg, "--") == 0 || arg[0] != '-') {
                break;
            }
            if (is_known_global_val_opt(arg) ||
                strcmp(arg, "-C") == 0 || strcmp(arg, "--cwd") == 0 ||
                strcmp(arg, "-e") == 0 || strcmp(arg, "--env") == 0 ||
                strcmp(arg, "-f") == 0 || strcmp(arg, "--file") == 0 ||
                strcmp(arg, "--shell") == 0) {
                if (i + 1 < argc) {
                    i++;
                }
            }
            i++;
            continue;
        }

        if (is_known_global_val_opt(arg) ||
            (cmd == CLI_CMD_PUT && strcmp(arg, "--mode") == 0) ||
            (cmd == CLI_CMD_SHELL && (strcmp(arg, "-C") == 0 || strcmp(arg, "--cwd") == 0)) ||
            (cmd == CLI_CMD_RELOAD && strcmp(arg, "--confirm-timeout") == 0)) {
            if (i + 1 < argc) {
                i++;
            }
        }
        i++;
    }

    if (has_c_err) {
        set_err(err_buf, err_cap, c_err);
        return -1;
    }
    return 0;
}

static void scrub_secret_chars(char *p, size_t len) {
    volatile char *vp = (volatile char *) p;
    size_t i;
    if (p == NULL) {
        return;
    }
    for (i = 0u; i < len; i++) {
        vp[i] = '*';
    }
}

static void scrub_url_userinfo(char *url) {
    size_t len;
    size_t scheme_end = 0u;
    size_t auth_start;
    size_t auth_end;
    size_t at = 0u;
    size_t i;
    bool has_scheme = false;
    bool has_userinfo = false;

    if (url == NULL) {
        return;
    }
    len = strlen(url);
    for (i = 0u; i + 3u <= len; i++) {
        if (url[i] == ':' && url[i + 1u] == '/' && url[i + 2u] == '/') {
            scheme_end = i;
            has_scheme = true;
            break;
        }
    }
    if (!has_scheme) {
        return;
    }
    auth_start = scheme_end + 3u;
    auth_end = auth_start;
    while (auth_end < len && url[auth_end] != '/' &&
           url[auth_end] != '?' && url[auth_end] != '#') {
        auth_end++;
    }
    for (i = auth_start; i < auth_end; i++) {
        if (url[i] == '@') {
            at = i;
            has_userinfo = true;
        }
    }
    if (has_userinfo && at > auth_start) {
        scrub_secret_chars(url + auth_start, at - auth_start);
    }
}

void cli_args_scrub_argv(int argc, char **argv) {
    int i = 1;
    cli_cmd_t cmd = CLI_CMD_NONE;

    if (argv == NULL || argc <= 1) {
        return;
    }

    while (i < argc) {
        char *arg = argv[i];
        if (arg == NULL) {
            i++;
            continue;
        }

        /* After exec's '--' or first positional arg, remaining argv entries
         * belong to the remote command and are not opsctl options. */
        if (cmd == CLI_CMD_EXEC && (strcmp(arg, "--") == 0 || arg[0] != '-')) {
            break;
        }

        if (strcmp(arg, "-t") == 0 || strcmp(arg, "--token") == 0 ||
            strcmp(arg, "--mqtt-pass") == 0) {
            if (i + 1 < argc && argv[i + 1] != NULL) {
                scrub_secret_chars(argv[i + 1], strlen(argv[i + 1]));
                i += 2;
                continue;
            }
            i++;
            continue;
        }
        if (strncmp(arg, "--token=", 8u) == 0) {
            scrub_secret_chars(arg + 8u, strlen(arg + 8u));
            i++;
            continue;
        }
        if (strncmp(arg, "--mqtt-pass=", 12u) == 0) {
            scrub_secret_chars(arg + 12u, strlen(arg + 12u));
            i++;
            continue;
        }
        if (strcmp(arg, "-H") == 0 || strcmp(arg, "--host") == 0) {
            if (i + 1 < argc && argv[i + 1] != NULL) {
                scrub_url_userinfo(argv[i + 1]);
                i += 2;
                continue;
            }
            i++;
            continue;
        }
        if (strncmp(arg, "--host=", 7u) == 0) {
            scrub_url_userinfo(arg + 7u);
            i++;
            continue;
        }

        if (strcmp(arg, "-c") == 0 || strcmp(arg, "--config") == 0 ||
            is_known_global_val_opt(arg)) {
            if (i + 1 < argc) {
                i++;
            }
            i++;
            continue;
        }

        if (cmd == CLI_CMD_NONE) {
            if (arg[0] == '-') {
                i++;
                continue;
            }
            cmd = parse_cmd_name(arg);
            if (cmd == CLI_CMD_NONE) {
                break;
            }
            i++;
            continue;
        }

        if ((cmd == CLI_CMD_EXEC &&
             (strcmp(arg, "-C") == 0 || strcmp(arg, "--cwd") == 0 ||
              strcmp(arg, "-e") == 0 || strcmp(arg, "--env") == 0 ||
              strcmp(arg, "-f") == 0 || strcmp(arg, "--file") == 0 ||
              strcmp(arg, "--shell") == 0)) ||
            (cmd == CLI_CMD_PUT && strcmp(arg, "--mode") == 0) ||
            (cmd == CLI_CMD_SHELL && (strcmp(arg, "-C") == 0 || strcmp(arg, "--cwd") == 0)) ||
            (cmd == CLI_CMD_RELOAD && strcmp(arg, "--confirm-timeout") == 0)) {
            if (i + 1 < argc) {
                i++;
            }
        }
        i++;
    }
}

void cli_args_free(cli_args_t *args) {
    size_t i;
    if (args == NULL) {
        return;
    }
    for (i = 0; i < args->env_count; i++) {
        free(args->envs[i].key);
        free(args->envs[i].val);
        args->envs[i].key = NULL;
        args->envs[i].val = NULL;
    }
    args->env_count = 0u;
    free(args->exec_cmd);
    args->exec_cmd = NULL;
    opslet_sec_wipe(args->host, sizeof(args->host));
    opslet_sec_wipe(args->token, sizeof(args->token));
    opslet_sec_wipe(args->mqtt_pass, sizeof(args->mqtt_pass));
}

static bool host_is_tls(const char *url) {
    return strncmp(url, "https://", 8) == 0 || strncmp(url, "wss://", 6) == 0 ||
           strncmp(url, "mqtts://", 8) == 0 || strncmp(url, "tcps://", 7) == 0 ||
           strncmp(url, "ssl://", 6) == 0 || strncmp(url, "tls://", 6) == 0;
}

static bool host_scheme_valid(const char *url) {
    return strncmp(url, "http://", 7) == 0 || strncmp(url, "https://", 8) == 0 ||
           strncmp(url, "ws://", 5) == 0 || strncmp(url, "wss://", 6) == 0;
}

static bool host_is_mqtt_scheme(const char *url) {
    return strncmp(url, "mqtt://", 7) == 0 || strncmp(url, "mqtts://", 8) == 0;
}

static bool host_is_mqtt_compat_scheme(const char *url) {
    return host_is_mqtt_scheme(url) ||
           strncmp(url, "tcp://", 6) == 0 || strncmp(url, "tcps://", 7) == 0 ||
           strncmp(url, "ssl://", 6) == 0 || strncmp(url, "tls://", 6) == 0 ||
           strncmp(url, "ws://", 5) == 0 || strncmp(url, "wss://", 6) == 0;
}

/* Four-stage CLI parser: (1) prescan -h/-V/-j/-c, (2) load -c config file,
 * (3) apply OPSLET_* env vars, (4) parse CLI global/subcommand args & validate. */
int cli_args_parse(cli_args_t *args, int argc, char **argv, char *err_buf, size_t err_cap) {
    int i = 1;

    if (err_buf != NULL && err_cap > 0u) {
        err_buf[0] = '\0';
    }

    if (prescan_cli_meta_opts(args, argc, argv, err_buf, err_cap) != 0) {
        return -1;
    }
    if (args->show_help || args->show_version) {
        return 0;
    }

    if (args->config_path[0] != '\0') {
        uint32_t cfg_mode = 0u;
        if (opslet_conf_load_file_ex(args->config_path, apply_cli_json_config,
                                     apply_cli_config_kv, args, &cfg_mode,
                                     err_buf, err_cap) != 0) {
            return -1;
        }
#ifndef _WIN32
        args->config_mode = cfg_mode;
        args->has_config_mode = true;
#else
        (void) cfg_mode;
#endif
    }

    if (apply_cli_env_vars(args, err_buf, err_cap) != 0) {
        return -1;
    }

    /* Phase 1: Global options before subcommand */
    while (i < argc) {
        int rc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
        if (rc < 0) {
            return -1;
        }
        if (rc == 1) {
            if (args->show_help || args->show_version) {
                return 0;
            }
            i++;
            continue;
        }
        if (argv[i][0] == '-') {
            set_errf(err_buf, err_cap, "unknown global option '%s'", argv[i]);
            return -1;
        }
        args->cmd = parse_cmd_name(argv[i]);
        if (args->cmd == CLI_CMD_NONE) {
            set_errf(err_buf, err_cap, "unknown subcommand '%s'", argv[i]);
            return -1;
        }
        i++;
        break;
    }

    if (args->show_help || args->show_version) {
        return 0;
    }
    if (args->cmd == CLI_CMD_NONE) {
        args->show_help = true;
        return 0;
    }

    /* Phase 2: Subcommand-specific options & positionals */
    if (args->cmd == CLI_CMD_EXEC) {
        int cmd_start = -1;
        while (i < argc) {
            const char *arg = argv[i];
            const char *val = NULL;
            bool missing = false;
            int grc;

            if (strcmp(arg, "--") == 0) {
                cmd_start = i + 1;
                break;
            }
            if (arg[0] != '-') {
                cmd_start = i;
                break;
            }

            grc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
            if (grc < 0) {
                return -1;
            }
            if (grc == 1) {
                if (args->show_help || args->show_version) {
                    return 0;
                }
                i++;
                continue;
            }

            if (strcmp(arg, "-i") == 0 || strcmp(arg, "--stdin") == 0) {
                args->use_stdin = true;
            } else if (strcmp(arg, "--no-stream") == 0) {
                args->no_stream = true;
            } else if (match_opt_val(arg, "-C", "--cwd", &i, argc, argv, &val, &missing)) {
                if (missing) {
                    set_err(err_buf, err_cap, "option -C/--cwd requires a directory");
                    return -1;
                }
                if (copy_cstr_opt(args->cwd, sizeof(args->cwd), val, "-C/--cwd", err_buf, err_cap) != 0) {
                    return -1;
                }
            } else if (match_opt_val(arg, "-e", "--env", &i, argc, argv, &val, &missing)) {
                if (missing) {
                    set_err(err_buf, err_cap, "option -e/--env requires KEY=VAL");
                    return -1;
                }
                if (add_env_pair(args, val, err_buf, err_cap) != 0) {
                    return -1;
                }
            } else if (match_opt_val(arg, "-f", "--file", &i, argc, argv, &val, &missing)) {
                if (missing) {
                    set_err(err_buf, err_cap, "option -f/--file requires a path or '-'");
                    return -1;
                }
                if (copy_cstr_opt(args->script_file, sizeof(args->script_file), val, "-f/--file", err_buf, err_cap) != 0) {
                    return -1;
                }
            } else if (match_opt_val(arg, NULL, "--shell", &i, argc, argv, &val, &missing)) {
                if (missing) {
                    set_err(err_buf, err_cap, "option --shell requires a path");
                    return -1;
                }
                if (copy_cstr_opt(args->shell_path, sizeof(args->shell_path), val, "--shell", err_buf, err_cap) != 0) {
                    return -1;
                }
            } else {
                set_errf(err_buf, err_cap, "unknown option '%s' for exec", arg);
                return -1;
            }
            i++;
        }

        if (cmd_start >= 0 && cmd_start < argc) {
            if (args->script_file[0] != '\0') {
                set_err(err_buf, err_cap, "cannot specify both -f/--file and command arguments");
                return -1;
            }
            args->exec_cmd = join_exec_argv(argc - cmd_start, argv + cmd_start);
            if (args->exec_cmd == NULL) {
                set_err(err_buf, err_cap, "out of memory");
                return -1;
            }
        }
        if (args->script_file[0] == '\0' && (args->exec_cmd == NULL || args->exec_cmd[0] == '\0')) {
            set_err(err_buf, err_cap, "exec requires a command or -f <script_file>");
            return -1;
        }
        if (strcmp(args->script_file, "-") == 0 && args->use_stdin) {
            set_err(err_buf, err_cap,
                    "cannot combine '-f -' and '-i/--stdin': both consume local stdin");
            return -1;
        }
    } else if (args->cmd == CLI_CMD_PUT) {
        int pos = 0;
        while (i < argc) {
            const char *arg = argv[i];
            const char *val = NULL;
            bool missing = false;
            int grc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
            if (grc < 0) return -1;
            if (grc == 1) {
                if (args->show_help || args->show_version) return 0;
                i++;
                continue;
            }
            if (strcmp(arg, "--no-overwrite") == 0) {
                args->overwrite = false;
            } else if (strcmp(arg, "--resume") == 0) {
                args->resume = true;
            } else if (match_opt_val(arg, NULL, "--mode", &i, argc, argv, &val, &missing)) {
                uint32_t m = 0u;
                if (missing || cli_parse_octal_mode(val, &m) != 0) {
                    set_err(err_buf, err_cap, "invalid --mode value (expected octal, e.g. 0755)");
                    return -1;
                }
                args->mode = m;
                args->has_mode = true;
            } else if (arg[0] == '-') {
                set_errf(err_buf, err_cap, "unknown option '%s' for put", arg);
                return -1;
            } else if (pos == 0) {
                if (copy_cstr_opt(args->local_path, sizeof(args->local_path), arg, "local_path", err_buf, err_cap) != 0) {
                    return -1;
                }
                pos++;
            } else if (pos == 1) {
                if (copy_cstr_opt(args->remote_path, sizeof(args->remote_path), arg, "remote_path", err_buf, err_cap) != 0) {
                    return -1;
                }
                pos++;
            } else {
                set_errf(err_buf, err_cap, "unexpected argument '%s' for put", arg);
                return -1;
            }
            i++;
        }
        if (pos < 2) {
            set_err(err_buf, err_cap, "put requires <local_path> and <remote_path>");
            return -1;
        }
    } else if (args->cmd == CLI_CMD_GET) {
        int pos = 0;
        while (i < argc) {
            const char *arg = argv[i];
            int grc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
            if (grc < 0) return -1;
            if (grc == 1) {
                if (args->show_help || args->show_version) return 0;
                i++;
                continue;
            }
            if (strcmp(arg, "--resume") == 0) {
                args->resume = true;
            } else if (arg[0] == '-') {
                set_errf(err_buf, err_cap, "unknown option '%s' for get", arg);
                return -1;
            } else if (pos == 0) {
                if (copy_cstr_opt(args->remote_path, sizeof(args->remote_path), arg, "remote_path", err_buf, err_cap) != 0) {
                    return -1;
                }
                pos++;
            } else if (pos == 1) {
                if (copy_cstr_opt(args->local_path, sizeof(args->local_path), arg, "local_path", err_buf, err_cap) != 0) {
                    return -1;
                }
                pos++;
            } else {
                set_errf(err_buf, err_cap, "unexpected argument '%s' for get", arg);
                return -1;
            }
            i++;
        }
        if (pos < 2) {
            set_err(err_buf, err_cap, "get requires <remote_path> and <local_path>");
            return -1;
        }
    } else if (args->cmd == CLI_CMD_STATUS || args->cmd == CLI_CMD_LOG || args->cmd == CLI_CMD_KILL) {
        int pos = 0;
        while (i < argc) {
            const char *arg = argv[i];
            int grc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
            if (grc < 0) return -1;
            if (grc == 1) {
                if (args->show_help || args->show_version) return 0;
                i++;
                continue;
            }
            if (args->cmd == CLI_CMD_LOG &&
                (strcmp(arg, "--follow") == 0 || strcmp(arg, "-f") == 0)) {
                args->follow = true;
            } else if (arg[0] == '-') {
                set_errf(err_buf, err_cap, "unknown option '%s'", arg);
                return -1;
            } else if (pos == 0) {
                if (copy_cstr_opt(args->task_id, sizeof(args->task_id), arg, "task_id", err_buf, err_cap) != 0) {
                    return -1;
                }
                pos++;
            } else {
                set_errf(err_buf, err_cap, "unexpected argument '%s'", arg);
                return -1;
            }
            i++;
        }
        if (pos < 1 || args->task_id[0] == '\0') {
            set_err(err_buf, err_cap, "task_id argument is required");
            return -1;
        }
    } else if (args->cmd == CLI_CMD_SHELL) {
        while (i < argc) {
            const char *arg = argv[i];
            const char *val = NULL;
            bool missing = false;
            int grc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
            if (grc < 0) return -1;
            if (grc == 1) {
                if (args->show_help || args->show_version) return 0;
                i++;
                continue;
            }
            if (match_opt_val(arg, "-C", "--cwd", &i, argc, argv, &val, &missing)) {
                if (missing) {
                    set_err(err_buf, err_cap, "option --cwd requires a directory");
                    return -1;
                }
                if (copy_cstr_opt(args->cwd, sizeof(args->cwd), val, "-C/--cwd", err_buf, err_cap) != 0) {
                    return -1;
                }
            } else {
                set_errf(err_buf, err_cap, "unknown option '%s' for shell", arg);
                return -1;
            }
            i++;
        }
    } else if (args->cmd == CLI_CMD_RELOAD) {
        while (i < argc) {
            const char *arg = argv[i];
            const char *val = NULL;
            bool missing = false;
            int grc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
            if (grc < 0) return -1;
            if (grc == 1) {
                if (args->show_help || args->show_version) return 0;
                i++;
                continue;
            }
            if (strcmp(arg, "--force") == 0) {
                args->reload_force = true;
            } else if (strcmp(arg, "--confirm") == 0) {
                args->reload_confirm = true;
            } else if (match_opt_val(arg, NULL, "--confirm-timeout", &i, argc, argv, &val, &missing)) {
                uint32_t u = 0u;
                if (missing) {
                    set_err(err_buf, err_cap, "option --confirm-timeout requires seconds (0..3600)");
                    return -1;
                }
                if (!opslet_parse_u32_cstr(val, &u) || u > 3600u) {
                    set_err(err_buf, err_cap, "invalid --confirm-timeout value (expected 0..3600 seconds)");
                    return -1;
                }
                args->reload_confirm_timeout_sec = u;
                args->reload_has_confirm_timeout = true;
            } else {
                set_errf(err_buf, err_cap, "unknown option '%s' for reload", arg);
                return -1;
            }
            i++;
        }
        if (args->reload_confirm && (args->reload_force || args->reload_has_confirm_timeout)) {
            set_err(err_buf, err_cap, "--confirm cannot be combined with --force or --confirm-timeout");
            return -1;
        }
    } else if (args->cmd == CLI_CMD_RESTART) {
        while (i < argc) {
            const char *arg = argv[i];
            int grc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
            if (grc < 0) return -1;
            if (grc == 1) {
                if (args->show_help || args->show_version) return 0;
                i++;
                continue;
            }
            if (strcmp(arg, "--force") == 0) {
                args->restart_force = true;
            } else {
                set_errf(err_buf, err_cap, "unknown option '%s' for restart", arg);
                return -1;
            }
            i++;
        }
    } else if (args->cmd == CLI_CMD_INFO || args->cmd == CLI_CMD_PING) {
        while (i < argc) {
            int grc = try_parse_global_opt(args, &i, argc, argv, err_buf, err_cap);
            if (grc < 0) return -1;
            if (grc == 1) {
                if (args->show_help || args->show_version) return 0;
                i++;
                continue;
            }
            set_errf(err_buf, err_cap, "unexpected argument '%s'", argv[i]);
            return -1;
        }
    }

    /* Phase 3: Validate global connection parameters */
    if (check_cli_str_overflows(args, false, err_buf, err_cap) != 0) {
        return -1;
    }
    if (args->proto_env_invalid) {
        set_err(err_buf, err_cap,
                "invalid OPSLET_PROTO env value (expected: auto, http, ws, mqtt)");
        return -1;
    }
    if (args->timeout_env_invalid) {
        set_err(err_buf, err_cap,
                "invalid OPSLET_TIMEOUT env value (expected 1..86400 seconds)");
        return -1;
    }
    if (args->proto == CLI_PROTO_AUTO && host_is_mqtt_scheme(args->host)) {
        args->proto = CLI_PROTO_MQTT;
    } else if ((args->proto == CLI_PROTO_HTTP || args->proto == CLI_PROTO_WS) &&
               host_is_mqtt_scheme(args->host)) {
        set_err(err_buf, err_cap,
                "--proto http/ws conflicts with MQTT --host URL scheme");
        return -1;
    }
    if (args->proto == CLI_PROTO_MQTT) {
        if (!host_is_mqtt_compat_scheme(args->host)) {
            set_err(err_buf, err_cap,
                    "--proto mqtt requires an mqtt://, mqtts://, tcp://, tcps://, ssl://, tls://, ws://, or wss:// host URL");
            return -1;
        }
    } else if (!host_scheme_valid(args->host)) {
        set_err(err_buf, err_cap,
                "invalid --host URL (expected http://, https://, ws://, or wss://)");
        return -1;
    }
    if (opslet_str_has_crlf(args->host) || opslet_str_has_crlf(args->token)) {
        set_err(err_buf, err_cap, "--host and --token must not contain CR/LF characters");
        return -1;
    }
    if (args->proto == CLI_PROTO_MQTT) {
        if (check_cli_str_overflows(args, true, err_buf, err_cap) != 0) {
            return -1;
        }
        if (opslet_str_has_crlf(args->node_id) || opslet_str_has_crlf(args->mqtt_prefix) ||
            opslet_str_has_crlf(args->mqtt_user) || opslet_str_has_crlf(args->mqtt_pass)) {
            set_err(err_buf, err_cap,
                    "--node-id, --mqtt-prefix, --mqtt-user, and --mqtt-pass must not contain CR/LF characters");
            return -1;
        }
        if (args->mqtt_pass[0] != '\0' && args->mqtt_user[0] == '\0') {
            set_err(err_buf, err_cap,
                    "--mqtt-pass requires --mqtt-user (pass --mqtt-user or set OPSLET_MQTT_USER)");
            return -1;
        }
        if (args->node_id[0] == '\0') {
            set_err(err_buf, err_cap,
                    "--node-id is required in MQTT mode (pass -n/--node-id or set OPSLET_NODE_ID)");
            return -1;
        }
        if (!opslet_sec_valid_node_id(args->node_id, strlen(args->node_id))) {
            set_errf(err_buf, err_cap,
                     "invalid --node-id '%s' (allowed: [A-Za-z0-9._:-], 1..127 chars)",
                     args->node_id);
            return -1;
        }
        if (args->mqtt_prefix[0] == '\0') {
            (void) opslet_str_copy(args->mqtt_prefix, sizeof(args->mqtt_prefix), "opslet");
        }
        if (!opslet_sec_valid_mqtt_prefix(args->mqtt_prefix, strlen(args->mqtt_prefix))) {
            set_errf(err_buf, err_cap, "invalid --mqtt-prefix '%s'", args->mqtt_prefix);
            return -1;
        }
    }
    if (args->log_level_env_invalid) {
        set_errf(err_buf, err_cap,
                 "invalid OPSLET_LOG_LEVEL '%s' (expected: off, error, warn, info, debug)",
                 args->log_level_env_raw);
        return -1;
    }
    if (args->dns_server[0] != '\0') {
        char norm_dns[128];
        if (opslet_dns_normalize_server(args->dns_server, norm_dns, sizeof(norm_dns)) != 0) {
            set_errf(err_buf, err_cap,
                     "invalid --dns value '%s' (expected IPv4[:port] or udp://IPv4[:port])",
                     args->dns_server);
            return -1;
        }
        (void) opslet_str_copy(args->dns_server, sizeof(args->dns_server), norm_dns);
    }
    if (args->token[0] == '\0') {
        set_err(err_buf, err_cap,
                "authentication token is required (pass -t/--token or set OPSLET_TOKEN)");
        return -1;
    }
    if ((args->tls_cert[0] != '\0') != (args->tls_key[0] != '\0')) {
        set_err(err_buf, err_cap, "--tls-cert and --tls-key must be specified together");
        return -1;
    }
#if OPSLET_TLS_NONE
    if (host_is_tls(args->host)) {
        set_err(err_buf, err_cap,
                "HTTPS/WSS/MQTTS requires building with OPSLET_TLS_BACKEND=BUILTIN, MBEDTLS, or OPENSSL");
        return -1;
    }
#elif OPSLET_TLS_BUILTIN
    if (host_is_tls(args->host)) {
        args->tls_insecure = true;
    }
#else
    if (host_is_tls(args->host) && !args->tls_insecure && args->tls_ca[0] == '\0') {
        set_err(err_buf, err_cap,
                "HTTPS/WSS/MQTTS requires --tls-ca (or pass --tls-insecure to skip verification)");
        return -1;
    }
#endif

    return 0;
}

void cli_print_version(FILE *out) {
    pal_sysinfo_t info;
    if (pal_get_sysinfo(&info) != 0) {
        memset(&info, 0, sizeof(info));
    }
    opslet_fprintf(out, "opsctl %s (%s/%s, tls=%s, log_max=%s)\n",
            OPSLET_VERSION,
            info.os[0] != '\0' ? info.os : "unknown",
            info.arch[0] != '\0' ? info.arch : "unknown",
            OPSLET_TLS_BACKEND_NAME,
            OPSLET_LOG_MAX_LEVEL_NAME);
}

void cli_print_usage(FILE *out, const char *prog_name) {
    const char *prog = (prog_name != NULL && prog_name[0] != '\0') ? prog_name : "opsctl";
    opslet_fprintf(out,
            "Usage: %s [GLOBAL OPTIONS] <SUBCOMMAND> [ARGS...]\n"
            "\n"
            "Global Options:\n"
            "  -c, --config <path>      Load key=value or JSON config file\n"
            "  -H, --host <url>         Target URL: http(s)://, ws(s)://, or mqtt(s):// (env: OPSLET_HOST, default: http://127.0.0.1:8380)\n"
            "  -t, --token <str>        Pre-shared auth token (env: OPSLET_TOKEN, required)\n"
            "      --proto <mode>       Transport mode: auto | http | ws | mqtt (env: OPSLET_PROTO, default: auto)\n"
            "  -n, --node-id <id>       Target node_id (MQTT mode required; env: OPSLET_NODE_ID)\n"
            "      --mqtt-prefix <str>  MQTT topic prefix (env: OPSLET_MQTT_PREFIX, default: opslet)\n"
            "      --mqtt-user <str>    MQTT broker username (env: OPSLET_MQTT_USER, optional)\n"
            "      --mqtt-pass <str>    MQTT broker password (env: OPSLET_MQTT_PASS, optional)\n"
            "      --timeout <sec>      Command/request timeout in seconds (env: OPSLET_TIMEOUT, default: 60)\n"
#if !OPSLET_TLS_NONE
            "      --tls-ca <path>      TLS CA certificate PEM file (env: OPSLET_TLS_CA)\n"
            "      --tls-cert <path>    TLS client certificate PEM file (env: OPSLET_TLS_CERT)\n"
            "      --tls-key <path>     TLS client private key PEM file (env: OPSLET_TLS_KEY)\n"
            "      --tls-insecure       Skip server TLS certificate verification (overrides --tls-ca; env: OPSLET_TLS_INSECURE; insecure)\n"
#endif
            "      --encrypt            Enable end-to-end payload encryption (env: OPSLET_ENCRYPT; default: false)\n"
            "      --dns <addr>         Override DNS server (env: OPSLET_DNS; default: host OS)\n"
            "      --log-level <level>  Log level: off | error | warn | info | debug (env: OPSLET_LOG_LEVEL; default: info)\n"
            "  -j, --json               Output structured JSON (implies --log-level off)\n"
            "  -V, --version            Show version information\n"
            "  -h, --help               Show this help message\n"
            "\n"
            "Subcommands:\n"
            "  info                                      Query remote node information (sys.info)\n"
            "  ping                                      Ping remote node (sys.ping)\n"
            "  exec [opts] [--] <cmd...>                 Execute remote command\n"
            "  exec [opts] -f <script|->                 Execute local script file (or stdin)\n"
            "    -C, --cwd <dir>                           Remote working directory\n"
            "    -e, --env <KEY=VAL>                       Inject environment variable (repeatable)\n"
            "    -f, --file <path|->                       Read script from file or stdin ('-')\n"
            "    -i, --stdin                               Forward local stdin to remote task\n"
            "        --shell <path>                        Remote shell executable path\n"
            "        --no-stream                           Run synchronously (stream=false)\n"
            "  put <local> <remote> [opts]               Upload file to remote node\n"
            "        --mode <octal>                        Remote file mode (e.g. 0755)\n"
            "        --no-overwrite                        Fail if remote file already exists\n"
            "        --resume                              Resume interrupted upload via sidecar state\n"
            "  get <remote> <local> [opts]               Download file from remote node\n"
            "        --resume                              Resume interrupted download via sidecar state\n"
            "  status <task_id>                          Query task status (exec.status)\n"
            "  log <task_id> [--follow]                  Fetch or follow task output (exec.log)\n"
            "  kill <task_id>                            Kill a running task (exec.kill)\n"
            "  reload [opts]                             Reload remote agent config in-process (sys.reload)\n"
            "        --force                               Interrupt active tasks and uploads\n"
            "        --confirm-timeout <sec>               Auto-rollback timeout in seconds (0..3600, default: 60; 0=disable)\n"
            "        --confirm                             Explicitly confirm a pending reload (sys.reload.confirm)\n"
            "  restart [--force]                         Restart remote agent process after preflight (sys.restart)\n"
            "        --force                               Interrupt active tasks and uploads\n"
            "  shell [--cwd <dir>]                       Start local simulated interactive session\n",
            prog);
}
