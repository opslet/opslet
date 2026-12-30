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

#include "config.h"

#include "opslet/fmt.h"
#include "opslet/conf.h"
#include "opslet/config_defs.h"
#include "opslet/dns.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/util.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

const char *opslet_transports_format(uint32_t mask, char *buf, size_t cap) {
    static const struct {
        uint32_t    bit;
        const char *name;
    } table[] = {
        {OPSLET_TRANS_HTTP_SRV, "http_srv"},
        {OPSLET_TRANS_WS_SRV,   "ws_srv"},
        {OPSLET_TRANS_HTTP_CLI, "http_cli"},
        {OPSLET_TRANS_WS_CLI,   "ws_cli"},
        {OPSLET_TRANS_MQTT,     "mqtt"},
    };
    size_t pos = 0u;
    size_t i;

    if (buf == NULL || cap == 0u) {
        return "none";
    }
    buf[0] = '\0';
    for (i = 0u; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((mask & table[i].bit) != 0u) {
            int n = opslet_snprintf(buf + pos, cap - pos, "%s%s",
                             pos > 0u ? "," : "", table[i].name);
            if (n < 0 || (size_t) n >= cap - pos) {
                break;
            }
            pos += (size_t) n;
        }
    }
    if (pos == 0u) {
        (void) opslet_str_copy(buf, cap, "none");
    }
    return buf;
}

static bool is_valid_node_id(const char *s) {
    return s != NULL && opslet_sec_valid_node_id(s, strlen(s));
}

#if OPSLET_ENABLE_MQTT
static bool is_valid_mqtt_prefix(const char *s) {
    return s != NULL && opslet_sec_valid_mqtt_prefix(s, strlen(s));
}
#endif

void opslet_config_init_defaults(opslet_config_t *cfg) {
    pal_sysinfo_t info;
    memset(cfg, 0, sizeof(*cfg));
    if (pal_get_sysinfo(&info) == 0 && is_valid_node_id(info.hostname) &&
        opslet_str_copy(cfg->node_id, sizeof(cfg->node_id), info.hostname) == 0) {
        /* hostname applied */
    } else {
        (void) opslet_str_copy(cfg->node_id, sizeof(cfg->node_id), "opslet-node");
    }
    (void) opslet_str_copy(cfg->mqtt_prefix, sizeof(cfg->mqtt_prefix), "opslet");
    (void) opslet_str_copy(cfg->cors_origin, sizeof(cfg->cors_origin), "*");
    cfg->poll_interval_ms = 60000u;
    cfg->max_tasks = 4u;
    cfg->max_xfers = 2u;
    cfg->max_file_size = OPSLET_DEFAULT_MAX_FILE_SIZE;
    cfg->xfer_resume_ttl_sec = OPSLET_DEFAULT_XFER_RESUME_TTL_SEC;
    cfg->xfer_resume_cap = OPSLET_DEFAULT_XFER_RESUME_CAP;
    cfg->xfer_max_window = OPSLET_DEFAULT_XFER_MAX_WINDOW;
    cfg->http_pull_chunk_size = OPSLET_DEFAULT_HTTP_PULL_CHUNK_SZ;
    cfg->default_timeout_ms = 60000u;
    cfg->max_timeout_ms = 3600000u;
    cfg->log_level = OPSLET_LOG_INFO;
}

static void cfg_errf(char *err_buf, size_t err_cap, const char *fmt, ...) OPSLET_LOG_PRINTF_ATTR(3, 4);
static void cfg_errf(char *err_buf, size_t err_cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (err_buf != NULL && err_cap > 0u) {
        (void) opslet_vsnprintf(err_buf, err_cap, fmt, ap);
    } else {
        opslet_fprintf(stderr, "error: ");
        opslet_vfprintf(stderr, fmt, ap);
        fputc('\n', stderr);
    }
    va_end(ap);
}

static int apply_kv_str(const char *label, char *dst, size_t cap, const char *val,
                        char *err_buf, size_t err_cap) {
    if (opslet_str_copy(dst, cap, val) != 0) {
        cfg_errf(err_buf, err_cap, "value for '%s' is too long", label);
        return -1;
    }
    return 0;
}

typedef enum {
    AOPT_STR = 0,
    AOPT_U32,
    AOPT_U64,
    AOPT_BOOL,
    AOPT_LOG_LEVEL,
} agent_opt_kind_t;

enum {
    AOPT_F_NO_CRLF       = 1u << 0,
    AOPT_F_ENV_IMMEDIATE = 1u << 1,
    AOPT_F_ENV_SECRET    = 1u << 2,
    AOPT_F_POLL_MS       = 1u << 3,
    AOPT_F_CLI_BOOL_FLAG = 1u << 4,
};

typedef struct {
    char     cfg_key[22];
    uint16_t offset;
    uint16_t cap;
    uint16_t overflow_off;
    uint8_t  kind;
    uint8_t  flags;
    uint32_t min_val;
    uint32_t max_val;
} agent_opt_spec_t;

#define AOPT_STR_SPEC(key, field, flg) \
    { key, \
      (uint16_t) offsetof(opslet_config_t, field), \
      (uint16_t) sizeof(((opslet_config_t *) 0)->field), \
      0u, AOPT_STR, (flg), 0u, 0u }

#define AOPT_SECRET_SPEC(key, field, ovf_field, flg) \
    { key, \
      (uint16_t) offsetof(opslet_config_t, field), \
      (uint16_t) sizeof(((opslet_config_t *) 0)->field), \
      (uint16_t) offsetof(opslet_config_t, ovf_field), \
      AOPT_STR, (uint8_t) ((flg) | AOPT_F_ENV_SECRET), 0u, 0u }

#define AOPT_U32_SPEC(key, field, mn, mx, flg) \
    { key, \
      (uint16_t) offsetof(opslet_config_t, field), \
      0u, 0u, AOPT_U32, (flg), (mn), (mx) }

#define AOPT_U64_SPEC(key, field) \
    { key, \
      (uint16_t) offsetof(opslet_config_t, field), \
      0u, 0u, AOPT_U64, 0u, 0u, 0u }

#define AOPT_BOOL_SPEC(key, field) \
    { key, \
      (uint16_t) offsetof(opslet_config_t, field), \
      0u, 0u, AOPT_BOOL, (uint8_t) (AOPT_F_ENV_IMMEDIATE | AOPT_F_CLI_BOOL_FLAG), 0u, 0u }

/* Pointer-free descriptor table (pure .rodata, zero PIE relocations).
 * CLI flag name derives from cfg_key ('_' -> '-', plus --id alias for node_id);
 * env var name derives from "OPSLET_" + uppercase(cfg_key). */
static const agent_opt_spec_t g_agent_opts[] = {
    AOPT_STR_SPEC("node_id", node_id, 0u),
    AOPT_SECRET_SPEC("token", token, token_overflow, AOPT_F_NO_CRLF),
    AOPT_STR_SPEC("listen", listen_addr, AOPT_F_NO_CRLF),
    AOPT_STR_SPEC("console", console_url, AOPT_F_NO_CRLF),
    AOPT_STR_SPEC("mqtt", mqtt_url, AOPT_F_NO_CRLF),
    AOPT_STR_SPEC("mqtt_user", mqtt_user, AOPT_F_NO_CRLF),
    AOPT_SECRET_SPEC("mqtt_pass", mqtt_pass, mqtt_pass_overflow, AOPT_F_NO_CRLF),
    AOPT_STR_SPEC("mqtt_prefix", mqtt_prefix, 0u),
    AOPT_U32_SPEC("poll_sec", poll_interval_ms, 1u, 86400u, AOPT_F_POLL_MS),
    AOPT_STR_SPEC("root_dir", root_dir, 0u),
    AOPT_U32_SPEC("max_tasks", max_tasks, 1u, 16u, 0u),
    AOPT_U32_SPEC("max_xfers", max_xfers, 1u, 8u, 0u),
    AOPT_U64_SPEC("max_file_size", max_file_size),
    AOPT_U32_SPEC("xfer_resume_ttl_sec", xfer_resume_ttl_sec, 60u, 86400u, 0u),
    AOPT_U32_SPEC("xfer_resume_cap", xfer_resume_cap, 1u, 32u, 0u),
    AOPT_U32_SPEC("xfer_max_window", xfer_max_window, 1u, 32u, 0u),
    AOPT_U32_SPEC("http_pull_chunk_size", http_pull_chunk_size, 65536u, 1048576u, 0u),
    AOPT_STR_SPEC("tls_server_cert", tls_server_cert, 0u),
    AOPT_STR_SPEC("tls_server_key", tls_server_key, 0u),
    AOPT_STR_SPEC("tls_server_ca", tls_server_ca, 0u),
    AOPT_STR_SPEC("tls_client_ca", tls_client_ca, 0u),
    AOPT_STR_SPEC("tls_client_cert", tls_client_cert, 0u),
    AOPT_STR_SPEC("tls_client_key", tls_client_key, 0u),
    AOPT_BOOL_SPEC("tls_insecure", tls_insecure),
    AOPT_BOOL_SPEC("encrypt", encrypt),
    AOPT_STR_SPEC("cors_origin", cors_origin, AOPT_F_NO_CRLF),
    AOPT_STR_SPEC("dns", dns_server, 0u),
    { "log_level", 0u, 0u, 0u, AOPT_LOG_LEVEL, 0u, 0u, 0u },
};

#define AGENT_OPT_COUNT (sizeof(g_agent_opts) / sizeof(g_agent_opts[0]))

typedef char agent_opt_count_fits_u32_mask[(AGENT_OPT_COUNT <= 32u) ? 1 : -1];

static void agent_fmt_cli_opt(const char *cfg_key, char out[24]) {
    size_t i;
    for (i = 0u; i < 23u && cfg_key[i] != '\0'; i++) {
        out[i] = (cfg_key[i] == '_') ? '-' : cfg_key[i];
    }
    out[i] = '\0';
}

static void agent_fmt_env_name(const char *cfg_key, char out[32]) {
    static const char k_pfx[] = "OPSLET_";
    size_t i;
    memcpy(out, k_pfx, sizeof(k_pfx) - 1u);
    for (i = 0u; i + sizeof(k_pfx) < 32u && cfg_key[i] != '\0'; i++) {
        char c = cfg_key[i];
        out[sizeof(k_pfx) - 1u + i] = (c >= 'a' && c <= 'z') ? (char) (c - 'a' + 'A') : c;
    }
    out[sizeof(k_pfx) - 1u + i] = '\0';
}

static int find_agent_opt_by_key(const char *key) {
    size_t i;
    if (key == NULL) {
        return -1;
    }
    for (i = 0u; i < AGENT_OPT_COUNT; i++) {
        if (strcmp(g_agent_opts[i].cfg_key, key) == 0) {
            return (int) i;
        }
    }
    return -1;
}

static int find_agent_val_opt_by_cli(const char *opt_name) {
    size_t i;
    if (opt_name == NULL) {
        return -1;
    }
    if (strcmp(opt_name, "id") == 0) {
        return 0; /* node_id */
    }
    for (i = 0u; i < AGENT_OPT_COUNT; i++) {
        char cli_buf[24];
        if ((g_agent_opts[i].flags & AOPT_F_CLI_BOOL_FLAG) != 0u) {
            continue;
        }
        agent_fmt_cli_opt(g_agent_opts[i].cfg_key, cli_buf);
        if (strcmp(cli_buf, opt_name) == 0) {
            return (int) i;
        }
    }
    return -1;
}

static int apply_u32_spec(opslet_config_t *cfg, const agent_opt_spec_t *spec,
                          uint32_t u, const char *label, const char *raw_val,
                          char *err_buf, size_t err_cap) {
    if (u < spec->min_val || u > spec->max_val) {
        if ((spec->flags & AOPT_F_POLL_MS) != 0u) {
            if (raw_val != NULL) {
                cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, raw_val);
            } else {
                cfg_errf(err_buf, err_cap, "invalid %s '%u'", label, u);
            }
        } else {
            cfg_errf(err_buf, err_cap, "%s must be in %u..%u", label, spec->min_val, spec->max_val);
        }
        return -1;
    }
    *(uint32_t *) (void *) ((char *) cfg + spec->offset) =
        ((spec->flags & AOPT_F_POLL_MS) != 0u) ? (u * 1000u) : u;
    return 0;
}

static int apply_config_spec(opslet_config_t *cfg, const agent_opt_spec_t *spec,
                             const char *val, const char *label_override,
                             char *err_buf, size_t err_cap) {
    const char *label = (label_override != NULL) ? label_override : spec->cfg_key;
    uint32_t u = 0u;
    uint64_t u64 = 0u;
    bool b = false;

    switch ((agent_opt_kind_t) spec->kind) {
    case AOPT_STR:
        if (apply_kv_str(label, (char *) cfg + spec->offset, spec->cap, val,
                         err_buf, err_cap) != 0) {
            return -1;
        }
        if ((spec->flags & AOPT_F_ENV_SECRET) != 0u) {
            *(bool *) (void *) ((char *) cfg + spec->overflow_off) = false;
        }
        return 0;
    case AOPT_U32:
        if (!opslet_parse_u32_cstr(val, &u)) {
            if ((spec->flags & AOPT_F_POLL_MS) != 0u) {
                cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            } else {
                cfg_errf(err_buf, err_cap, "%s must be in %u..%u", label, spec->min_val, spec->max_val);
            }
            return -1;
        }
        return apply_u32_spec(cfg, spec, u, label, val, err_buf, err_cap);
    case AOPT_U64:
        if (!opslet_parse_u64_cstr(val, &u64)) {
            cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            return -1;
        }
        *(uint64_t *) (void *) ((char *) cfg + spec->offset) = u64;
        return 0;
    case AOPT_BOOL:
        if (!opslet_parse_bool_strict(val, &b)) {
            cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            return -1;
        }
        *(bool *) (void *) ((char *) cfg + spec->offset) = b;
        return 0;
    case AOPT_LOG_LEVEL: {
        opslet_log_level_t lv = OPSLET_LOG_INFO;
        if (!opslet_log_parse_level(val, &lv)) {
            cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            return -1;
        }
        cfg->log_level = lv;
        cfg->log_level_explicit = true;
        cfg->log_level_env_invalid = false;
        cfg->log_level_env_raw[0] = '\0';
        return 0;
    }
    }
    return -1;
}

static int apply_env_vars(opslet_config_t *cfg, uint32_t *deferred_mask,
                          char deferred_msgs[][128], size_t msg_cap,
                          char *err_buf, size_t err_cap) {
    char buf[512];
    char env_name[32];
    size_t i;
    int env_rc;

    *deferred_mask = 0u;

    for (i = 0u; i < AGENT_OPT_COUNT; i++) {
        const agent_opt_spec_t *spec = &g_agent_opts[i];
        agent_fmt_env_name(spec->cfg_key, env_name);

        if ((spec->flags & AOPT_F_ENV_SECRET) != 0u) {
            char *dst = (char *) cfg + spec->offset;
            bool *ovf = (bool *) (void *) ((char *) cfg + spec->overflow_off);
            env_rc = pal_getenv_utf8(env_name, buf, sizeof(buf));
            if (env_rc == -2 || (env_rc == 1 && opslet_str_copy(dst, spec->cap, buf) != 0)) {
                opslet_sec_wipe(dst, spec->cap);
                *ovf = true;
            } else if (env_rc == 1) {
                *ovf = false;
            }
            opslet_sec_wipe(buf, sizeof(buf));
            continue;
        }

        if (spec->kind == AOPT_LOG_LEVEL) {
            char env_log[64];
            env_log[0] = '\0';
            env_rc = pal_getenv_utf8(env_name, env_log, sizeof(env_log));
            if (env_rc == 1 || env_rc == -2) {
                opslet_log_level_t lv = OPSLET_LOG_INFO;
                if (env_rc == 1 && opslet_log_parse_level(env_log, &lv)) {
                    cfg->log_level = lv;
                    cfg->log_level_explicit = true;
                    cfg->log_level_env_invalid = false;
                    cfg->log_level_env_raw[0] = '\0';
                } else {
                    /* Deferred: a CLI --log-level value may still override it. */
                    cfg->log_level_env_invalid = true;
                    (void) opslet_snprintf(cfg->log_level_env_raw, sizeof(cfg->log_level_env_raw),
                                           "%s", env_log);
                }
            }
            continue;
        }

        env_rc = pal_getenv_utf8(env_name, buf, sizeof(buf));
        if ((spec->flags & AOPT_F_ENV_IMMEDIATE) != 0u) {
            if (env_rc == -2) {
                opslet_sec_wipe(buf, sizeof(buf));
                cfg_errf(err_buf, err_cap, "%s value is too long", env_name);
                return -1;
            }
            if (env_rc == 1 && apply_config_spec(cfg, spec, buf, env_name,
                                                 err_buf, err_cap) != 0) {
                opslet_sec_wipe(buf, sizeof(buf));
                return -1;
            }
            continue;
        }

        if (env_rc == -2) {
            *deferred_mask |= (1u << i);
            (void) opslet_snprintf(deferred_msgs[i], msg_cap,
                                   "%s value is too long", env_name);
        } else if (env_rc == 1) {
            char tmp_err[128];
            tmp_err[0] = '\0';
            if (apply_config_spec(cfg, spec, buf, env_name,
                                  tmp_err, sizeof(tmp_err)) != 0) {
                /* Defer until after CLI parsing so an explicit CLI flag can override. */
                *deferred_mask |= (1u << i);
                (void) opslet_snprintf(deferred_msgs[i], msg_cap, "%s",
                                       tmp_err[0] != '\0' ? tmp_err : "invalid environment variable");
            }
        }
    }
    opslet_sec_wipe(buf, sizeof(buf));
    return 0;
}

static int json_reject_removed(const char *buf, size_t len, const char *key,
                               char *err_buf, size_t err_cap) {
    char tmp[8];
    int rc = opslet_json_get_str(buf, len, key, tmp, sizeof(tmp));
    opslet_sec_wipe(tmp, sizeof(tmp));
    if (rc == OPSLET_E_JSON) {
        opslet_snprintf(err_buf, err_cap, "invalid JSON syntax in config file");
        return -1;
    }
    if (rc != OPSLET_E_NOT_FOUND) {
        opslet_snprintf(err_buf, err_cap, "config field '%s' is removed and no longer supported", key);
        return -1;
    }
    return 0;
}

static int load_json_config_cb(const char *buf, size_t len, void *user_data,
                               char *err_buf, size_t err_cap) {
    static const char k_removed[4][9] = {"mode", "tls_ca", "tls_cert", "tls_key"};
    opslet_config_t *cfg = (opslet_config_t *) user_data;
    char tmp[64];
    size_t i;
    int rc = -1;

    memset(tmp, 0, sizeof(tmp));

    for (i = 0u; i < AGENT_OPT_COUNT; i++) {
        const agent_opt_spec_t *spec = &g_agent_opts[i];
        bool found = false;

        switch ((agent_opt_kind_t) spec->kind) {
        case AOPT_STR:
            if (opslet_conf_json_str(buf, len, spec->cfg_key,
                                     (char *) cfg + spec->offset, spec->cap,
                                     &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found && (spec->flags & AOPT_F_ENV_SECRET) != 0u) {
                *(bool *) (void *) ((char *) cfg + spec->overflow_off) = false;
            }
            break;
        case AOPT_U32: {
            uint32_t u = 0u;
            if (opslet_conf_json_u32(buf, len, spec->cfg_key, &u,
                                     &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found && apply_u32_spec(cfg, spec, u, spec->cfg_key, NULL,
                                        err_buf, err_cap) != 0) {
                goto out;
            }
            break;
        }
        case AOPT_U64: {
            uint64_t u64 = 0u;
            if (opslet_conf_json_u64(buf, len, spec->cfg_key, &u64,
                                     &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found) {
                *(uint64_t *) (void *) ((char *) cfg + spec->offset) = u64;
            }
            break;
        }
        case AOPT_BOOL: {
            bool b = false;
            if (opslet_conf_json_bool(buf, len, spec->cfg_key, &b,
                                      &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found) {
                *(bool *) (void *) ((char *) cfg + spec->offset) = b;
            }
            break;
        }
        case AOPT_LOG_LEVEL:
            if (opslet_conf_json_str(buf, len, spec->cfg_key, tmp, sizeof(tmp),
                                     &found, err_buf, err_cap) != 0) {
                goto out;
            }
            if (found) {
                opslet_log_level_t lv = OPSLET_LOG_INFO;
                if (!opslet_log_parse_level(tmp, &lv)) {
                    opslet_snprintf(err_buf, err_cap, "invalid log_level '%s'", tmp);
                    goto out;
                }
                cfg->log_level = lv;
                cfg->log_level_explicit = true;
            }
            break;
        }
    }

    for (i = 0u; i < sizeof(k_removed) / sizeof(k_removed[0]); i++) {
        if (json_reject_removed(buf, len, k_removed[i], err_buf, err_cap) != 0) {
            goto out;
        }
    }

    rc = 0;

out:
    opslet_sec_wipe(tmp, sizeof(tmp));
    return rc;
}

static int load_kv_config_cb(const char *key, const char *val, void *user_data,
                             char *err_buf, size_t err_cap) {
    opslet_config_t *cfg = (opslet_config_t *) user_data;
    int idx = find_agent_opt_by_key(key);
    if (idx < 0) {
        cfg_errf(err_buf, err_cap, "unknown config key '%s'", key);
        return -1;
    }
    return apply_config_spec(cfg, &g_agent_opts[idx], val, NULL, err_buf, err_cap);
}

/* Four-stage config loading: defaults < config file (-c) < env (OPSLET_*) < CLI flags.
 * Pass 1 handles -h/-V and locates -c/--config before loading config and env. */
int opslet_config_parse_args_ex(opslet_config_t *cfg, int argc, char **argv,
                                char *err_buf, size_t err_cap) {
    uint32_t deferred_env_mask = 0u;
    char deferred_env_msgs[32][128];
    int i;

    if (err_buf != NULL && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    memset(deferred_env_msgs, 0, sizeof(deferred_env_msgs));

    /* First pass: check -h/-V and -c/--config */
    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            cfg->show_help = true;
            return 0;
        }
        if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            cfg->show_version = true;
            return 0;
        }
        if (strcmp(arg, "-c") == 0 || strcmp(arg, "--config") == 0) {
            const char *val;
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                cfg_errf(err_buf, err_cap, "%s requires a file path", arg);
                return -1;
            }
            val = argv[++i];
            if (strlen(val) >= sizeof(cfg->config_path)) {
                cfg_errf(err_buf, err_cap, "%s path too long", arg);
                return -1;
            }
            opslet_str_copy(cfg->config_path, sizeof(cfg->config_path), val);
        } else if (strncmp(arg, "--config=", 9) == 0) {
            const char *val = arg + 9;
            if (val[0] == '\0') {
                cfg_errf(err_buf, err_cap, "--config requires a file path");
                return -1;
            }
            if (strlen(val) >= sizeof(cfg->config_path)) {
                cfg_errf(err_buf, err_cap, "--config path too long");
                return -1;
            }
            opslet_str_copy(cfg->config_path, sizeof(cfg->config_path), val);
        } else if (strncmp(arg, "--", 2) == 0 &&
                   strchr(arg + 2, '=') == NULL &&
                   strcmp(arg, "--tls-insecure") != 0 &&
                   strcmp(arg, "--encrypt") != 0 &&
                   strcmp(arg, "--check-config") != 0
#ifdef _WIN32
                   && strcmp(arg, "--win-service") != 0
#endif
                   ) {
            if (i + 1 < argc) {
                i++;
            }
        }
    }

    /* Stage 2: Load config file if -c/--config was specified */
    if (cfg->config_path[0] != '\0') {
        char file_err[256];
        file_err[0] = '\0';
        if (opslet_conf_load_file(cfg->config_path, load_json_config_cb,
                                  load_kv_config_cb, cfg, file_err, sizeof(file_err)) != 0) {
            cfg_errf(err_buf, err_cap, "%s",
                     file_err[0] != '\0' ? file_err : "failed to load config file");
            return -1;
        }
    }

    /* Stage 3: Environment variables override defaults and config file */
    if (apply_env_vars(cfg, &deferred_env_mask, deferred_env_msgs,
                       sizeof(deferred_env_msgs[0]), err_buf, err_cap) != 0) {
        return -1;
    }

    /* Stage 4: CLI arguments override defaults, config file, and env vars */
    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-c") == 0 || strcmp(arg, "--config") == 0) {
            i++;
            continue;
        }
        if (strncmp(arg, "--config=", 9) == 0) {
            continue;
        }
        if (strcmp(arg, "--tls-insecure") == 0) {
            cfg->tls_insecure = true;
            continue;
        }
        if (strcmp(arg, "--encrypt") == 0) {
            cfg->encrypt = true;
            continue;
        }
        if (strcmp(arg, "--check-config") == 0) {
            cfg->check_config = true;
            continue;
        }
#ifdef _WIN32
        if (strcmp(arg, "--win-service") == 0) {
            cfg->win_service = true;
            continue;
        }
#endif
        if (strncmp(arg, "--", 2) == 0) {
            const char *opt = arg + 2;
            const char *eq = strchr(opt, '=');
            int opt_idx = -1;
            const char *val = NULL;
            if (eq != NULL) {
                char kbuf[64];
                size_t klen = (size_t) (eq - opt);
                if (klen >= sizeof(kbuf)) {
                    cfg_errf(err_buf, err_cap, "unknown option '%s'", arg);
                    return -1;
                }
                memcpy(kbuf, opt, klen);
                kbuf[klen] = '\0';
                opt_idx = find_agent_val_opt_by_cli(kbuf);
                if (opt_idx < 0) {
                    cfg_errf(err_buf, err_cap, "unknown option '--%s'", kbuf);
                    return -1;
                }
                val = eq + 1;
            } else {
                opt_idx = find_agent_val_opt_by_cli(opt);
                if (opt_idx < 0) {
                    cfg_errf(err_buf, err_cap, "unknown option '%s'", arg);
                    return -1;
                }
                if (i + 1 >= argc) {
                    cfg_errf(err_buf, err_cap, "option '%s' requires a value", arg);
                    return -1;
                }
                val = argv[++i];
            }
            if (apply_config_spec(cfg, &g_agent_opts[opt_idx], val, NULL, err_buf, err_cap) != 0) {
                return -1;
            }
            deferred_env_mask &= ~(1u << (unsigned) opt_idx);
        } else {
            cfg_errf(err_buf, err_cap, "unexpected argument '%s'", arg);
            return -1;
        }
    }

    if (deferred_env_mask != 0u) {
        size_t j;
        for (j = 0u; j < AGENT_OPT_COUNT; j++) {
            if ((deferred_env_mask & (1u << j)) != 0u) {
                cfg_errf(err_buf, err_cap, "%s", deferred_env_msgs[j]);
                return -1;
            }
        }
    }

    return 0;
}

int opslet_config_parse_args(opslet_config_t *cfg, int argc, char **argv) {
    return opslet_config_parse_args_ex(cfg, argc, argv, NULL, 0u);
}

static bool url_requires_tls(const char *url) {
    return strncmp(url, "https://", 8) == 0 ||
           strncmp(url, "wss://", 6) == 0 ||
           strncmp(url, "mqtts://", 8) == 0 ||
           strncmp(url, "ssl://", 6) == 0 ||
           strncmp(url, "tls://", 6) == 0 ||
           strncmp(url, "tcps://", 7) == 0;
}

static bool url_is_http_or_https(const char *url) {
    return strncmp(url, "http://", 7) == 0 || strncmp(url, "https://", 8) == 0;
}

static bool url_is_ws_or_wss(const char *url) {
    return strncmp(url, "ws://", 5) == 0 || strncmp(url, "wss://", 6) == 0;
}

static bool mqtt_url_scheme_valid(const char *url) {
    return strncmp(url, "mqtt://", 7) == 0 || strncmp(url, "mqtts://", 8) == 0 ||
           strncmp(url, "tcp://", 6) == 0 || strncmp(url, "tcps://", 7) == 0 ||
           strncmp(url, "ssl://", 6) == 0 || strncmp(url, "tls://", 6) == 0 ||
           strncmp(url, "ws://", 5) == 0 || strncmp(url, "wss://", 6) == 0;
}

bool opslet_config_client_needs_tls(const opslet_config_t *cfg) {
    if (cfg == NULL) {
        return false;
    }
    if ((cfg->transports & (OPSLET_TRANS_HTTP_CLI | OPSLET_TRANS_WS_CLI)) != 0u &&
        url_requires_tls(cfg->console_url)) {
        return true;
    }
    if ((cfg->transports & OPSLET_TRANS_MQTT) != 0u &&
        url_requires_tls(cfg->mqtt_url)) {
        return true;
    }
    return false;
}

static void cfg_err_url(char *err_buf, size_t err_cap,
                        const char *prefix, const char *url, const char *suffix) {
    char safe_url[256];
    opslet_log_redact_url(url, safe_url, sizeof(safe_url));
    cfg_errf(err_buf, err_cap, "%s '%s'%s", prefix, safe_url, suffix);
}

/* Cross-check runtime config against compiled transport/TLS capabilities,
 * normalize DNS override, and canonicalize root_dir if configured. */
int opslet_config_validate_ex(opslet_config_t *cfg, char *err_buf, size_t err_cap) {
    bool server_needs_tls;
    bool client_needs_tls;
    size_t i;

    if (err_buf != NULL && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    cfg->transports = 0u;

    if (cfg->log_level_env_invalid) {
        cfg_errf(err_buf, err_cap, "invalid OPSLET_LOG_LEVEL '%s'", cfg->log_level_env_raw);
        return -1;
    }
    if ((int) cfg->log_level > (int) OPSLET_LOG_MAX_LEVEL) {
        if (cfg->log_level_explicit) {
            if (err_buf != NULL) {
                if (OPSLET_LOG_MAX_LEVEL == 0) {
                    OPSLET_LOGW("config",
                                "logging disabled at compile time (OPSLET_LOG_MAX_LEVEL=OFF); "
                                "requested log level '%s' ignored",
                                opslet_log_level_name(cfg->log_level));
                } else {
                    OPSLET_LOGW("config",
                                "requested log level '%s' exceeds compiled max level '%s'; "
                                "clamping to '%s'",
                                opslet_log_level_name(cfg->log_level),
                                OPSLET_LOG_MAX_LEVEL_NAME,
                                opslet_log_level_name((opslet_log_level_t) OPSLET_LOG_MAX_LEVEL));
                }
            } else if (OPSLET_LOG_MAX_LEVEL == 0) {
                opslet_fprintf(stderr,
                        "warning: logging disabled at compile time (OPSLET_LOG_MAX_LEVEL=OFF); "
                        "requested log level '%s' ignored\n",
                        opslet_log_level_name(cfg->log_level));
            } else {
                opslet_fprintf(stderr,
                        "warning: requested log level '%s' exceeds compiled max level '%s'; "
                        "clamping to '%s'\n",
                        opslet_log_level_name(cfg->log_level),
                        OPSLET_LOG_MAX_LEVEL_NAME,
                        opslet_log_level_name((opslet_log_level_t) OPSLET_LOG_MAX_LEVEL));
            }
        }
        cfg->log_level = (opslet_log_level_t) OPSLET_LOG_MAX_LEVEL;
    }

    if (cfg->token_overflow) {
        cfg_errf(err_buf, err_cap, "OPSLET_TOKEN value is too long");
        return -1;
    }
    if (cfg->mqtt_pass_overflow) {
        cfg_errf(err_buf, err_cap, "OPSLET_MQTT_PASS value is too long");
        return -1;
    }
    if (cfg->token[0] == '\0') {
        cfg_errf(err_buf, err_cap, "--token is required (or set OPSLET_TOKEN)");
        return -1;
    }
    for (i = 0u; i < AGENT_OPT_COUNT; i++) {
        if ((g_agent_opts[i].flags & AOPT_F_NO_CRLF) != 0u &&
            opslet_str_has_crlf((const char *) cfg + g_agent_opts[i].offset)) {
            char cli_buf[24];
            agent_fmt_cli_opt(g_agent_opts[i].cfg_key, cli_buf);
            cfg_errf(err_buf, err_cap, "--%s must not contain CR/LF characters", cli_buf);
            return -1;
        }
    }
    if (cfg->poll_interval_ms < 100u || cfg->poll_interval_ms > 86400000u) {
        cfg_errf(err_buf, err_cap, "poll_interval_ms must be in 100..86400000");
        return -1;
    }
    if (cfg->dns_server[0] != '\0') {
        char norm_dns[128];
        if (opslet_dns_normalize_server(cfg->dns_server, norm_dns, sizeof(norm_dns)) != 0) {
            cfg_errf(err_buf, err_cap,
                     "invalid --dns '%s' (expected IPv4[:port] or udp://IPv4[:port])",
                     cfg->dns_server);
            return -1;
        }
        (void) opslet_str_copy(cfg->dns_server, sizeof(cfg->dns_server), norm_dns);
    }

    if (cfg->node_id[0] == '\0') {
        (void) opslet_str_copy(cfg->node_id, sizeof(cfg->node_id), "opslet-node");
    }
    if (!is_valid_node_id(cfg->node_id)) {
        cfg_errf(err_buf, err_cap,
                 "invalid --id '%s' (allowed: [A-Za-z0-9._:-], 1..127 chars)",
                 cfg->node_id);
        return -1;
    }

    if (cfg->listen_addr[0] == '\0' && cfg->console_url[0] == '\0' && cfg->mqtt_url[0] == '\0') {
#if OPSLET_ENABLE_HTTP_SERVER
        (void) opslet_str_copy(cfg->listen_addr, sizeof(cfg->listen_addr), "http://0.0.0.0:8380");
#elif OPSLET_ENABLE_WS_SERVER
        (void) opslet_str_copy(cfg->listen_addr, sizeof(cfg->listen_addr), "ws://0.0.0.0:8380");
#else
        cfg_errf(err_buf, err_cap, "no transport configured; specify %s%s%s",
                 (OPSLET_ENABLE_HTTP_CLIENT || OPSLET_ENABLE_WS_CLIENT) ? "--console <url>" : "",
                 ((OPSLET_ENABLE_HTTP_CLIENT || OPSLET_ENABLE_WS_CLIENT) && OPSLET_ENABLE_MQTT) ? " and/or " : "",
                 OPSLET_ENABLE_MQTT ? "--mqtt <url>" : "");
        return -1;
#endif
    }

    if (cfg->listen_addr[0] != '\0') {
        bool is_http = url_is_http_or_https(cfg->listen_addr);
        bool is_ws = url_is_ws_or_wss(cfg->listen_addr);
        if (!is_http && !is_ws) {
            cfg_err_url(err_buf, err_cap, "invalid --listen URL scheme", cfg->listen_addr, "");
            return -1;
        }
        if (is_http) {
#if OPSLET_ENABLE_HTTP_SERVER
            cfg->transports |= OPSLET_TRANS_HTTP_SRV;
#if OPSLET_ENABLE_WS_SERVER
            cfg->transports |= OPSLET_TRANS_WS_SRV;
#endif
#else
#if OPSLET_ENABLE_WS_SERVER
            cfg_errf(err_buf, err_cap,
                     "HTTP server transport is not compiled into this binary "
                     "(use ws:// or wss:// for --listen)");
#else
            cfg_errf(err_buf, err_cap, "HTTP server transport is not compiled into this binary");
#endif
            return -1;
#endif
        } else {
#if OPSLET_ENABLE_WS_SERVER
            cfg->transports |= OPSLET_TRANS_WS_SRV;
#else
            cfg_errf(err_buf, err_cap, "WebSocket server transport is not compiled into this binary");
            return -1;
#endif
        }
    }

    if (cfg->console_url[0] != '\0') {
        if (url_is_http_or_https(cfg->console_url)) {
#if OPSLET_ENABLE_HTTP_CLIENT
            cfg->transports |= OPSLET_TRANS_HTTP_CLI;
#else
            cfg_errf(err_buf, err_cap, "reverse HTTP client transport is not compiled into this binary");
            return -1;
#endif
        } else if (url_is_ws_or_wss(cfg->console_url)) {
#if OPSLET_ENABLE_WS_CLIENT
            cfg->transports |= OPSLET_TRANS_WS_CLI;
#else
            cfg_errf(err_buf, err_cap, "reverse WebSocket client transport is not compiled into this binary");
            return -1;
#endif
        } else {
            cfg_err_url(err_buf, err_cap, "invalid --console URL scheme", cfg->console_url, "");
            return -1;
        }
    }

    if (cfg->mqtt_url[0] != '\0') {
        if (!mqtt_url_scheme_valid(cfg->mqtt_url)) {
            cfg_err_url(err_buf, err_cap, "invalid --mqtt URL scheme", cfg->mqtt_url, "");
            return -1;
        }
#if OPSLET_ENABLE_MQTT
        cfg->transports |= OPSLET_TRANS_MQTT;
        if (cfg->mqtt_prefix[0] == '\0') {
            (void) opslet_str_copy(cfg->mqtt_prefix, sizeof(cfg->mqtt_prefix), "opslet");
        }
        if (!is_valid_mqtt_prefix(cfg->mqtt_prefix)) {
            cfg_errf(err_buf, err_cap, "invalid --mqtt-prefix '%s'", cfg->mqtt_prefix);
            return -1;
        }
        if (cfg->mqtt_pass[0] != '\0' && cfg->mqtt_user[0] == '\0') {
            cfg_errf(err_buf, err_cap,
                     "--mqtt-pass requires --mqtt-user (pass --mqtt-user or set OPSLET_MQTT_USER)");
            return -1;
        }
#else
        cfg_errf(err_buf, err_cap, "MQTT client transport is not compiled into this binary");
        return -1;
#endif
    }

    if (cfg->transports == 0u) {
        cfg_errf(err_buf, err_cap, "no active transport configured");
        return -1;
    }

    if ((cfg->tls_server_cert[0] != '\0') != (cfg->tls_server_key[0] != '\0')) {
        cfg_errf(err_buf, err_cap, "--tls-server-cert and --tls-server-key must be specified together");
        return -1;
    }
    if ((cfg->tls_client_cert[0] != '\0') != (cfg->tls_client_key[0] != '\0')) {
        cfg_errf(err_buf, err_cap, "--tls-client-cert and --tls-client-key must be specified together");
        return -1;
    }

    server_needs_tls =
        ((cfg->transports & (OPSLET_TRANS_HTTP_SRV | OPSLET_TRANS_WS_SRV)) != 0u) &&
        url_requires_tls(cfg->listen_addr);
    client_needs_tls = opslet_config_client_needs_tls(cfg);

#if OPSLET_TLS_NONE
    if (server_needs_tls) {
        cfg_err_url(err_buf, err_cap, "TLS listen address", cfg->listen_addr,
                    " requires OPSLET_TLS_BACKEND != NONE");
        return -1;
    }
    if (client_needs_tls) {
        if ((cfg->transports & (OPSLET_TRANS_HTTP_CLI | OPSLET_TRANS_WS_CLI)) != 0u &&
            url_requires_tls(cfg->console_url)) {
            cfg_err_url(err_buf, err_cap, "TLS console URL", cfg->console_url,
                        " requires OPSLET_TLS_BACKEND != NONE");
            return -1;
        }
        if ((cfg->transports & OPSLET_TRANS_MQTT) != 0u &&
            url_requires_tls(cfg->mqtt_url)) {
            cfg_err_url(err_buf, err_cap, "TLS MQTT URL", cfg->mqtt_url,
                        " requires OPSLET_TLS_BACKEND != NONE");
            return -1;
        }
    }
#elif OPSLET_TLS_BUILTIN
    if (cfg->tls_server_ca[0] != '\0') {
        cfg_errf(err_buf, err_cap, "--tls-server-ca requires MBEDTLS/OPENSSL + mTLS");
        return -1;
    }
    if (server_needs_tls &&
        (cfg->tls_server_cert[0] == '\0' || cfg->tls_server_key[0] == '\0')) {
        cfg_err_url(err_buf, err_cap, "TLS listen address", cfg->listen_addr,
                    " requires --tls-server-cert and --tls-server-key");
        return -1;
    }
    if (client_needs_tls) {
        cfg->tls_insecure = true;
    }
#else
    if (server_needs_tls &&
        (cfg->tls_server_cert[0] == '\0' || cfg->tls_server_key[0] == '\0')) {
        cfg_err_url(err_buf, err_cap, "TLS listen address", cfg->listen_addr,
                    " requires --tls-server-cert and --tls-server-key");
        return -1;
    }
#if !OPSLET_ENABLE_MTLS
    if (cfg->tls_server_ca[0] != '\0') {
        cfg_errf(err_buf, err_cap, "--tls-server-ca requires OPSLET_ENABLE_MTLS=ON");
        return -1;
    }
#endif
    if (client_needs_tls) {
        if ((cfg->transports & (OPSLET_TRANS_HTTP_CLI | OPSLET_TRANS_WS_CLI)) != 0u &&
            url_requires_tls(cfg->console_url) &&
            !cfg->tls_insecure && cfg->tls_client_ca[0] == '\0') {
            cfg_err_url(err_buf, err_cap, "TLS console URL", cfg->console_url,
                        " requires --tls-client-ca (or pass --tls-insecure to skip verification)");
            return -1;
        }
        if ((cfg->transports & OPSLET_TRANS_MQTT) != 0u &&
            url_requires_tls(cfg->mqtt_url) &&
            !cfg->tls_insecure && cfg->tls_client_ca[0] == '\0') {
            cfg_err_url(err_buf, err_cap, "TLS MQTT URL", cfg->mqtt_url,
                        " requires --tls-client-ca (or pass --tls-insecure to skip verification)");
            return -1;
        }
    }
#endif

    if (cfg->root_dir[0] != '\0') {
        char resolved[PATH_MAX];
        pal_stat_t st;
        if (pal_path_realpath(cfg->root_dir, resolved, sizeof(resolved)) != 0) {
            cfg_errf(err_buf, err_cap, "invalid --root-dir '%s': %s",
                     cfg->root_dir, strerror(errno));
            return -1;
        }
        if (pal_path_stat(resolved, true, &st) != 0 || !st.is_dir) {
            cfg_errf(err_buf, err_cap, "--root-dir '%s' is not a directory", resolved);
            return -1;
        }
        if (strlen(resolved) >= sizeof(cfg->root_dir_real)) {
            cfg_errf(err_buf, err_cap, "resolved --root-dir path too long");
            return -1;
        }
        opslet_str_copy(cfg->root_dir_real, sizeof(cfg->root_dir_real), resolved);
    }

    return 0;
}

int opslet_config_validate(opslet_config_t *cfg) {
    return opslet_config_validate_ex(cfg, NULL, 0u);
}

static bool is_path_sep(char c) {
#ifdef _WIN32
    return c == '/' || c == '\\';
#else
    return c == '/';
#endif
}

#ifdef _WIN32
static bool win_is_device_or_extended_prefix(const char *p) {
    if (p == NULL) {
        return false;
    }
    if (is_path_sep(p[0]) && is_path_sep(p[1]) &&
        (p[2] == '.' || p[2] == '?') &&
        (p[3] == '\0' || is_path_sep(p[3]))) {
        return true;
    }
    return false;
}

static size_t win_root_prefix_len(const char *p) {
    if (p == NULL || win_is_device_or_extended_prefix(p)) {
        return 0u;
    }
    if (isalpha((unsigned char) p[0]) && p[1] == ':' && is_path_sep(p[2])) {
        return 3u; /* e.g. C:\ */
    }
    if (is_path_sep(p[0]) && is_path_sep(p[1])) {
        size_t i = 2u;
        size_t srv_start = i;
        size_t share_start;
        while (p[i] != '\0' && !is_path_sep(p[i])) {
            i++;
        }
        if (i == srv_start || !is_path_sep(p[i])) {
            return 0u;
        }
        i++;
        share_start = i;
        while (p[i] != '\0' && !is_path_sep(p[i])) {
            i++;
        }
        if (i == share_start) {
            return 0u;
        }
        return i; /* \\server\share */
    }
    return 0u;
}

static bool win_unc_roots_match(const char *a, size_t alen, const char *b, size_t blen) {
    size_t i;
    if (alen == 0u || alen != blen) {
        return false;
    }
    for (i = 0u; i < alen; i++) {
        if (is_path_sep(a[i]) && is_path_sep(b[i])) {
            continue;
        }
        if (tolower((unsigned char) a[i]) != tolower((unsigned char) b[i])) {
            return false;
        }
    }
    return true;
}

static bool win_is_reserved_dos_name(const char *seg, size_t len) {
    size_t dot = 0u;
    char pfx[4];

    if (seg == NULL || len == 0u) {
        return false;
    }
    /* Match RtlIsDosDeviceName_Ustr: inspect portion before first '.', then strip
     * all trailing spaces before checking exact length. */
    while (dot < len && seg[dot] != '.') {
        dot++;
    }
    while (dot > 0u && seg[dot - 1u] == ' ') {
        dot--;
    }
    if (dot < 3u || dot > 5u) {
        return false;
    }
    pfx[0] = (char) toupper((unsigned char) seg[0]);
    pfx[1] = (char) toupper((unsigned char) seg[1]);
    pfx[2] = (char) toupper((unsigned char) seg[2]);
    pfx[3] = '\0';

    if (dot == 3u) {
        return strcmp(pfx, "CON") == 0 || strcmp(pfx, "PRN") == 0 ||
               strcmp(pfx, "AUX") == 0 || strcmp(pfx, "NUL") == 0;
    }
    if (strcmp(pfx, "COM") != 0 && strcmp(pfx, "LPT") != 0) {
        return false;
    }
    if (dot == 4u) {
        return seg[3] >= '0' && seg[3] <= '9';
    }
    /* dot == 5: superscript digits U+00B2 (²), U+00B3 (³), U+00B9 (¹) in UTF-8 */
    return (unsigned char) seg[3] == 0xC2u &&
           ((unsigned char) seg[4] == 0xB2u ||
            (unsigned char) seg[4] == 0xB3u ||
            (unsigned char) seg[4] == 0xB9u);
}

static bool win_path_has_reserved_dos_component(const char *p, size_t start_off) {
    const char *cur;
    if (p == NULL) {
        return false;
    }
    cur = p + start_off;
    while (*cur != '\0') {
        const char *end;
        while (is_path_sep(*cur)) {
            cur++;
        }
        if (*cur == '\0') {
            break;
        }
        end = cur;
        while (*end != '\0' && !is_path_sep(*end)) {
            end++;
        }
        if (win_is_reserved_dos_name(cur, (size_t) (end - cur))) {
            return true;
        }
        cur = end;
    }
    return false;
}
#endif

static bool path_is_within_root(const char *root, const char *candidate) {
    size_t rlen = strlen(root);
#ifdef _WIN32
    size_t i;
    if (rlen == 0u) {
        return false;
    }
    for (i = 0u; i < rlen; i++) {
        char rc = root[i];
        char cc = candidate[i];
        if (cc == '\0') {
            return false;
        }
        if (is_path_sep(rc) && is_path_sep(cc)) {
            continue;
        }
        if (tolower((unsigned char) rc) != tolower((unsigned char) cc)) {
            return false;
        }
    }
    if (is_path_sep(root[rlen - 1u])) {
        return true;
    }
    return candidate[rlen] == '\0' || is_path_sep(candidate[rlen]);
#else
    if (rlen == 1u && root[0] == '/') {
        return candidate[0] == '/';
    }
    if (strncmp(candidate, root, rlen) != 0) {
        return false;
    }
    return candidate[rlen] == '\0' || candidate[rlen] == '/';
#endif
}

static int normalize_joined_path(const char *base_real, const char *suffix,
                                 char *out_norm, size_t out_cap) {
    typedef struct {
        const char *ptr;
        size_t      len;
    } seg_t;
    seg_t stack[256];
    size_t depth = 0u;
    const char *p;
    size_t pos = 0u;
    size_t i;
#ifdef _WIN32
    size_t root_len = win_root_prefix_len(base_real);
    const char sep = '\\';
    if (root_len == 0u || root_len >= out_cap) {
        return -1;
    }
    for (i = 0u; i < root_len; i++) {
        char ch = base_real[i];
        if (ch == '/') {
            ch = '\\';
        }
        if (i == 0u && root_len == 3u && isalpha((unsigned char) ch)) {
            ch = (char) toupper((unsigned char) ch);
        }
        out_norm[pos++] = ch;
    }
    p = base_real + root_len;
#else
    const char sep = '/';
    p = base_real;
#endif

    while (*p != '\0') {
        const char *end;
        size_t slen;
        while (is_path_sep(*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        end = p;
        while (*end != '\0' && !is_path_sep(*end)) {
            end++;
        }
        slen = (size_t) (end - p);
        if (slen == 1u && p[0] == '.') {
            /* skip */
        } else if (slen == 2u && p[0] == '.' && p[1] == '.') {
            if (depth > 0u) {
                depth--;
            }
        } else {
            if (depth >= 256u) {
                return -1;
            }
            stack[depth].ptr = p;
            stack[depth].len = slen;
            depth++;
        }
        p = end;
    }

    p = suffix;
    while (p != NULL && *p != '\0') {
        const char *end;
        size_t slen;
        while (is_path_sep(*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        end = p;
        while (*end != '\0' && !is_path_sep(*end)) {
            end++;
        }
        slen = (size_t) (end - p);
        if (slen == 1u && p[0] == '.') {
            /* skip */
        } else if (slen == 2u && p[0] == '.' && p[1] == '.') {
            if (depth > 0u) {
                depth--;
            }
        } else {
            if (depth >= 256u) {
                return -1;
            }
            stack[depth].ptr = p;
            stack[depth].len = slen;
            depth++;
        }
        p = end;
    }

#ifdef _WIN32
    if (depth == 0u) {
        out_norm[pos] = '\0';
        return 0;
    }
    for (i = 0; i < depth; i++) {
        bool need_sep = (pos == 0u || !is_path_sep(out_norm[pos - 1u]));
        if (pos + (need_sep ? 1u : 0u) + stack[i].len >= out_cap) {
            return -1;
        }
        if (need_sep) {
            out_norm[pos++] = sep;
        }
        memcpy(out_norm + pos, stack[i].ptr, stack[i].len);
        pos += stack[i].len;
    }
    out_norm[pos] = '\0';
    return 0;
#else
    if (out_cap < 2u) {
        return -1;
    }
    if (depth == 0u) {
        out_norm[0] = sep;
        out_norm[1] = '\0';
        return 0;
    }
    for (i = 0; i < depth; i++) {
        if (pos + 1u + stack[i].len >= out_cap) {
            return -1;
        }
        out_norm[pos++] = sep;
        memcpy(out_norm + pos, stack[i].ptr, stack[i].len);
        pos += stack[i].len;
    }
    out_norm[pos] = '\0';
    return 0;
#endif
}

/* Enforce root_dir sandboxing for both existing and not-yet-created paths.
 * Canonicalizes the longest existing ancestor via pal_path_realpath(), lexically
 * resolves the remaining tail, rejects dangling symlinks, and checks root
 * containment BEFORE reporting 404 so callers cannot probe outside-root existence. */
int opslet_path_check_root(const opslet_config_t *cfg,
                           const char *path,
                           bool allow_nonexistent_leaf,
                           char *out_path,
                           size_t out_cap) {
    char resolved[PATH_MAX];
    char abs_buf[PATH_MAX];
    size_t plen;
    bool had_trailing_slash;
#ifdef _WIN32
    size_t root_min_len = 0u;
#endif

    if (cfg == NULL || path == NULL || path[0] == '\0') {
        return OPSLET_ERR_BAD_REQUEST;
    }

    if (cfg->root_dir_real[0] == '\0') {
        if (out_path != NULL && out_cap > 0) {
            if (strlen(path) >= out_cap) {
                return OPSLET_ERR_BAD_REQUEST;
            }
            opslet_str_copy(out_path, out_cap, path);
        }
        return OPSLET_ERR_OK;
    }

    plen = strlen(path);
    had_trailing_slash = (plen > 1u && is_path_sep(path[plen - 1u]));
    if (allow_nonexistent_leaf && had_trailing_slash) {
        return OPSLET_ERR_BAD_REQUEST;
    }

#ifdef _WIN32
    /* Reject Win32 device / extended namespaces (\\.\, \\?\) before touching the filesystem */
    if (win_is_device_or_extended_prefix(path)) {
        return OPSLET_ERR_FORBIDDEN;
    }
    /* Reject drive-relative paths (e.g. "C:foo") and NTFS ADS colons after index 1 */
    if (isalpha((unsigned char) path[0]) && path[1] == ':' && !is_path_sep(path[2])) {
        return OPSLET_ERR_BAD_REQUEST;
    }
    {
        size_t start_colon = (isalpha((unsigned char) path[0]) && path[1] == ':') ? 2u : 0u;
        if (strchr(path + start_colon, ':') != NULL) {
            return OPSLET_ERR_BAD_REQUEST;
        }
    }
    /* For UNC inputs (\\server\share...), enforce same-share containment BEFORE any
     * CreateFileW/GetFileAttributesExW call to prevent outbound SMB / NTLM leaks. */
    if (is_path_sep(path[0]) && is_path_sep(path[1])) {
        size_t in_unc_len = win_root_prefix_len(path);
        size_t root_unc_len;
        if (in_unc_len == 0u) {
            return OPSLET_ERR_BAD_REQUEST;
        }
        if (!(is_path_sep(cfg->root_dir_real[0]) && is_path_sep(cfg->root_dir_real[1]))) {
            return OPSLET_ERR_FORBIDDEN;
        }
        root_unc_len = win_root_prefix_len(cfg->root_dir_real);
        if (!win_unc_roots_match(path, in_unc_len, cfg->root_dir_real, root_unc_len)) {
            return OPSLET_ERR_FORBIDDEN;
        }
    }

    if (win_root_prefix_len(path) > 0u) {
        if (plen >= sizeof(abs_buf)) {
            return OPSLET_ERR_BAD_REQUEST;
        }
        memcpy(abs_buf, path, plen + 1u);
    } else if (is_path_sep(path[0])) {
        /* Single leading slash: anchor to root_dir_real's drive so containment check applies */
        if (isalpha((unsigned char) cfg->root_dir_real[0]) && cfg->root_dir_real[1] == ':') {
            int n = opslet_snprintf(abs_buf, sizeof(abs_buf), "%c:%s", cfg->root_dir_real[0], path);
            if (n < 0 || (size_t) n >= sizeof(abs_buf)) {
                return OPSLET_ERR_BAD_REQUEST;
            }
        } else {
            return OPSLET_ERR_FORBIDDEN;
        }
    } else {
        size_t rlen = strlen(cfg->root_dir_real);
        const char *join_sep = (rlen > 0u && is_path_sep(cfg->root_dir_real[rlen - 1u])) ? "" : "\\";
        int n = opslet_snprintf(abs_buf, sizeof(abs_buf), "%s%s%s", cfg->root_dir_real, join_sep, path);
        if (n < 0 || (size_t) n >= sizeof(abs_buf)) {
            return OPSLET_ERR_BAD_REQUEST;
        }
    }
    {
        size_t k;
        for (k = 0u; abs_buf[k] != '\0'; k++) {
            if (abs_buf[k] == '/') {
                abs_buf[k] = '\\';
            }
        }
        root_min_len = win_root_prefix_len(abs_buf);
        if (root_min_len == 0u) {
            return OPSLET_ERR_BAD_REQUEST;
        }
    }
    {
        size_t alen = strlen(abs_buf);
        while (alen > root_min_len && abs_buf[alen - 1u] == '\\') {
            abs_buf[--alen] = '\0';
        }
    }
    /* Reject reserved DOS device names (CON, NUL, COM1, ...) before opening any handle */
    if (win_path_has_reserved_dos_component(abs_buf, root_min_len)) {
        return OPSLET_ERR_BAD_REQUEST;
    }
#else
    /* Convert relative paths against root_dir_real */
    if (path[0] == '/') {
        if (plen >= sizeof(abs_buf)) {
            return OPSLET_ERR_BAD_REQUEST;
        }
        memcpy(abs_buf, path, plen + 1u);
    } else {
        int n;
        if (cfg->root_dir_real[0] == '/' && cfg->root_dir_real[1] == '\0') {
            n = opslet_snprintf(abs_buf, sizeof(abs_buf), "/%s", path);
        } else {
            n = opslet_snprintf(abs_buf, sizeof(abs_buf), "%s/%s", cfg->root_dir_real, path);
        }
        if (n < 0 || (size_t) n >= sizeof(abs_buf)) {
            return OPSLET_ERR_BAD_REQUEST;
        }
    }

    /* Strip trailing slashes except root "/" */
    {
        size_t alen = strlen(abs_buf);
        while (alen > 1u && abs_buf[alen - 1u] == '/') {
            abs_buf[--alen] = '\0';
        }
    }
#endif

    /* Try resolving full path first (covers existing files, dirs, and valid symlinks) */
    if (pal_path_realpath(abs_buf, resolved, sizeof(resolved)) == 0) {
        if (!path_is_within_root(cfg->root_dir_real, resolved)) {
            return OPSLET_ERR_FORBIDDEN;
        }
        if (out_path != NULL && out_cap > 0) {
            if (strlen(resolved) >= out_cap) {
                return OPSLET_ERR_BAD_REQUEST;
            }
            opslet_str_copy(out_path, out_cap, resolved);
        }
        return OPSLET_ERR_OK;
    }

    if (errno == EACCES || errno == ELOOP) {
        return OPSLET_ERR_FORBIDDEN;
    }
    if (errno == ENAMETOOLONG) {
        return OPSLET_ERR_BAD_REQUEST;
    }

    /* Reject dangling symlinks / reparse points outright */
    {
        pal_stat_t lst;
        if (pal_path_stat(abs_buf, false, &lst) == 0 && lst.is_link) {
            return OPSLET_ERR_FORBIDDEN;
        }
    }

    /* Walk up to the longest existing ancestor, canonicalize it, and lexically normalize tail */
    {
        char prefix[PATH_MAX];
        char prefix_real[PATH_MAX];
        char norm[PATH_MAX];
        size_t cut = strlen(abs_buf);
        size_t peeled = 0u;
        const char *tail = "";
        bool resolved_ancestor = false;

        opslet_str_copy(prefix, sizeof(prefix), abs_buf);
        while (cut > 0u) {
#ifdef _WIN32
            char *slash;
            if (cut <= root_min_len) {
                break;
            }
            slash = strrchr(prefix, '\\');
            if (slash == NULL) {
                break;
            }
            peeled++;
            if ((size_t) (slash - prefix) < root_min_len) {
                prefix[root_min_len] = '\0';
                cut = root_min_len;
                tail = abs_buf + root_min_len;
                if (is_path_sep(*tail)) {
                    tail++;
                }
            } else {
                *slash = '\0';
                cut = (size_t) (slash - prefix);
                tail = abs_buf + cut + 1u;
            }
#else
            char *slash = strrchr(prefix, '/');
            if (slash == NULL) {
                break;
            }
            peeled++;
            if (slash == prefix) {
                prefix[1] = '\0';
                cut = 1u;
                tail = abs_buf + 1u;
            } else {
                *slash = '\0';
                cut = (size_t) (slash - prefix);
                tail = abs_buf + cut + 1u;
            }
#endif

            if (pal_path_realpath(prefix, prefix_real, sizeof(prefix_real)) == 0) {
                resolved_ancestor = true;
                break;
            }
            if (errno == EACCES || errno == ELOOP) {
                return OPSLET_ERR_FORBIDDEN;
            }
#ifdef _WIN32
            if (cut <= root_min_len) {
                break;
            }
#else
            if (cut == 1u && prefix[0] == '/') {
                break;
            }
#endif
        }

        if (!resolved_ancestor) {
            /* Prevent drive/share existence oracle: check lexical containment before returning 404 */
            if (normalize_joined_path(abs_buf, NULL, norm, sizeof(norm)) != 0 ||
                !path_is_within_root(cfg->root_dir_real, norm)) {
                return OPSLET_ERR_FORBIDDEN;
            }
            return OPSLET_ERR_NOT_FOUND;
        }

        if (normalize_joined_path(prefix_real, tail, norm, sizeof(norm)) != 0) {
            return OPSLET_ERR_BAD_REQUEST;
        }

        /* Enforce root_dir containment BEFORE returning 404 (prevents existence oracle & .. escape) */
        if (!path_is_within_root(cfg->root_dir_real, norm)) {
            return OPSLET_ERR_FORBIDDEN;
        }

        if (!allow_nonexistent_leaf) {
            return OPSLET_ERR_NOT_FOUND;
        }

        /* For PUT/create: immediate parent must already exist as a directory (single leaf peeled) */
        if (peeled != 1u || tail[0] == '\0' || strcmp(tail, ".") == 0 ||
            strcmp(tail, "..") == 0 || strchr(tail, '/') != NULL
#ifdef _WIN32
            || strchr(tail, '\\') != NULL
#endif
        ) {
            return OPSLET_ERR_NOT_FOUND;
        }
#ifdef _WIN32
        /* Reject trailing dot/space on new Windows leaf names (Win32 silently strips them) */
        {
            size_t tlen = strlen(tail);
            if (tlen > 0u && (tail[tlen - 1u] == '.' || tail[tlen - 1u] == ' ')) {
                return OPSLET_ERR_BAD_REQUEST;
            }
        }
#endif

        {
            pal_stat_t pst;
            if (pal_path_stat(prefix_real, true, &pst) != 0 || !pst.is_dir) {
                return OPSLET_ERR_NOT_FOUND;
            }
        }
        {
            pal_stat_t lst;
            if (pal_path_stat(norm, false, &lst) == 0 && lst.is_link) {
                return OPSLET_ERR_FORBIDDEN;
            }
        }

        if (out_path != NULL && out_cap > 0) {
            if (strlen(norm) >= out_cap) {
                return OPSLET_ERR_BAD_REQUEST;
            }
            opslet_str_copy(out_path, out_cap, norm);
        }
        return OPSLET_ERR_OK;
    }
}

void opslet_config_print_version(void) {
    pal_sysinfo_t info;
    if (pal_get_sysinfo(&info) != 0) {
        memset(&info, 0, sizeof(info));
    }
    opslet_printf("opslet %s (%s/%s, host=%s)\n",
           OPSLET_VERSION, info.os, info.arch, info.hostname);
    opslet_printf("tls=%s mtls=%d\n",
           OPSLET_TLS_BACKEND_NAME,
           OPSLET_ENABLE_MTLS);
    opslet_printf("transports: http_srv=%d ws_srv=%d http_cli=%d ws_cli=%d mqtt=%d cors=%d\n",
           OPSLET_ENABLE_HTTP_SERVER,
           OPSLET_ENABLE_WS_SERVER,
           OPSLET_ENABLE_HTTP_CLIENT,
           OPSLET_ENABLE_WS_CLIENT,
           OPSLET_ENABLE_MQTT,
           OPSLET_ENABLE_CORS);
    opslet_printf("capabilities: exec=%d file_xfer=%d\n",
           OPSLET_ENABLE_EXEC,
           OPSLET_ENABLE_FILE_XFER);
    opslet_printf("log: max_level=%s\n", OPSLET_LOG_MAX_LEVEL_NAME);
}

void opslet_config_print_help(const char *prog) {
    opslet_printf("Usage: %s [OPTIONS]\n\n"
           "Options:\n"
           "  -c, --config <path>           Load key=value or JSON config file\n"
           "  --id, --node-id <str>         Node ID (env: OPSLET_NODE_ID; default: hostname)\n"
           "  --token <str>                 Pre-shared auth token (env: OPSLET_TOKEN; required)\n"
#if OPSLET_ENABLE_HTTP_SERVER || OPSLET_ENABLE_WS_SERVER
           "  --listen <url>                Listen URL: http(s):// (HTTP+WS) or ws(s):// (WS-only) (env: OPSLET_LISTEN)\n"
           "                                (default when --listen/--console/--mqtt all omitted:\n"
           "                                 http://0.0.0.0:8380 or ws://0.0.0.0:8380 if compiled)\n"
#endif
#if OPSLET_ENABLE_HTTP_CLIENT || OPSLET_ENABLE_WS_CLIENT
           "  --console <url>               Reverse console URL: http(s):// or ws(s):// (env: OPSLET_CONSOLE; coexists)\n"
#endif
#if OPSLET_ENABLE_MQTT
           "  --mqtt <url>                  MQTT broker URL (e.g. mqtt://127.0.0.1:1883; env: OPSLET_MQTT; coexists)\n"
           "  --mqtt-user <str>             MQTT username (env: OPSLET_MQTT_USER)\n"
           "  --mqtt-pass <str>             MQTT password (env: OPSLET_MQTT_PASS)\n"
           "  --mqtt-prefix <str>           MQTT topic prefix (env: OPSLET_MQTT_PREFIX; default: opslet)\n"
#endif
#if OPSLET_ENABLE_HTTP_CLIENT
           "  --poll-sec <n>                Reverse HTTP idle poll interval in seconds (env: OPSLET_POLL_SEC; default: 60)\n"
#endif
           "  --root-dir <dir>              Optional root directory jail (env: OPSLET_ROOT_DIR)\n"
#if OPSLET_ENABLE_EXEC
           "  --max-tasks <n>               Max concurrent commands (1..16, env: OPSLET_MAX_TASKS; default: 4)\n"
#endif
#if OPSLET_ENABLE_FILE_XFER
           "  --max-xfers <n>               Max concurrent file transfers (1..8, env: OPSLET_MAX_XFERS; default: 2)\n"
           "  --max-file-size <bytes>       Max upload file size in bytes (0=unlimited, env: OPSLET_MAX_FILE_SIZE; default: 1073741824)\n"
           "  --xfer-resume-ttl-sec <n>     Pending upload resume TTL in seconds (60..86400, env: OPSLET_XFER_RESUME_TTL_SEC; default: 3600)\n"
           "  --xfer-resume-cap <n>         Max pending upload resume slots (1..32, env: OPSLET_XFER_RESUME_CAP; default: 8)\n"
           "  --xfer-max-window <n>         Max streaming file transfer window (1..32, env: OPSLET_XFER_MAX_WINDOW; default: 16)\n"
#if OPSLET_ENABLE_HTTP_CLIENT
           "  --http-pull-chunk-size <b>    Reverse HTTP file pull chunk bytes (65536..1048576, env: OPSLET_HTTP_PULL_CHUNK_SIZE; default: 524288)\n"
#endif
#endif
#if !OPSLET_TLS_NONE && (OPSLET_ENABLE_HTTP_SERVER || OPSLET_ENABLE_WS_SERVER)
           "  --tls-server-cert <path>      Server TLS certificate PEM file (env: OPSLET_TLS_SERVER_CERT)\n"
           "  --tls-server-key <path>       Server TLS private key PEM file (env: OPSLET_TLS_SERVER_KEY)\n"
           "  --tls-server-ca <path>        Server mTLS client CA PEM file (env: OPSLET_TLS_SERVER_CA)\n"
#endif
#if !OPSLET_TLS_NONE && (OPSLET_ENABLE_HTTP_CLIENT || OPSLET_ENABLE_WS_CLIENT || OPSLET_ENABLE_MQTT)
           "  --tls-client-ca <path>        Client CA certificate PEM file (env: OPSLET_TLS_CLIENT_CA)\n"
           "  --tls-client-cert <path>      Client mTLS certificate PEM file (env: OPSLET_TLS_CLIENT_CERT)\n"
           "  --tls-client-key <path>       Client mTLS private key PEM file (env: OPSLET_TLS_CLIENT_KEY)\n"
           "  --tls-insecure                Skip outbound server TLS verification (overrides --tls-client-ca; env: OPSLET_TLS_INSECURE; insecure)\n"
#endif
           "  --encrypt                     Enable end-to-end payload encryption (env: OPSLET_ENCRYPT; default: false)\n"
#if OPSLET_ENABLE_CORS
           "  --cors-origin <str>           CORS Allow-Origin value (env: OPSLET_CORS_ORIGIN; default: *)\n"
#endif
           "  --dns <addr>                  Override DNS server (env: OPSLET_DNS; default: host OS)\n"
           "  --log-level <level>           Log level: off | error | warn | info | debug (env: OPSLET_LOG_LEVEL; default: info)\n"
           "  --check-config                Validate config, DNS, and TLS PEM files then exit (0=ok, 2=invalid)\n"
#ifdef _WIN32
           "  --win-service                 Run as a Windows Service via SCM (Windows only)\n"
#endif
           "  -V, --version                 Show version and compiled capabilities\n"
           "  -h, --help                    Show this help\n",
           prog != NULL ? prog : "opslet");
}
