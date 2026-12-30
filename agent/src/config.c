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

/* Apply a canonical snake_case configuration key/value pair.
 * label_override is non-NULL when invoked from an OPSLET_* env var so error
 * messages identify the exact environment variable name. */
static int apply_config_kv(opslet_config_t *cfg, const char *key, const char *val,
                           const char *label_override,
                           char *err_buf, size_t err_cap) {
    const char *label = (label_override != NULL) ? label_override : key;
    uint32_t u = 0;
    uint64_t u64 = 0;
    bool b = false;

    if (strcmp(key, "node_id") == 0) {
        return apply_kv_str(label, cfg->node_id, sizeof(cfg->node_id), val, err_buf, err_cap);
    } else if (strcmp(key, "token") == 0) {
        if (apply_kv_str(label, cfg->token, sizeof(cfg->token), val, err_buf, err_cap) != 0) return -1;
        cfg->token_overflow = false;
    } else if (strcmp(key, "listen") == 0) {
        return apply_kv_str(label, cfg->listen_addr, sizeof(cfg->listen_addr), val, err_buf, err_cap);
    } else if (strcmp(key, "console") == 0) {
        return apply_kv_str(label, cfg->console_url, sizeof(cfg->console_url), val, err_buf, err_cap);
    } else if (strcmp(key, "mqtt") == 0) {
        return apply_kv_str(label, cfg->mqtt_url, sizeof(cfg->mqtt_url), val, err_buf, err_cap);
    } else if (strcmp(key, "mqtt_user") == 0) {
        return apply_kv_str(label, cfg->mqtt_user, sizeof(cfg->mqtt_user), val, err_buf, err_cap);
    } else if (strcmp(key, "mqtt_pass") == 0) {
        if (apply_kv_str(label, cfg->mqtt_pass, sizeof(cfg->mqtt_pass), val, err_buf, err_cap) != 0) return -1;
        cfg->mqtt_pass_overflow = false;
    } else if (strcmp(key, "mqtt_prefix") == 0) {
        return apply_kv_str(label, cfg->mqtt_prefix, sizeof(cfg->mqtt_prefix), val, err_buf, err_cap);
    } else if (strcmp(key, "poll_sec") == 0) {
        if (!opslet_parse_u32_cstr(val, &u) || u == 0 || u > 86400u) {
            cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val);
            return -1;
        }
        cfg->poll_interval_ms = u * 1000u;
    } else if (strcmp(key, "root_dir") == 0) {
        return apply_kv_str(label, cfg->root_dir, sizeof(cfg->root_dir), val, err_buf, err_cap);
    } else if (strcmp(key, "max_tasks") == 0) {
        if (!opslet_parse_u32_cstr(val, &u) || u < 1u || u > 16u) {
            cfg_errf(err_buf, err_cap, "%s must be in 1..16", label);
            return -1;
        }
        cfg->max_tasks = u;
    } else if (strcmp(key, "max_xfers") == 0) {
        if (!opslet_parse_u32_cstr(val, &u) || u < 1u || u > 8u) {
            cfg_errf(err_buf, err_cap, "%s must be in 1..8", label);
            return -1;
        }
        cfg->max_xfers = u;
    } else if (strcmp(key, "max_file_size") == 0) {
        if (!opslet_parse_u64_cstr(val, &u64)) {
            cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val);
            return -1;
        }
        cfg->max_file_size = u64;
    } else if (strcmp(key, "xfer_resume_ttl_sec") == 0) {
        if (!opslet_parse_u32_cstr(val, &u) || u < 60u || u > 86400u) {
            cfg_errf(err_buf, err_cap, "%s must be in 60..86400", label);
            return -1;
        }
        cfg->xfer_resume_ttl_sec = u;
    } else if (strcmp(key, "xfer_resume_cap") == 0) {
        if (!opslet_parse_u32_cstr(val, &u) || u < 1u || u > 32u) {
            cfg_errf(err_buf, err_cap, "%s must be in 1..32", label);
            return -1;
        }
        cfg->xfer_resume_cap = u;
    } else if (strcmp(key, "xfer_max_window") == 0) {
        if (!opslet_parse_u32_cstr(val, &u) || u < 1u || u > 32u) {
            cfg_errf(err_buf, err_cap, "%s must be in 1..32", label);
            return -1;
        }
        cfg->xfer_max_window = u;
    } else if (strcmp(key, "http_pull_chunk_size") == 0) {
        if (!opslet_parse_u32_cstr(val, &u) || u < 65536u || u > 1048576u) {
            cfg_errf(err_buf, err_cap, "%s must be in 65536..1048576", label);
            return -1;
        }
        cfg->http_pull_chunk_size = u;
    } else if (strcmp(key, "tls_server_cert") == 0) {
        return apply_kv_str(label, cfg->tls_server_cert, sizeof(cfg->tls_server_cert), val, err_buf, err_cap);
    } else if (strcmp(key, "tls_server_key") == 0) {
        return apply_kv_str(label, cfg->tls_server_key, sizeof(cfg->tls_server_key), val, err_buf, err_cap);
    } else if (strcmp(key, "tls_server_ca") == 0) {
        return apply_kv_str(label, cfg->tls_server_ca, sizeof(cfg->tls_server_ca), val, err_buf, err_cap);
    } else if (strcmp(key, "tls_client_ca") == 0) {
        return apply_kv_str(label, cfg->tls_client_ca, sizeof(cfg->tls_client_ca), val, err_buf, err_cap);
    } else if (strcmp(key, "tls_client_cert") == 0) {
        return apply_kv_str(label, cfg->tls_client_cert, sizeof(cfg->tls_client_cert), val, err_buf, err_cap);
    } else if (strcmp(key, "tls_client_key") == 0) {
        return apply_kv_str(label, cfg->tls_client_key, sizeof(cfg->tls_client_key), val, err_buf, err_cap);
    } else if (strcmp(key, "tls_insecure") == 0) {
        if (!opslet_parse_bool_strict(val, &b)) {
            cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            return -1;
        }
        cfg->tls_insecure = b;
    } else if (strcmp(key, "encrypt") == 0) {
        if (!opslet_parse_bool_strict(val, &b)) {
            cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            return -1;
        }
        cfg->encrypt = b;
    } else if (strcmp(key, "cors_origin") == 0) {
        return apply_kv_str(label, cfg->cors_origin, sizeof(cfg->cors_origin), val, err_buf, err_cap);
    } else if (strcmp(key, "dns") == 0) {
        return apply_kv_str(label, cfg->dns_server, sizeof(cfg->dns_server), val, err_buf, err_cap);
    } else if (strcmp(key, "log_level") == 0) {
        opslet_log_level_t lv = OPSLET_LOG_INFO;
        if (!opslet_log_parse_level(val, &lv)) {
            cfg_errf(err_buf, err_cap, "invalid %s '%s'", label, val != NULL ? val : "");
            return -1;
        }
        cfg->log_level = lv;
        cfg->log_level_explicit = true;
        cfg->log_level_env_invalid = false;
        cfg->log_level_env_raw[0] = '\0';
    } else {
        cfg_errf(err_buf, err_cap, "unknown config key '%s'", key);
        return -1;
    }
    return 0;
}

static const char *cli_opt_to_cfg_key(const char *opt_name) {
    static const struct {
        const char *cli_opt;
        const char *cfg_key;
    } table[] = {
        {"id",                   "node_id"},
        {"node-id",              "node_id"},
        {"token",                "token"},
        {"listen",               "listen"},
        {"console",              "console"},
        {"mqtt",                 "mqtt"},
        {"mqtt-user",            "mqtt_user"},
        {"mqtt-pass",            "mqtt_pass"},
        {"mqtt-prefix",          "mqtt_prefix"},
        {"poll-sec",             "poll_sec"},
        {"root-dir",             "root_dir"},
        {"max-tasks",            "max_tasks"},
        {"max-xfers",            "max_xfers"},
        {"max-file-size",        "max_file_size"},
        {"xfer-resume-ttl-sec",  "xfer_resume_ttl_sec"},
        {"xfer-resume-cap",      "xfer_resume_cap"},
        {"xfer-max-window",      "xfer_max_window"},
        {"http-pull-chunk-size", "http_pull_chunk_size"},
        {"tls-server-cert",      "tls_server_cert"},
        {"tls-server-key",       "tls_server_key"},
        {"tls-server-ca",        "tls_server_ca"},
        {"tls-client-ca",        "tls_client_ca"},
        {"tls-client-cert",      "tls_client_cert"},
        {"tls-client-key",       "tls_client_key"},
        {"cors-origin",          "cors_origin"},
        {"dns",                  "dns"},
        {"log-level",            "log_level"},
    };
    size_t i;
    if (opt_name == NULL) {
        return NULL;
    }
    for (i = 0u; i < sizeof(table) / sizeof(table[0]); i++) {
        if (strcmp(opt_name, table[i].cli_opt) == 0) {
            return table[i].cfg_key;
        }
    }
    return NULL;
}

typedef struct {
    const char *env_name;
    const char *cfg_key;
} agent_env_entry_t;

static const agent_env_entry_t g_agent_env_table[] = {
    {"OPSLET_NODE_ID",              "node_id"},
    {"OPSLET_LISTEN",               "listen"},
    {"OPSLET_CONSOLE",              "console"},
    {"OPSLET_MQTT",                 "mqtt"},
    {"OPSLET_MQTT_USER",            "mqtt_user"},
    {"OPSLET_MQTT_PREFIX",          "mqtt_prefix"},
    {"OPSLET_POLL_SEC",             "poll_sec"},
    {"OPSLET_ROOT_DIR",             "root_dir"},
    {"OPSLET_MAX_TASKS",            "max_tasks"},
    {"OPSLET_MAX_XFERS",            "max_xfers"},
    {"OPSLET_MAX_FILE_SIZE",        "max_file_size"},
    {"OPSLET_XFER_RESUME_TTL_SEC",  "xfer_resume_ttl_sec"},
    {"OPSLET_XFER_RESUME_CAP",      "xfer_resume_cap"},
    {"OPSLET_XFER_MAX_WINDOW",      "xfer_max_window"},
    {"OPSLET_HTTP_PULL_CHUNK_SIZE", "http_pull_chunk_size"},
    {"OPSLET_TLS_SERVER_CERT",      "tls_server_cert"},
    {"OPSLET_TLS_SERVER_KEY",       "tls_server_key"},
    {"OPSLET_TLS_SERVER_CA",        "tls_server_ca"},
    {"OPSLET_TLS_CLIENT_CA",        "tls_client_ca"},
    {"OPSLET_TLS_CLIENT_CERT",      "tls_client_cert"},
    {"OPSLET_TLS_CLIENT_KEY",       "tls_client_key"},
    {"OPSLET_TLS_INSECURE",         "tls_insecure"},
    {"OPSLET_ENCRYPT",              "encrypt"},
    {"OPSLET_CORS_ORIGIN",          "cors_origin"},
    {"OPSLET_DNS",                  "dns"},
};

static int env_table_index_for_key(const char *cfg_key) {
    size_t i;
    for (i = 0u; i < sizeof(g_agent_env_table) / sizeof(g_agent_env_table[0]); i++) {
        if (strcmp(g_agent_env_table[i].cfg_key, cfg_key) == 0) {
            return (int) i;
        }
    }
    return -1;
}

static int apply_env_vars(opslet_config_t *cfg, uint32_t *deferred_mask,
                          char deferred_msgs[][128], size_t msg_cap,
                          char *err_buf, size_t err_cap) {
    char buf[512];
    char env_log[64];
    char sec_buf[256];
    size_t i;
    int env_rc;

    *deferred_mask = 0u;

    for (i = 0u; i < sizeof(g_agent_env_table) / sizeof(g_agent_env_table[0]); i++) {
        env_rc = pal_getenv_utf8(g_agent_env_table[i].env_name, buf, sizeof(buf));
        if (strcmp(g_agent_env_table[i].cfg_key, "tls_insecure") == 0 ||
            strcmp(g_agent_env_table[i].cfg_key, "encrypt") == 0) {
            if (env_rc == -2) {
                cfg_errf(err_buf, err_cap, "%s value is too long", g_agent_env_table[i].env_name);
                return -1;
            }
            if (env_rc == 1 && apply_config_kv(cfg, g_agent_env_table[i].cfg_key, buf,
                                               g_agent_env_table[i].env_name,
                                               err_buf, err_cap) != 0) {
                return -1;
            }
            continue;
        }
        if (env_rc == -2) {
            *deferred_mask |= (1u << i);
            (void) opslet_snprintf(deferred_msgs[i], msg_cap,
                            "%s value is too long", g_agent_env_table[i].env_name);
        } else if (env_rc == 1) {
            opslet_config_t tmp_cfg = *cfg;
            char tmp_err[128];
            tmp_err[0] = '\0';
            if (apply_config_kv(&tmp_cfg, g_agent_env_table[i].cfg_key, buf,
                                g_agent_env_table[i].env_name,
                                tmp_err, sizeof(tmp_err)) != 0) {
                /* Defer until after CLI parsing so an explicit CLI flag can override. */
                *deferred_mask |= (1u << i);
                (void) opslet_snprintf(deferred_msgs[i], msg_cap, "%s",
                                tmp_err[0] != '\0' ? tmp_err : "invalid environment variable");
            } else {
                *cfg = tmp_cfg;
            }
            opslet_sec_wipe(&tmp_cfg, sizeof(tmp_cfg));
        }
    }
    opslet_sec_wipe(buf, sizeof(buf));

    /* Secrets and deferred-override env vars: allow CLI to override overflow/invalid values. */
    env_rc = pal_getenv_utf8("OPSLET_TOKEN", sec_buf, sizeof(sec_buf));
    if (env_rc == -2) {
        opslet_sec_wipe(cfg->token, sizeof(cfg->token));
        cfg->token_overflow = true;
    } else if (env_rc == 1) {
        if (opslet_str_copy(cfg->token, sizeof(cfg->token), sec_buf) != 0) {
            opslet_sec_wipe(cfg->token, sizeof(cfg->token));
            cfg->token_overflow = true;
        } else {
            cfg->token_overflow = false;
        }
    }
    opslet_sec_wipe(sec_buf, sizeof(sec_buf));

    env_rc = pal_getenv_utf8("OPSLET_MQTT_PASS", sec_buf, sizeof(sec_buf));
    if (env_rc == -2) {
        opslet_sec_wipe(cfg->mqtt_pass, sizeof(cfg->mqtt_pass));
        cfg->mqtt_pass_overflow = true;
    } else if (env_rc == 1) {
        if (opslet_str_copy(cfg->mqtt_pass, sizeof(cfg->mqtt_pass), sec_buf) != 0) {
            opslet_sec_wipe(cfg->mqtt_pass, sizeof(cfg->mqtt_pass));
            cfg->mqtt_pass_overflow = true;
        } else {
            cfg->mqtt_pass_overflow = false;
        }
    }
    opslet_sec_wipe(sec_buf, sizeof(sec_buf));

    env_rc = pal_getenv_utf8("OPSLET_LOG_LEVEL", env_log, sizeof(env_log));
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

    return 0;
}

static int json_reject_removed(const char *buf, size_t len, const char *key,
                               char *err_buf, size_t err_cap) {
    char tmp[8];
    int rc = opslet_json_get_str(buf, len, key, tmp, sizeof(tmp));
    opslet_sec_wipe(tmp, sizeof(tmp));
    if (rc != OPSLET_E_NOT_FOUND) {
        opslet_snprintf(err_buf, err_cap, "config field '%s' is removed and no longer supported", key);
        return -1;
    }
    return 0;
}

static int load_json_config_cb(const char *buf, size_t len, void *user_data,
                               char *err_buf, size_t err_cap) {
    opslet_config_t *cfg = (opslet_config_t *) user_data;
    char tmp[512];
    uint32_t u = 0;
    uint64_t u64 = 0;
    bool b = false;
    bool found = false;
    int rc = -1;

    memset(tmp, 0, sizeof(tmp));

    if (opslet_conf_json_str(buf, len, "node_id", cfg->node_id, sizeof(cfg->node_id), &found, err_buf, err_cap) != 0) goto out;

    if (opslet_conf_json_str(buf, len, "token", cfg->token, sizeof(cfg->token), &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        cfg->token_overflow = false;
    }

    if (json_reject_removed(buf, len, "mode", err_buf, err_cap) != 0) goto out;

    if (opslet_conf_json_str(buf, len, "listen", cfg->listen_addr, sizeof(cfg->listen_addr), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "console", cfg->console_url, sizeof(cfg->console_url), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "mqtt", cfg->mqtt_url, sizeof(cfg->mqtt_url), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "mqtt_user", cfg->mqtt_user, sizeof(cfg->mqtt_user), &found, err_buf, err_cap) != 0) goto out;

    if (opslet_conf_json_str(buf, len, "mqtt_pass", cfg->mqtt_pass, sizeof(cfg->mqtt_pass), &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        cfg->mqtt_pass_overflow = false;
    }

    if (opslet_conf_json_str(buf, len, "mqtt_prefix", cfg->mqtt_prefix, sizeof(cfg->mqtt_prefix), &found, err_buf, err_cap) != 0) goto out;

    if (opslet_conf_json_u32(buf, len, "poll_sec", &u, &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        if (u == 0u || u > 86400u) {
            opslet_snprintf(err_buf, err_cap, "invalid poll_sec '%u'", u);
            goto out;
        }
        cfg->poll_interval_ms = u * 1000u;
    }

    if (opslet_conf_json_str(buf, len, "root_dir", cfg->root_dir, sizeof(cfg->root_dir), &found, err_buf, err_cap) != 0) goto out;

    if (opslet_conf_json_u32(buf, len, "max_tasks", &u, &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        if (u < 1u || u > 16u) {
            opslet_snprintf(err_buf, err_cap, "max_tasks must be in 1..16");
            goto out;
        }
        cfg->max_tasks = u;
    }

    if (opslet_conf_json_u32(buf, len, "max_xfers", &u, &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        if (u < 1u || u > 8u) {
            opslet_snprintf(err_buf, err_cap, "max_xfers must be in 1..8");
            goto out;
        }
        cfg->max_xfers = u;
    }

    if (opslet_conf_json_u64(buf, len, "max_file_size", &u64, &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        cfg->max_file_size = u64;
    }

    if (opslet_conf_json_u32(buf, len, "xfer_resume_ttl_sec", &u, &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        if (u < 60u || u > 86400u) {
            opslet_snprintf(err_buf, err_cap, "xfer_resume_ttl_sec must be in 60..86400");
            goto out;
        }
        cfg->xfer_resume_ttl_sec = u;
    }

    if (opslet_conf_json_u32(buf, len, "xfer_resume_cap", &u, &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        if (u < 1u || u > 32u) {
            opslet_snprintf(err_buf, err_cap, "xfer_resume_cap must be in 1..32");
            goto out;
        }
        cfg->xfer_resume_cap = u;
    }

    if (opslet_conf_json_u32(buf, len, "xfer_max_window", &u, &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        if (u < 1u || u > 32u) {
            opslet_snprintf(err_buf, err_cap, "xfer_max_window must be in 1..32");
            goto out;
        }
        cfg->xfer_max_window = u;
    }

    if (opslet_conf_json_u32(buf, len, "http_pull_chunk_size", &u, &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        if (u < 65536u || u > 1048576u) {
            opslet_snprintf(err_buf, err_cap, "http_pull_chunk_size must be in 65536..1048576");
            goto out;
        }
        cfg->http_pull_chunk_size = u;
    }

    if (json_reject_removed(buf, len, "tls_ca", err_buf, err_cap) != 0) goto out;
    if (json_reject_removed(buf, len, "tls_cert", err_buf, err_cap) != 0) goto out;
    if (json_reject_removed(buf, len, "tls_key", err_buf, err_cap) != 0) goto out;

    if (opslet_conf_json_str(buf, len, "tls_server_cert", cfg->tls_server_cert, sizeof(cfg->tls_server_cert), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "tls_server_key", cfg->tls_server_key, sizeof(cfg->tls_server_key), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "tls_server_ca", cfg->tls_server_ca, sizeof(cfg->tls_server_ca), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "tls_client_ca", cfg->tls_client_ca, sizeof(cfg->tls_client_ca), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "tls_client_cert", cfg->tls_client_cert, sizeof(cfg->tls_client_cert), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "tls_client_key", cfg->tls_client_key, sizeof(cfg->tls_client_key), &found, err_buf, err_cap) != 0) goto out;

    if (opslet_conf_json_bool(buf, len, "tls_insecure", &b, &found, err_buf, err_cap) != 0) goto out;
    if (found) cfg->tls_insecure = b;

    if (opslet_conf_json_bool(buf, len, "encrypt", &b, &found, err_buf, err_cap) != 0) goto out;
    if (found) cfg->encrypt = b;

    if (opslet_conf_json_str(buf, len, "cors_origin", cfg->cors_origin, sizeof(cfg->cors_origin), &found, err_buf, err_cap) != 0) goto out;
    if (opslet_conf_json_str(buf, len, "dns", cfg->dns_server, sizeof(cfg->dns_server), &found, err_buf, err_cap) != 0) goto out;

    if (opslet_conf_json_str(buf, len, "log_level", tmp, sizeof(tmp), &found, err_buf, err_cap) != 0) goto out;
    if (found) {
        opslet_log_level_t lv = OPSLET_LOG_INFO;
        if (!opslet_log_parse_level(tmp, &lv)) {
            opslet_snprintf(err_buf, err_cap, "invalid log_level '%s'", tmp);
            goto out;
        }
        cfg->log_level = lv;
        cfg->log_level_explicit = true;
    }

    rc = 0;

out:
    opslet_sec_wipe(tmp, sizeof(tmp));
    return rc;
}

static int load_kv_config_cb(const char *key, const char *val, void *user_data,
                             char *err_buf, size_t err_cap) {
    opslet_config_t *cfg = (opslet_config_t *) user_data;
    return apply_config_kv(cfg, key, val, NULL, err_buf, err_cap);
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
            const char *cfg_key = NULL;
            const char *val = NULL;
            int env_idx;
            if (eq != NULL) {
                char kbuf[64];
                size_t klen = (size_t) (eq - opt);
                if (klen >= sizeof(kbuf)) {
                    cfg_errf(err_buf, err_cap, "unknown option '%s'", arg);
                    return -1;
                }
                memcpy(kbuf, opt, klen);
                kbuf[klen] = '\0';
                cfg_key = cli_opt_to_cfg_key(kbuf);
                if (cfg_key == NULL) {
                    cfg_errf(err_buf, err_cap, "unknown option '--%s'", kbuf);
                    return -1;
                }
                val = eq + 1;
            } else {
                cfg_key = cli_opt_to_cfg_key(opt);
                if (cfg_key == NULL) {
                    cfg_errf(err_buf, err_cap, "unknown option '%s'", arg);
                    return -1;
                }
                if (i + 1 >= argc) {
                    cfg_errf(err_buf, err_cap, "option '%s' requires a value", arg);
                    return -1;
                }
                val = argv[++i];
            }
            if (apply_config_kv(cfg, cfg_key, val, NULL, err_buf, err_cap) != 0) {
                return -1;
            }
            env_idx = env_table_index_for_key(cfg_key);
            if (env_idx >= 0) {
                deferred_env_mask &= ~(1u << (unsigned) env_idx);
            }
        } else {
            cfg_errf(err_buf, err_cap, "unexpected argument '%s'", arg);
            return -1;
        }
    }

    if (deferred_env_mask != 0u) {
        size_t j;
        for (j = 0u; j < sizeof(g_agent_env_table) / sizeof(g_agent_env_table[0]); j++) {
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

/* Cross-check runtime config against compiled transport/TLS capabilities,
 * normalize DNS override, and canonicalize root_dir if configured. */
int opslet_config_validate_ex(opslet_config_t *cfg, char *err_buf, size_t err_cap) {
    bool server_needs_tls;
    bool client_needs_tls;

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
    if (opslet_str_has_crlf(cfg->token)) {
        cfg_errf(err_buf, err_cap, "--token must not contain CR/LF characters");
        return -1;
    }
    if (opslet_str_has_crlf(cfg->cors_origin)) {
        cfg_errf(err_buf, err_cap, "--cors-origin must not contain CR/LF characters");
        return -1;
    }
    if (opslet_str_has_crlf(cfg->listen_addr)) {
        cfg_errf(err_buf, err_cap, "--listen must not contain CR/LF characters");
        return -1;
    }
    if (opslet_str_has_crlf(cfg->console_url)) {
        cfg_errf(err_buf, err_cap, "--console must not contain CR/LF characters");
        return -1;
    }
    if (opslet_str_has_crlf(cfg->mqtt_url)) {
        cfg_errf(err_buf, err_cap, "--mqtt must not contain CR/LF characters");
        return -1;
    }
    if (opslet_str_has_crlf(cfg->mqtt_user)) {
        cfg_errf(err_buf, err_cap, "--mqtt-user must not contain CR/LF characters");
        return -1;
    }
    if (opslet_str_has_crlf(cfg->mqtt_pass)) {
        cfg_errf(err_buf, err_cap, "--mqtt-pass must not contain CR/LF characters");
        return -1;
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
            char safe_url[256];
            opslet_log_redact_url(cfg->listen_addr, safe_url, sizeof(safe_url));
            cfg_errf(err_buf, err_cap, "invalid %s URL scheme '%s'", "--listen", safe_url);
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
            char safe_url[256];
            opslet_log_redact_url(cfg->console_url, safe_url, sizeof(safe_url));
            cfg_errf(err_buf, err_cap, "invalid %s URL scheme '%s'", "--console", safe_url);
            return -1;
        }
    }

    if (cfg->mqtt_url[0] != '\0') {
        if (!mqtt_url_scheme_valid(cfg->mqtt_url)) {
            char safe_url[256];
            opslet_log_redact_url(cfg->mqtt_url, safe_url, sizeof(safe_url));
            cfg_errf(err_buf, err_cap, "invalid %s URL scheme '%s'", "--mqtt", safe_url);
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
        char safe_url[256];
        opslet_log_redact_url(cfg->listen_addr, safe_url, sizeof(safe_url));
        cfg_errf(err_buf, err_cap, "TLS listen address '%s' requires OPSLET_TLS_BACKEND != NONE",
                 safe_url);
        return -1;
    }
    if (client_needs_tls) {
        if ((cfg->transports & (OPSLET_TRANS_HTTP_CLI | OPSLET_TRANS_WS_CLI)) != 0u &&
            url_requires_tls(cfg->console_url)) {
            char safe_url[256];
            opslet_log_redact_url(cfg->console_url, safe_url, sizeof(safe_url));
            cfg_errf(err_buf, err_cap, "TLS console URL '%s' requires OPSLET_TLS_BACKEND != NONE",
                     safe_url);
            return -1;
        }
        if ((cfg->transports & OPSLET_TRANS_MQTT) != 0u &&
            url_requires_tls(cfg->mqtt_url)) {
            char safe_url[256];
            opslet_log_redact_url(cfg->mqtt_url, safe_url, sizeof(safe_url));
            cfg_errf(err_buf, err_cap, "TLS MQTT URL '%s' requires OPSLET_TLS_BACKEND != NONE",
                     safe_url);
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
        char safe_url[256];
        opslet_log_redact_url(cfg->listen_addr, safe_url, sizeof(safe_url));
        cfg_errf(err_buf, err_cap,
                 "TLS listen address '%s' requires --tls-server-cert and --tls-server-key",
                 safe_url);
        return -1;
    }
    if (client_needs_tls) {
        cfg->tls_insecure = true;
    }
#else
    if (server_needs_tls &&
        (cfg->tls_server_cert[0] == '\0' || cfg->tls_server_key[0] == '\0')) {
        char safe_url[256];
        opslet_log_redact_url(cfg->listen_addr, safe_url, sizeof(safe_url));
        cfg_errf(err_buf, err_cap,
                 "TLS listen address '%s' requires --tls-server-cert and --tls-server-key",
                 safe_url);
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
            char safe_url[256];
            opslet_log_redact_url(cfg->console_url, safe_url, sizeof(safe_url));
            cfg_errf(err_buf, err_cap,
                     "TLS console URL '%s' requires --tls-client-ca "
                     "(or pass --tls-insecure to skip verification)",
                     safe_url);
            return -1;
        }
        if ((cfg->transports & OPSLET_TRANS_MQTT) != 0u &&
            url_requires_tls(cfg->mqtt_url) &&
            !cfg->tls_insecure && cfg->tls_client_ca[0] == '\0') {
            char safe_url[256];
            opslet_log_redact_url(cfg->mqtt_url, safe_url, sizeof(safe_url));
            cfg_errf(err_buf, err_cap,
                     "TLS MQTT URL '%s' requires --tls-client-ca "
                     "(or pass --tls-insecure to skip verification)",
                     safe_url);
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
           "  --listen <url>                Listen URL: http(s):// (HTTP+WS) or ws(s):// (WS-only) (env: OPSLET_LISTEN)\n"
           "                                (default when --listen/--console/--mqtt all omitted:\n"
           "                                 http://0.0.0.0:8380 or ws://0.0.0.0:8380 if compiled)\n"
           "  --console <url>               Reverse console URL: http(s):// or ws(s):// (env: OPSLET_CONSOLE; coexists)\n"
           "  --mqtt <url>                  MQTT broker URL (e.g. mqtt://127.0.0.1:1883; env: OPSLET_MQTT; coexists)\n"
           "  --mqtt-user <str>             MQTT username (env: OPSLET_MQTT_USER)\n"
           "  --mqtt-pass <str>             MQTT password (env: OPSLET_MQTT_PASS)\n"
           "  --mqtt-prefix <str>           MQTT topic prefix (env: OPSLET_MQTT_PREFIX; default: opslet)\n"
           "  --poll-sec <n>                Reverse HTTP idle poll interval in seconds (env: OPSLET_POLL_SEC; default: 60)\n"
           "  --root-dir <dir>              Optional root directory jail (env: OPSLET_ROOT_DIR)\n"
           "  --max-tasks <n>               Max concurrent commands (1..16, env: OPSLET_MAX_TASKS; default: 4)\n"
           "  --max-xfers <n>               Max concurrent file transfers (1..8, env: OPSLET_MAX_XFERS; default: 2)\n"
           "  --max-file-size <bytes>       Max upload file size in bytes (0=unlimited, env: OPSLET_MAX_FILE_SIZE; default: 1073741824)\n"
           "  --xfer-resume-ttl-sec <n>     Pending upload resume TTL in seconds (60..86400, env: OPSLET_XFER_RESUME_TTL_SEC; default: 3600)\n"
           "  --xfer-resume-cap <n>         Max pending upload resume slots (1..32, env: OPSLET_XFER_RESUME_CAP; default: 8)\n"
           "  --xfer-max-window <n>         Max streaming file transfer window (1..32, env: OPSLET_XFER_MAX_WINDOW; default: 16)\n"
           "  --http-pull-chunk-size <b>    Reverse HTTP file pull chunk bytes (65536..1048576, env: OPSLET_HTTP_PULL_CHUNK_SIZE; default: 524288)\n"
           "  --tls-server-cert <path>      Server TLS certificate PEM file (env: OPSLET_TLS_SERVER_CERT)\n"
           "  --tls-server-key <path>       Server TLS private key PEM file (env: OPSLET_TLS_SERVER_KEY)\n"
           "  --tls-server-ca <path>        Server mTLS client CA PEM file (env: OPSLET_TLS_SERVER_CA)\n"
           "  --tls-client-ca <path>        Client CA certificate PEM file (env: OPSLET_TLS_CLIENT_CA)\n"
           "  --tls-client-cert <path>      Client mTLS certificate PEM file (env: OPSLET_TLS_CLIENT_CERT)\n"
           "  --tls-client-key <path>       Client mTLS private key PEM file (env: OPSLET_TLS_CLIENT_KEY)\n"
           "  --tls-insecure                Skip outbound server TLS verification (overrides --tls-client-ca; env: OPSLET_TLS_INSECURE; insecure)\n"
           "  --encrypt                     Enable end-to-end payload encryption (env: OPSLET_ENCRYPT; default: false)\n"
           "  --cors-origin <str>           CORS Allow-Origin value (env: OPSLET_CORS_ORIGIN; default: *)\n"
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
