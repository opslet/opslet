/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_CONFIG_H
#define OPSLET_AGENT_CONFIG_H

#include "opslet/log.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define OPSLET_TRANS_HTTP_SRV (1u << 0)
#define OPSLET_TRANS_WS_SRV   (1u << 1)
#define OPSLET_TRANS_HTTP_CLI (1u << 2)
#define OPSLET_TRANS_WS_CLI   (1u << 3)
#define OPSLET_TRANS_MQTT     (1u << 4)

#define OPSLET_DEFAULT_MAX_FILE_SIZE       (1024ULL * 1024ULL * 1024ULL)
#define OPSLET_DEFAULT_XFER_RESUME_TTL_SEC 3600u
#define OPSLET_DEFAULT_XFER_RESUME_CAP     8u
#define OPSLET_DEFAULT_XFER_MAX_WINDOW     16u
#define OPSLET_DEFAULT_HTTP_PULL_CHUNK_SZ  (512u * 1024u)

typedef struct {
    char          node_id[128];
    char          token[256];
    uint32_t      transports;
    char          listen_addr[256];
    char          console_url[512];
    char          mqtt_url[512];
    char          mqtt_user[128];
    char          mqtt_pass[256];
    char          mqtt_prefix[128];
    uint32_t      poll_interval_ms;
    char          root_dir[512];
    char          root_dir_real[1024];
    uint32_t      max_tasks;
    uint32_t      max_xfers;
    uint64_t      max_file_size;
    uint32_t      xfer_resume_ttl_sec;
    uint32_t      xfer_resume_cap;
    uint32_t      xfer_max_window;
    uint32_t      http_pull_chunk_size;
    uint32_t      default_timeout_ms;
    uint32_t      max_timeout_ms;
    char          tls_server_cert[512];
    char          tls_server_key[512];
    char          tls_server_ca[512];
    char          tls_client_ca[512];
    char          tls_client_cert[512];
    char          tls_client_key[512];
    bool          tls_insecure;
    bool          encrypt;
    char          cors_origin[256];
    bool          token_overflow;
    bool          mqtt_pass_overflow;
    char          dns_server[128];
    char          config_path[512];
    opslet_log_level_t log_level;
    bool          log_level_explicit;
    bool          log_level_env_invalid;
    char          log_level_env_raw[32];
    bool          check_config;
#ifdef _WIN32
    bool          win_service;
#endif
    bool          show_version;
    bool          show_help;
} opslet_config_t;

void opslet_config_init_defaults(opslet_config_t *cfg);
int  opslet_config_parse_args(opslet_config_t *cfg, int argc, char **argv);
int  opslet_config_parse_args_ex(opslet_config_t *cfg, int argc, char **argv,
                                 char *err_buf, size_t err_cap);
int  opslet_config_validate(opslet_config_t *cfg);
int  opslet_config_validate_ex(opslet_config_t *cfg, char *err_buf, size_t err_cap);
const char *opslet_transports_format(uint32_t mask, char *buf, size_t cap);
bool opslet_config_client_needs_tls(const opslet_config_t *cfg);
void opslet_config_print_version(void);
void opslet_config_print_help(const char *prog);

/* Resolve and validate path against cfg->root_dir_real (if configured).
 * Returns 0 on success (writing canonical or normalized path into out_path),
 * OPSLET_ERR_FORBIDDEN if path escapes root_dir, OPSLET_ERR_NOT_FOUND if
 * required existing path/parent does not exist, or OPSLET_ERR_BAD_REQUEST. */
int opslet_path_check_root(const opslet_config_t *cfg,
                           const char *path,
                           bool allow_nonexistent_leaf,
                           char *out_path,
                           size_t out_cap);

#endif /* OPSLET_AGENT_CONFIG_H */
