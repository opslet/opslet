/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSCTL_ARGS_H
#define OPSCTL_ARGS_H

#include "opslet/log.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define CLI_MAX_ENV_PAIRS 128u

typedef enum {
    CLI_PROTO_AUTO = 0,
    CLI_PROTO_HTTP = 1,
    CLI_PROTO_WS   = 2,
    CLI_PROTO_MQTT = 3,
} cli_proto_t;

typedef enum {
    CLI_CMD_NONE = 0,
    CLI_CMD_INFO,
    CLI_CMD_PING,
    CLI_CMD_EXEC,
    CLI_CMD_PUT,
    CLI_CMD_GET,
    CLI_CMD_STATUS,
    CLI_CMD_LOG,
    CLI_CMD_KILL,
    CLI_CMD_SHELL,
    CLI_CMD_RELOAD,
    CLI_CMD_RESTART,
} cli_cmd_t;

typedef struct {
    char *key;
    char *val;
} cli_env_pair_t;

typedef struct {
    /* Global options */
    char        config_path[512];
    uint32_t    config_mode;
    bool        has_config_mode;
    char        host[512];
    char        token[256];
    bool        host_overflow;
    bool        token_overflow;
    char        node_id[128];
    bool        node_id_overflow;
    char        mqtt_prefix[128];
    bool        mqtt_prefix_overflow;
    char        mqtt_user[128];
    bool        mqtt_user_overflow;
    char        mqtt_pass[256];
    bool        mqtt_pass_overflow;
    cli_proto_t proto;
    bool        proto_env_invalid;
    uint32_t    timeout_sec;
    bool        timeout_env_invalid;
    char        tls_ca[512];
    char        tls_cert[512];
    char        tls_key[512];
    bool        tls_ca_overflow;
    bool        tls_cert_overflow;
    bool        tls_key_overflow;
    bool        tls_insecure;
    bool        encrypt;
    char        dns_server[128];
    bool        dns_overflow;
    opslet_log_level_t log_level;
    bool        log_level_explicit;
    bool        log_level_env_invalid;
    char        log_level_env_raw[32];
    bool        json_output;
    bool        show_help;
    bool        show_version;

    /* Selected subcommand */
    cli_cmd_t   cmd;

    /* Shared subcommand options */
    char           cwd[512];
    char           shell_path[256];
    cli_env_pair_t envs[CLI_MAX_ENV_PAIRS];
    size_t         env_count;
    char           script_file[512];
    bool           use_stdin;
    bool           no_stream;
    char          *exec_cmd;

    /* File put/get options */
    char     local_path[1024];
    char     remote_path[1024];
    uint32_t mode;
    bool     has_mode;
    bool     overwrite;
    bool     resume;

    /* Task control options */
    char task_id[64];
    bool follow;

    /* Reload / restart options */
    bool     reload_force;
    bool     reload_confirm;
    bool     reload_has_confirm_timeout;
    uint32_t reload_confirm_timeout_sec;
    bool     restart_force;
} cli_args_t;

void cli_args_init(cli_args_t *args);
void cli_args_free(cli_args_t *args);
int  cli_args_parse(cli_args_t *args, int argc, char **argv, char *err_buf, size_t err_cap);
void cli_args_scrub_argv(int argc, char **argv);
int  cli_parse_octal_mode(const char *s, uint32_t *out);

void cli_print_usage(FILE *out, const char *prog_name);
void cli_print_version(FILE *out);

#endif /* OPSCTL_ARGS_H */
