/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSCTL_SESSION_H
#define OPSCTL_SESSION_H

#include "args.h"
#include "client.h"

#include <stdbool.h>
#include <stddef.h>

#define CLI_SESSION_MAX_ENVS 64u

typedef struct {
    char           node_id[128];
    char           cwd[1024];
    cli_env_pair_t envs[CLI_SESSION_MAX_ENVS];
    size_t         env_count;
} cli_session_t;

void cli_session_free(cli_session_t *s);
int  cli_session_normalize_remote_path(const char *base_cwd, const char *rel_or_abs,
                                       char *out, size_t out_cap);
bool cli_session_has_unquoted_shell_ops(const char *s);
bool cli_session_try_handle_export(cli_session_t *s, const char *line, int *out_ec);
bool cli_session_try_handle_unset(cli_session_t *s, const char *line, int *out_ec);

int cli_session_run(cli_client_t *cli, const cli_args_t *args,
                    int *out_exit_code, cli_err_t *err);

#endif /* OPSCTL_SESSION_H */
