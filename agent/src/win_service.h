/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_WIN_SERVICE_H
#define OPSLET_AGENT_WIN_SERVICE_H

#ifdef _WIN32

#include <stddef.h>

typedef void (*win_service_ready_fn)(void *ctx);
typedef void (*win_service_error_fn)(const char *msg, void *ctx);
typedef int (*win_service_run_fn)(int argc, char **argv,
                                  win_service_ready_fn on_ready,
                                  win_service_error_fn on_error,
                                  void *ctx);
typedef void (*win_service_stop_fn)(void);

/* Enter the Windows SCM service dispatcher and invoke run_fn on ServiceMain.
 * Returns 0 on normal service stop, or a non-zero exit code on failure. */
int win_service_run(int argc, char **argv,
                    win_service_run_fn run_fn,
                    win_service_stop_fn stop_fn);

/* Read-only SCM preflight for sys.restart under --win-service:
 * verifies the service is not disabled, has failureflag=1, and every configured
 * failure action is SC_ACTION_RESTART (fail-closed on query error/access denied).
 * Returns 0 if ready, -1 on failure (populates err_buf). */
int win_service_check_restart_ready(char *err_buf, size_t err_cap);

#endif /* _WIN32 */

#endif /* OPSLET_AGENT_WIN_SERVICE_H */
