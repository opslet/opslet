/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_WIN_SERVICE_H
#define OPSLET_AGENT_WIN_SERVICE_H

#ifdef _WIN32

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

#endif /* _WIN32 */

#endif /* OPSLET_AGENT_WIN_SERVICE_H */
