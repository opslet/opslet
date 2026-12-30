/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_EXEC_MGR_H
#define OPSLET_AGENT_EXEC_MGR_H

#include "config.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "wakeup.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

int      exec_mgr_init(const opslet_config_t *cfg);
void     exec_mgr_tick(uint64_t now_ms);
void     exec_mgr_shutdown(void);
uint32_t exec_mgr_active_count(void);
bool     exec_mgr_channel_has_active(uint64_t ch_id);

/* Control-plane handlers */
void exec_mgr_handle_run(uint64_t ch_id, const opslet_envelope_t *env);
void exec_mgr_handle_stdin_ctrl(uint64_t ch_id, const opslet_envelope_t *env);
void exec_mgr_handle_kill(uint64_t ch_id, const opslet_envelope_t *env);
void exec_mgr_handle_status(uint64_t ch_id, const opslet_envelope_t *env);
void exec_mgr_handle_log(uint64_t ch_id, const opslet_envelope_t *env);

/* HTTP shortcut for GET /v1/tasks/{task_id}/log?offset=&limit= */
char *exec_mgr_build_log_resp(const char *req_id, const char *task_id,
                              uint64_t offset, uint32_t limit,
                              int *out_http_status, size_t *out_len);

/* Binary stream frame handler (OPSLET_KIND_STDIN) */
void exec_mgr_handle_stdin_frame(uint64_t ch_id, const opslet_frame_view_t *frame);

/* Wakeup event handler & backpressure predicate (invoked on main thread) */
bool exec_mgr_can_consume_wakeup(const wakeup_event_t *ev);
void exec_mgr_on_wakeup(const wakeup_event_t *ev);

/* Channel disconnect notification */
void exec_mgr_on_channel_close(uint64_t ch_id);

/* Per-task async stdin queue capacity (128 KiB = 2 * OPSLET_MAX_FRAME_PAYLOAD) */
#define EXEC_STDIN_MAX_QUEUE_BYTES 131072u

typedef struct exec_stdin_q exec_stdin_q_t;

typedef enum {
    EXEC_STDIN_OK     = 0,
    EXEC_STDIN_BUSY   = 1, /* Queue cap exceeded (exec.stdin returns BUSY) */
    EXEC_STDIN_CLOSED = 2, /* Already EOF, aborted, overflowed, or write failed */
    EXEC_STDIN_ERR    = 3, /* Allocation or writer thread creation failed */
} exec_stdin_rc_t;

exec_stdin_q_t *exec_stdin_q_create(pal_proc_t *proc);
void            exec_stdin_q_destroy(exec_stdin_q_t *q);
int             exec_stdin_q_enqueue_initial(exec_stdin_q_t *q, const void *data,
                                             size_t len, bool eof);
int             exec_stdin_q_start_writer(exec_stdin_q_t *q);
exec_stdin_rc_t exec_stdin_q_push(exec_stdin_q_t *q, const void *data, size_t len,
                                  bool eof, bool abort_on_full);
void            exec_stdin_q_abort(exec_stdin_q_t *q);
bool            exec_stdin_q_is_aborted(exec_stdin_q_t *q);
void            exec_worker_set_shutting_down(bool shutting_down);

/* Worker thread entry (implemented in exec_worker.c) */
typedef struct {
    pal_proc_t        *proc;
    exec_stdin_q_t    *stdin_q;
    uint32_t           stream_id;
    pal_atomic_flag_t *proc_exited;
} exec_worker_arg_t;

void exec_worker_entry(void *arg);

#endif /* OPSLET_AGENT_EXEC_MGR_H */
