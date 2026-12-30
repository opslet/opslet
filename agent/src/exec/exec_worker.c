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

#include "exec/exec_mgr.h"

#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "wakeup.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>

#define EXEC_READ_CHUNK_SIZE      8192u
#define EXEC_STDIN_WRITE_SLICE    16384u
#define EXEC_READ_TIMEOUT_MS      200
#define EXEC_FALLBACK_POLL_MS     20
#define EXEC_FALLBACK_BURST_MAX   8u
#define EXEC_EXIT_GRACE_MS        500ULL
#define EXEC_EXIT_GRACE_MAX_BYTES ((size_t) (2u * 1024u * 1024u))

static volatile sig_atomic_t g_worker_shutting_down = 0;

void exec_worker_set_shutting_down(bool shutting_down) {
    g_worker_shutting_down = shutting_down ? 1 : 0;
}

typedef struct exec_stdin_chunk {
    struct exec_stdin_chunk *next;
    size_t                   len;
    uint8_t                 *data;
} exec_stdin_chunk_t;

struct exec_stdin_q {
    pal_proc_t         *proc;
    pal_mutex_t        *mu;
    pal_cond_t         *cond;
    pal_thread_t       *writer;

    exec_stdin_chunk_t *head;
    exec_stdin_chunk_t *tail;
    size_t              queued_bytes;
    size_t              in_flight_bytes;

    bool                eof;
    bool                aborted;
    bool                task_aborted;
    bool                overflow;
    bool                write_err;
    bool                stdin_closed;
    bool                writer_active;
};

static exec_stdin_chunk_t *stdin_chunk_alloc(const void *data, size_t len) {
    exec_stdin_chunk_t *chunk;
    if (len > (size_t) -1 - sizeof(*chunk)) {
        return NULL;
    }
    chunk = (exec_stdin_chunk_t *) malloc(sizeof(*chunk) + len);
    if (chunk == NULL) {
        return NULL;
    }
    chunk->next = NULL;
    chunk->len = len;
    chunk->data = (uint8_t *) (chunk + 1);
    if (len > 0u) {
        memcpy(chunk->data, data, len);
    }
    return chunk;
}

static void stdin_q_clear_locked(exec_stdin_q_t *q) {
    exec_stdin_chunk_t *cur = q->head;
    while (cur != NULL) {
        exec_stdin_chunk_t *next = cur->next;
        free(cur);
        cur = next;
    }
    q->head = NULL;
    q->tail = NULL;
    q->queued_bytes = 0u;
}

/* Dedicated writer thread for a task's stdin queue. Drains queued chunks in
 * EXEC_STDIN_WRITE_SLICE steps, checks abort between slices, and closes child
 * stdin once EOF is reached or an error/abort occurs. */
static void stdin_writer_entry(void *arg) {
    exec_stdin_q_t *q = (exec_stdin_q_t *) arg;
    bool should_close = false;

    if (q == NULL) {
        return;
    }

    for (;;) {
        exec_stdin_chunk_t *chunk = NULL;
        size_t off = 0u;

        pal_mutex_lock(q->mu);
        while (!q->aborted && q->head == NULL && !q->eof) {
            pal_cond_wait(q->cond, q->mu);
        }
        if (q->aborted) {
            stdin_q_clear_locked(q);
            pal_mutex_unlock(q->mu);
            break;
        }
        if (q->head == NULL) {
            pal_mutex_unlock(q->mu);
            break;
        }
        chunk = q->head;
        q->head = chunk->next;
        if (q->head == NULL) {
            q->tail = NULL;
        }
        q->queued_bytes -= chunk->len;
        q->in_flight_bytes += chunk->len;
        pal_mutex_unlock(q->mu);

        while (off < chunk->len) {
            size_t rem = chunk->len - off;
            size_t step = (rem > EXEC_STDIN_WRITE_SLICE) ? EXEC_STDIN_WRITE_SLICE : rem;

            if (off > 0u) {
                bool aborted_now;
                pal_mutex_lock(q->mu);
                aborted_now = q->aborted;
                if (aborted_now) {
                    q->in_flight_bytes -= rem;
                    stdin_q_clear_locked(q);
                }
                pal_mutex_unlock(q->mu);
                if (aborted_now) {
                    free(chunk);
                    goto done;
                }
            }

            if (pal_proc_write_stdin(q->proc, chunk->data + off, step) < 0) {
                pal_mutex_lock(q->mu);
                q->in_flight_bytes -= rem;
                q->write_err = true;
                q->aborted = true;
                stdin_q_clear_locked(q);
                pal_mutex_unlock(q->mu);
                free(chunk);
                goto done;
            }

            off += step;
            pal_mutex_lock(q->mu);
            q->in_flight_bytes -= step;
            pal_mutex_unlock(q->mu);
        }
        free(chunk);
    }

done:
    pal_mutex_lock(q->mu);
    if (!q->stdin_closed) {
        q->stdin_closed = true;
        should_close = true;
    }
    pal_mutex_unlock(q->mu);

    if (should_close && q->proc != NULL) {
        pal_proc_close_stdin(q->proc);
    }
}

exec_stdin_q_t *exec_stdin_q_create(pal_proc_t *proc) {
    exec_stdin_q_t *q = (exec_stdin_q_t *) calloc(1, sizeof(*q));
    if (q == NULL) {
        return NULL;
    }
    if (pal_mutex_init(&q->mu) != 0) {
        free(q);
        return NULL;
    }
    if (pal_cond_init(&q->cond) != 0) {
        pal_mutex_destroy(q->mu);
        free(q);
        return NULL;
    }
    q->proc = proc;
    return q;
}

int exec_stdin_q_enqueue_initial(exec_stdin_q_t *q, const void *data,
                                 size_t len, bool eof) {
    exec_stdin_chunk_t *chunk = NULL;

    if (q == NULL) {
        return -1;
    }
    if (len > EXEC_STDIN_MAX_QUEUE_BYTES) {
        return -1;
    }
    if (len > 0u) {
        if (data == NULL) {
            return -1;
        }
        chunk = stdin_chunk_alloc(data, len);
        if (chunk == NULL) {
            return -1;
        }
    }

    pal_mutex_lock(q->mu);
    if (chunk != NULL) {
        if (q->tail != NULL) {
            q->tail->next = chunk;
        } else {
            q->head = chunk;
        }
        q->tail = chunk;
        q->queued_bytes += len;
    }
    if (eof) {
        q->eof = true;
    }
    pal_mutex_unlock(q->mu);
    return 0;
}

int exec_stdin_q_start_writer(exec_stdin_q_t *q) {
    int rc = 0;

    if (q == NULL) {
        return -1;
    }
    pal_mutex_lock(q->mu);
    if (!q->aborted && !q->writer_active && q->writer == NULL) {
        if (q->head != NULL) {
            rc = pal_thread_create(&q->writer, stdin_writer_entry, q);
            if (rc == 0) {
                q->writer_active = true;
            }
        } else if (q->eof && !q->stdin_closed && q->proc != NULL) {
            q->stdin_closed = true;
            pal_proc_close_stdin(q->proc);
        }
    }
    pal_mutex_unlock(q->mu);
    return (rc == 0) ? 0 : -1;
}

/* Enqueue stdin bytes (or EOF) under q->mu while enforcing EXEC_STDIN_MAX_QUEUE_BYTES.
 * Binary frame pushes set abort_on_full=true because they have no RPC error
 * response channel; control-plane exec.stdin sets false to return BUSY. */
exec_stdin_rc_t exec_stdin_q_push(exec_stdin_q_t *q, const void *data, size_t len,
                                  bool eof, bool abort_on_full) {
    exec_stdin_chunk_t *chunk;
    exec_stdin_chunk_t *prev_tail;
    bool prev_eof;
    size_t used;

    if (q == NULL) {
        return EXEC_STDIN_CLOSED;
    }

    pal_mutex_lock(q->mu);

    if (len == 0u) {
        if (!eof || q->aborted || q->eof) {
            pal_mutex_unlock(q->mu);
            return EXEC_STDIN_OK;
        }
        q->eof = true;
        if (!q->writer_active && q->head == NULL) {
            if (!q->stdin_closed && q->proc != NULL) {
                q->stdin_closed = true;
                pal_proc_close_stdin(q->proc);
            }
        } else {
            pal_cond_signal(q->cond);
        }
        pal_mutex_unlock(q->mu);
        return EXEC_STDIN_OK;
    }

    if (data == NULL) {
        pal_mutex_unlock(q->mu);
        return EXEC_STDIN_ERR;
    }

    if (q->aborted || q->eof || q->write_err || q->overflow) {
        pal_mutex_unlock(q->mu);
        return EXEC_STDIN_CLOSED;
    }

    used = q->queued_bytes + q->in_flight_bytes;
    if (len > EXEC_STDIN_MAX_QUEUE_BYTES || used > EXEC_STDIN_MAX_QUEUE_BYTES - len) {
        if (abort_on_full) {
            q->overflow = true;
            q->write_err = true;
            q->aborted = true;
            stdin_q_clear_locked(q);
            pal_cond_broadcast(q->cond);
            if (!q->writer_active && !q->stdin_closed && q->proc != NULL) {
                q->stdin_closed = true;
                pal_proc_close_stdin(q->proc);
            }
            pal_mutex_unlock(q->mu);
            return EXEC_STDIN_CLOSED;
        }
        pal_mutex_unlock(q->mu);
        return EXEC_STDIN_BUSY;
    }

    chunk = stdin_chunk_alloc(data, len);
    if (chunk == NULL) {
        pal_mutex_unlock(q->mu);
        return EXEC_STDIN_ERR;
    }

    prev_tail = q->tail;
    prev_eof = q->eof;
    if (q->tail != NULL) {
        q->tail->next = chunk;
    } else {
        q->head = chunk;
    }
    q->tail = chunk;
    q->queued_bytes += len;
    if (eof) {
        q->eof = true;
    }

    if (!q->writer_active && q->writer == NULL) {
        if (pal_thread_create(&q->writer, stdin_writer_entry, q) != 0) {
            if (prev_tail != NULL) {
                prev_tail->next = NULL;
                q->tail = prev_tail;
            } else {
                q->head = NULL;
                q->tail = NULL;
            }
            q->queued_bytes -= len;
            q->eof = prev_eof;
            free(chunk);
            pal_mutex_unlock(q->mu);
            return EXEC_STDIN_ERR;
        }
        q->writer_active = true;
    }

    pal_cond_signal(q->cond);
    pal_mutex_unlock(q->mu);
    return EXEC_STDIN_OK;
}

void exec_stdin_q_abort(exec_stdin_q_t *q) {
    if (q == NULL) {
        return;
    }
    pal_mutex_lock(q->mu);
    q->aborted = true;
    q->task_aborted = true;
    stdin_q_clear_locked(q);
    pal_cond_broadcast(q->cond);
    if (!q->writer_active && !q->stdin_closed && q->proc != NULL) {
        q->stdin_closed = true;
        pal_proc_close_stdin(q->proc);
    }
    pal_mutex_unlock(q->mu);
}

bool exec_stdin_q_is_aborted(exec_stdin_q_t *q) {
    bool aborted;
    if (q == NULL) {
        return false;
    }
    pal_mutex_lock(q->mu);
    aborted = q->task_aborted;
    pal_mutex_unlock(q->mu);
    return aborted;
}

/* Close child stdin pipe before joining the writer thread so any blocked
 * poll()/write() loop in pal_proc_write_stdin() unblocks and returns EPIPE. */
static void stdin_q_stop_and_join_writer(exec_stdin_q_t *q) {
    pal_thread_t *w = NULL;
    pal_proc_t *proc = NULL;

    if (q == NULL) {
        return;
    }
    pal_mutex_lock(q->mu);
    q->aborted = true;
    stdin_q_clear_locked(q);
    pal_cond_broadcast(q->cond);
    w = q->writer;
    q->writer = NULL;
    proc = q->proc;
    if (w == NULL && !q->writer_active && !q->stdin_closed && proc != NULL) {
        q->stdin_closed = true;
        pal_proc_close_stdin(proc);
    }
    pal_mutex_unlock(q->mu);

    if (w != NULL) {
        /* Unblock any in-flight write before joining writer thread (safe on worker thread) */
        if (proc != NULL) {
            pal_proc_close_stdin(proc);
        }
        (void) pal_thread_join(w);
        pal_mutex_lock(q->mu);
        q->writer_active = false;
        q->stdin_closed = true;
        pal_mutex_unlock(q->mu);
    }
}

void exec_stdin_q_destroy(exec_stdin_q_t *q) {
    if (q == NULL) {
        return;
    }
    stdin_q_stop_and_join_writer(q);
    pal_cond_destroy(q->cond);
    pal_mutex_destroy(q->mu);
    free(q);
}

typedef struct {
    pal_mutex_t    *mu;
    bool            proc_exited;
    bool            hard_stop;
    uint64_t        exited_at_ms;
    exec_stdin_q_t *stdin_q;
} exec_drain_ctrl_t;

typedef struct {
    uint64_t post_exit_read_ms;
    size_t   post_exit_bytes;
    bool     abort_grace_started;
    uint64_t abort_grace_deadline;
} exec_stream_grace_t;

typedef enum {
    DRAIN_ACTION_CONTINUE    = 0,
    DRAIN_ACTION_STOP_STREAM = 1,
    DRAIN_ACTION_STOP_ALL    = 2,
} exec_drain_action_t;

typedef struct {
    pal_proc_t        *proc;
    uint32_t           stream_id;
    int                pal_stream;
    uint8_t            kind;
    exec_drain_ctrl_t *ctrl;
} exec_reader_arg_t;

static void drain_ctrl_mark_hard_stop(exec_drain_ctrl_t *ctrl) {
    if (ctrl == NULL || ctrl->mu == NULL) {
        return;
    }
    pal_mutex_lock(ctrl->mu);
    ctrl->hard_stop = true;
    pal_mutex_unlock(ctrl->mu);
}

static void drain_ctrl_mark_exited(exec_drain_ctrl_t *ctrl, bool hard_stop_now) {
    if (ctrl == NULL || ctrl->mu == NULL) {
        return;
    }
    pal_mutex_lock(ctrl->mu);
    if (!ctrl->proc_exited) {
        ctrl->proc_exited = true;
        ctrl->exited_at_ms = pal_time_ms();
    }
    if (hard_stop_now) {
        ctrl->hard_stop = true;
    }
    pal_mutex_unlock(ctrl->mu);
}

static void drain_ctrl_snapshot(exec_drain_ctrl_t *ctrl,
                                bool *out_proc_exited,
                                uint64_t *out_exited_at_ms,
                                bool *out_hard_stop) {
    bool proc_exited = false;
    uint64_t exited_at_ms = 0u;
    bool hard_stop = (g_worker_shutting_down != 0);

    if (ctrl != NULL && ctrl->mu != NULL) {
        pal_mutex_lock(ctrl->mu);
        proc_exited = ctrl->proc_exited;
        exited_at_ms = ctrl->exited_at_ms;
        if (ctrl->hard_stop) {
            hard_stop = true;
        }
        pal_mutex_unlock(ctrl->mu);
    }

    if (out_proc_exited != NULL) {
        *out_proc_exited = proc_exited;
    }
    if (out_exited_at_ms != NULL) {
        *out_exited_at_ms = exited_at_ms;
    }
    if (out_hard_stop != NULL) {
        *out_hard_stop = hard_stop;
    }
}

static int emit_output_chunk(uint32_t stream_id, uint8_t kind,
                             const uint8_t *buf, size_t len) {
    uint8_t *copy = (uint8_t *) malloc(len);
    wakeup_event_t ev;
    if (copy == NULL) {
        return -1;
    }
    memcpy(copy, buf, len);
    memset(&ev, 0, sizeof(ev));
    ev.type = WAKEUP_EV_EXEC_OUTPUT;
    ev.stream_id = stream_id;
    ev.kind = kind;
    ev.data = copy;
    ev.len = len;
    if (wakeup_push(&ev) != 0) {
        free(copy);
        return -1;
    }
    return 0;
}

/* Attribute only pipe read/poll wait time occurring after exited_at_ms and
 * post-exit bytes read. Time spent blocked inside emit_output_chunk() is
 * excluded so transport backpressure cannot truncate an exited child's pipe. */
static void drain_grace_account_read(exec_stream_grace_t *grace,
                                     bool proc_exited,
                                     uint64_t exited_at_ms,
                                     uint64_t t_before,
                                     uint64_t t_after,
                                     int n) {
    uint64_t start;

    if (!proc_exited) {
        return;
    }
    start = (t_before > exited_at_ms) ? t_before : exited_at_ms;
    if (t_after > start) {
        grace->post_exit_read_ms += (t_after - start);
    }
    if (n > 0) {
        grace->post_exit_bytes += (size_t) n;
    }
}

/* Evaluate per-stream stop rules:
 *  - DRAIN_ACTION_STOP_ALL: shutdown, hard_stop, or expired wall-clock abort grace.
 *  - DRAIN_ACTION_STOP_STREAM: this stream exhausted its post-exit grace
 *    (read/poll wait time or byte cap) after normal child exit. */
static exec_drain_action_t drain_grace_evaluate(exec_drain_ctrl_t *ctrl,
                                                exec_stream_grace_t *grace,
                                                bool proc_exited,
                                                bool hard_stop,
                                                uint64_t now_ms) {
    if (g_worker_shutting_down != 0 || hard_stop) {
        return DRAIN_ACTION_STOP_ALL;
    }
    if (ctrl != NULL && exec_stdin_q_is_aborted(ctrl->stdin_q)) {
        if (!grace->abort_grace_started) {
            grace->abort_grace_started = true;
            grace->abort_grace_deadline = now_ms + EXEC_EXIT_GRACE_MS;
        } else if (now_ms >= grace->abort_grace_deadline) {
            return DRAIN_ACTION_STOP_ALL;
        }
    }
    if (proc_exited &&
        (grace->post_exit_read_ms >= EXEC_EXIT_GRACE_MS ||
         grace->post_exit_bytes >= EXEC_EXIT_GRACE_MAX_BYTES)) {
        return DRAIN_ACTION_STOP_STREAM;
    }
    return DRAIN_ACTION_CONTINUE;
}

static void drain_stream_loop(pal_proc_t *proc, uint32_t stream_id,
                              int pal_stream, uint8_t kind,
                              exec_drain_ctrl_t *ctrl) {
    uint8_t buf[EXEC_READ_CHUNK_SIZE];
    exec_stream_grace_t grace;

    memset(&grace, 0, sizeof(grace));

    for (;;) {
        uint64_t t_before = pal_time_ms();
        int n = pal_proc_read_output_timeout(proc, pal_stream, buf, sizeof(buf),
                                             EXEC_READ_TIMEOUT_MS);
        uint64_t t_after = pal_time_ms();
        bool proc_exited = false;
        uint64_t exited_at_ms = 0u;
        bool hard_stop = false;

        if (n <= 0 && n != PAL_READ_TIMEOUT) {
            break;
        }

        drain_ctrl_snapshot(ctrl, &proc_exited, &exited_at_ms, &hard_stop);
        drain_grace_account_read(&grace, proc_exited, exited_at_ms,
                                 t_before, t_after, n);

        if (n == PAL_READ_TIMEOUT) {
            if (drain_grace_evaluate(ctrl, &grace, proc_exited, hard_stop,
                                     t_after) != DRAIN_ACTION_CONTINUE) {
                break;
            }
            continue;
        }

        if (emit_output_chunk(stream_id, kind, buf, (size_t) n) != 0) {
            drain_ctrl_mark_hard_stop(ctrl);
            break;
        }

        /* Re-snapshot after emit_output_chunk() because shutdown, hard_stop,
         * child exit, or task abort may have occurred while blocked in wakeup_push(). */
        drain_ctrl_snapshot(ctrl, &proc_exited, &exited_at_ms, &hard_stop);
        if (drain_grace_evaluate(ctrl, &grace, proc_exited, hard_stop,
                                 pal_time_ms()) != DRAIN_ACTION_CONTINUE) {
            break;
        }
    }
}

/* Drain a bounded burst from one stream during reader-thread fallback.
 * Returns true if the whole fallback loop must stop immediately (shutdown,
 * hard_stop, emit error, or expired abort grace). When only this stream hits
 * EOF, read error, or its own post-exit grace limit, closes *stream_open and
 * returns false so the other stream can continue draining. */
static bool drain_fallback_stream_burst(pal_proc_t *proc, uint32_t stream_id,
                                        int pal_stream, uint8_t kind,
                                        exec_drain_ctrl_t *ctrl,
                                        exec_stream_grace_t *grace,
                                        bool *stream_open,
                                        uint8_t *buf, size_t buf_cap) {
    unsigned int iter;
    for (iter = 0u; iter < EXEC_FALLBACK_BURST_MAX; iter++) {
        uint64_t t_before = pal_time_ms();
        int n = pal_proc_read_output_timeout(proc, pal_stream, buf, buf_cap,
                                             EXEC_FALLBACK_POLL_MS);
        uint64_t t_after = pal_time_ms();
        bool proc_exited = false;
        uint64_t exited_at_ms = 0u;
        bool hard_stop = false;
        exec_drain_action_t action;

        if (n <= 0 && n != PAL_READ_TIMEOUT) {
            *stream_open = false;
            return false;
        }

        drain_ctrl_snapshot(ctrl, &proc_exited, &exited_at_ms, &hard_stop);
        drain_grace_account_read(grace, proc_exited, exited_at_ms,
                                 t_before, t_after, n);

        if (n == PAL_READ_TIMEOUT) {
            action = drain_grace_evaluate(ctrl, grace, proc_exited, hard_stop,
                                          t_after);
            if (action == DRAIN_ACTION_STOP_ALL) {
                return true;
            }
            if (action == DRAIN_ACTION_STOP_STREAM) {
                *stream_open = false;
            }
            return false;
        }

        if (emit_output_chunk(stream_id, kind, buf, (size_t) n) != 0) {
            drain_ctrl_mark_hard_stop(ctrl);
            return true;
        }

        drain_ctrl_snapshot(ctrl, &proc_exited, &exited_at_ms, &hard_stop);
        action = drain_grace_evaluate(ctrl, grace, proc_exited, hard_stop,
                                      pal_time_ms());
        if (action == DRAIN_ACTION_STOP_ALL) {
            return true;
        }
        if (action == DRAIN_ACTION_STOP_STREAM) {
            *stream_open = false;
            return false;
        }
    }
    return false;
}

/* Fallback drain when one or both helper reader threads could not be spawned:
 * interleave bounded reads across whichever streams lack a dedicated thread
 * while non-blockingly checking child exit so neither pipe can deadlock and
 * per-stream post-exit grace still bounds escaped descendants. */
static int drain_fallback_loop(exec_worker_arg_t *warg, exec_drain_ctrl_t *ctrl,
                               bool drain_out, bool drain_err, int *out_exit_code) {
    uint8_t buf[EXEC_READ_CHUNK_SIZE];
    bool out_open = drain_out;
    bool err_open = drain_err;
    bool exited = false;
    exec_stream_grace_t out_grace;
    exec_stream_grace_t err_grace;
    int exit_code = -1;
    int wait_rc = -1;

    memset(&out_grace, 0, sizeof(out_grace));
    memset(&err_grace, 0, sizeof(err_grace));

    while (out_open || err_open) {
        bool hard_stop = false;

        if (!exited) {
            int tw = pal_proc_try_wait(warg->proc, &exit_code);
            if (tw == 1) {
                exited = true;
                wait_rc = 0;
                pal_flag_set(warg->proc_exited);
                drain_ctrl_mark_exited(ctrl, g_worker_shutting_down != 0);
            } else if (tw < 0) {
                exited = true;
                wait_rc = -1;
                pal_flag_set(warg->proc_exited);
                drain_ctrl_mark_exited(ctrl, true);
                break;
            }
        }

        drain_ctrl_snapshot(ctrl, NULL, NULL, &hard_stop);
        if (hard_stop) {
            break;
        }

        if (out_open &&
            drain_fallback_stream_burst(warg->proc, warg->stream_id, 1,
                                        (uint8_t) OPSLET_KIND_STDOUT, ctrl,
                                        &out_grace, &out_open, buf, sizeof(buf))) {
            break;
        }
        if (err_open &&
            drain_fallback_stream_burst(warg->proc, warg->stream_id, 2,
                                        (uint8_t) OPSLET_KIND_STDERR, ctrl,
                                        &err_grace, &err_open, buf, sizeof(buf))) {
            break;
        }
    }

    if (!exited) {
        wait_rc = pal_proc_wait(warg->proc, &exit_code);
        pal_flag_set(warg->proc_exited);
        drain_ctrl_mark_exited(ctrl, g_worker_shutting_down != 0 || wait_rc != 0);
    }

    if (out_exit_code != NULL) {
        *out_exit_code = exit_code;
    }
    return wait_rc;
}

static void stream_reader_entry(void *arg) {
    exec_reader_arg_t *rarg = (exec_reader_arg_t *) arg;
    if (rarg == NULL || rarg->proc == NULL) {
        return;
    }
    drain_stream_loop(rarg->proc, rarg->stream_id, rarg->pal_stream, rarg->kind, rarg->ctrl);
}

/* Main exec worker thread: drains stdout and stderr concurrently while waiting
 * for the main child process so escaped setsid/setpgid descendants holding pipe
 * descriptors cannot hang task completion or shutdown beyond a brief grace window. */
void exec_worker_entry(void *arg) {
    exec_worker_arg_t *warg = (exec_worker_arg_t *) arg;
    exec_drain_ctrl_t ctrl;
    exec_reader_arg_t out_arg;
    exec_reader_arg_t err_arg;
    pal_thread_t *stdout_th = NULL;
    pal_thread_t *stderr_th = NULL;
    int exit_code = -1;
    int wait_rc;
    wakeup_event_t exit_ev;

    if (warg == NULL || warg->proc == NULL) {
        free(warg);
        return;
    }

    memset(&ctrl, 0, sizeof(ctrl));
    ctrl.stdin_q = warg->stdin_q;
    if (pal_mutex_init(&ctrl.mu) != 0) {
        (void) pal_proc_kill_tree(warg->proc);
        if (warg->stdin_q != NULL) {
            stdin_q_stop_and_join_writer(warg->stdin_q);
        }
        (void) pal_proc_wait(warg->proc, NULL);
        pal_flag_set(warg->proc_exited);
        memset(&exit_ev, 0, sizeof(exit_ev));
        exit_ev.type = WAKEUP_EV_EXEC_EXIT;
        exit_ev.stream_id = warg->stream_id;
        exit_ev.exit_code = -1;
        exit_ev.err = 1;
        (void) wakeup_push(&exit_ev);
        free(warg);
        return;
    }

    out_arg.proc = warg->proc;
    out_arg.stream_id = warg->stream_id;
    out_arg.pal_stream = 1;
    out_arg.kind = (uint8_t) OPSLET_KIND_STDOUT;
    out_arg.ctrl = &ctrl;

    err_arg.proc = warg->proc;
    err_arg.stream_id = warg->stream_id;
    err_arg.pal_stream = 2;
    err_arg.kind = (uint8_t) OPSLET_KIND_STDERR;
    err_arg.ctrl = &ctrl;

    if (pal_thread_create(&stderr_th, stream_reader_entry, &err_arg) != 0) {
        stderr_th = NULL;
    }
    if (pal_thread_create(&stdout_th, stream_reader_entry, &out_arg) != 0) {
        stdout_th = NULL;
    }

    if (stdout_th != NULL && stderr_th != NULL) {
        wait_rc = pal_proc_wait(warg->proc, &exit_code);
        pal_flag_set(warg->proc_exited);
        drain_ctrl_mark_exited(&ctrl, g_worker_shutting_down != 0 || wait_rc != 0);
        (void) pal_thread_join(stdout_th);
        (void) pal_thread_join(stderr_th);
    } else {
        wait_rc = drain_fallback_loop(warg, &ctrl,
                                      stdout_th == NULL, stderr_th == NULL,
                                      &exit_code);
        if (stdout_th != NULL) {
            (void) pal_thread_join(stdout_th);
        }
        if (stderr_th != NULL) {
            (void) pal_thread_join(stderr_th);
        }
    }

    pal_mutex_destroy(ctrl.mu);
    ctrl.mu = NULL;

    if (warg->stdin_q != NULL) {
        stdin_q_stop_and_join_writer(warg->stdin_q);
    }

    memset(&exit_ev, 0, sizeof(exit_ev));
    exit_ev.type = WAKEUP_EV_EXEC_EXIT;
    exit_ev.stream_id = warg->stream_id;
    exit_ev.exit_code = exit_code;
    exit_ev.err = (wait_rc != 0) ? 1 : 0;
    (void) wakeup_push(&exit_ev);

    free(warg);
}
