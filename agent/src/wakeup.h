/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_WAKEUP_H
#define OPSLET_AGENT_WAKEUP_H

#include <stddef.h>
#include <stdint.h>

#include "opslet/mg.h"

typedef enum {
    WAKEUP_EV_EXEC_OUTPUT = 1,
    WAKEUP_EV_EXEC_EXIT   = 2,
} wakeup_ev_type_t;

typedef struct {
    wakeup_ev_type_t type;
    uint32_t         stream_id;
    uint8_t          kind;       /* OPSLET_KIND_STDOUT or OPSLET_KIND_STDERR */
    int              exit_code;  /* For WAKEUP_EV_EXEC_EXIT */
    int              err;        /* Non-zero if wait failed */
    uint8_t         *data;       /* Heap-owned payload for EXEC_OUTPUT; freed after callback */
    size_t           len;
} wakeup_event_t;

typedef void (*wakeup_handler_fn)(const wakeup_event_t *ev, void *user_data);
typedef bool (*wakeup_can_consume_fn)(const wakeup_event_t *ev, void *user_data);

int  wakeup_init(struct mg_mgr *mgr, wakeup_handler_fn handler,
                 wakeup_can_consume_fn can_consume, void *user_data);
void wakeup_set_stream_cap(size_t cap);
void wakeup_set_shutting_down(void);
void wakeup_destroy(void);

/* Thread-safe push from worker threads. Takes ownership of ev->data on success.
 * Blocks via condition variable if queue is full (backpressure), waking cleanly on shutdown.
 * Returns 0 on success, -1 if shutting down or invalid. */
int  wakeup_push(const wakeup_event_t *ev);

/* Called ONLY on the main event loop thread to drain queued events (bounded batch).
 * Returns true if any event was processed. */
bool wakeup_drain(void);

/* Returns true if queued events remain pending in the wakeup ring. */
bool wakeup_has_pending(void);

#endif /* OPSLET_AGENT_WAKEUP_H */
