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

#include "wakeup.h"

#include "opslet/pal.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define WAKEUP_QUEUE_CAP         128u
#define WAKEUP_EXIT_RESERVE      32u
#define WAKEUP_STREAM_CAP_MIN    6u
#define WAKEUP_STREAM_CAP_MAX    24u
#define WAKEUP_STREAM_OUTPUT_CAP 24u
#define WAKEUP_DRAIN_BATCH       32u

typedef struct {
    struct mg_mgr        *mgr;
    unsigned long         wakeup_conn_id;
    wakeup_handler_fn     handler;
    wakeup_can_consume_fn can_consume;
    void                 *user_data;
    pal_mutex_t          *mu;
    pal_cond_t           *not_full;
    wakeup_event_t        queue[WAKEUP_QUEUE_CAP];
    size_t                count;
    size_t                stream_output_cap;
    bool                  notified;
    bool                  shutting_down;
    bool                  initialized;
} wakeup_state_t;

static wakeup_state_t g_wu;

/* Wakeup bridge between background exec worker threads and Mongoose's
 * single-threaded event loop: workers push events into a bounded ring with
 * per-stream output caps and reserve slots for EXEC_EXIT, then poke mg_wakeup()
 * only once per non-empty transition to avoid redundant socketpair writes. */
int wakeup_init(struct mg_mgr *mgr, wakeup_handler_fn handler,
                wakeup_can_consume_fn can_consume, void *user_data) {
    struct mg_connection *c;
    if (mgr == NULL || handler == NULL) {
        return -1;
    }
    memset(&g_wu, 0, sizeof(g_wu));
    if (pal_mutex_init(&g_wu.mu) != 0) {
        return -1;
    }
    if (pal_cond_init(&g_wu.not_full) != 0) {
        pal_mutex_destroy(g_wu.mu);
        g_wu.mu = NULL;
        return -1;
    }
    if (!mg_wakeup_init(mgr)) {
        pal_cond_destroy(g_wu.not_full);
        g_wu.not_full = NULL;
        pal_mutex_destroy(g_wu.mu);
        g_wu.mu = NULL;
        return -1;
    }
    /* Locate the socketpair receiver connection created by mg_wakeup_init */
    g_wu.wakeup_conn_id = 0;
    for (c = mgr->conns; c != NULL; c = c->next) {
        g_wu.wakeup_conn_id = c->id;
        break;
    }
    if (g_wu.wakeup_conn_id == 0) {
        g_wu.wakeup_conn_id = 1;
    }
    g_wu.mgr = mgr;
    g_wu.handler = handler;
    g_wu.can_consume = can_consume;
    g_wu.user_data = user_data;
    g_wu.stream_output_cap = WAKEUP_STREAM_OUTPUT_CAP;
    g_wu.initialized = true;
    return 0;
}

void wakeup_set_stream_cap(size_t cap) {
    if (cap < WAKEUP_STREAM_CAP_MIN) {
        cap = WAKEUP_STREAM_CAP_MIN;
    } else if (cap > WAKEUP_STREAM_CAP_MAX) {
        cap = WAKEUP_STREAM_CAP_MAX;
    }
    if (!g_wu.initialized) {
        g_wu.stream_output_cap = cap;
        return;
    }
    pal_mutex_lock(g_wu.mu);
    g_wu.stream_output_cap = cap;
    pal_cond_broadcast(g_wu.not_full);
    pal_mutex_unlock(g_wu.mu);
}

void wakeup_set_shutting_down(void) {
    if (!g_wu.initialized) {
        return;
    }
    pal_mutex_lock(g_wu.mu);
    g_wu.shutting_down = true;
    pal_cond_broadcast(g_wu.not_full);
    pal_mutex_unlock(g_wu.mu);
}

void wakeup_destroy(void) {
    size_t i;
    if (!g_wu.initialized) {
        return;
    }
    pal_mutex_lock(g_wu.mu);
    for (i = 0; i < g_wu.count; i++) {
        free(g_wu.queue[i].data);
        g_wu.queue[i].data = NULL;
    }
    g_wu.count = 0u;
    g_wu.shutting_down = true;
    pal_cond_broadcast(g_wu.not_full);
    pal_mutex_unlock(g_wu.mu);

    pal_cond_destroy(g_wu.not_full);
    g_wu.not_full = NULL;
    pal_mutex_destroy(g_wu.mu);
    g_wu.mu = NULL;
    g_wu.initialized = false;
}

static size_t count_stream_outputs_locked(uint32_t stream_id) {
    size_t i;
    size_t n = 0u;
    for (i = 0u; i < g_wu.count; i++) {
        if (g_wu.queue[i].type == WAKEUP_EV_EXEC_OUTPUT &&
            g_wu.queue[i].stream_id == stream_id) {
            n++;
        }
    }
    return n;
}

int wakeup_push(const wakeup_event_t *ev) {
    bool need_poke = false;
    size_t limit;
    bool is_output;

    if (!g_wu.initialized || ev == NULL) {
        return -1;
    }

    /* Reserve WAKEUP_EXIT_RESERVE slots for EXEC_EXIT so full output queues can
     * never deadlock a worker exiting and preventing its own slot drain. */
    is_output = (ev->type == WAKEUP_EV_EXEC_OUTPUT);
    limit = (ev->type == WAKEUP_EV_EXEC_EXIT)
                ? WAKEUP_QUEUE_CAP
                : (WAKEUP_QUEUE_CAP - WAKEUP_EXIT_RESERVE);

    pal_mutex_lock(g_wu.mu);
    while (!g_wu.shutting_down &&
           (g_wu.count >= limit ||
            (is_output && count_stream_outputs_locked(ev->stream_id) >= g_wu.stream_output_cap))) {
        if (!g_wu.notified) {
            g_wu.notified = true;
            pal_mutex_unlock(g_wu.mu);
            {
                uint8_t sig = 1u;
                (void) mg_wakeup(g_wu.mgr, g_wu.wakeup_conn_id, &sig, sizeof(sig));
            }
            pal_mutex_lock(g_wu.mu);
            continue;
        }
        pal_cond_wait(g_wu.not_full, g_wu.mu);
    }

    if (g_wu.shutting_down) {
        pal_mutex_unlock(g_wu.mu);
        return -1;
    }

    g_wu.queue[g_wu.count++] = *ev;
    if (!g_wu.notified) {
        g_wu.notified = true;
        need_poke = true;
    }
    pal_mutex_unlock(g_wu.mu);

    if (need_poke) {
        uint8_t sig = 1u;
        (void) mg_wakeup(g_wu.mgr, g_wu.wakeup_conn_id, &sig, sizeof(sig));
    }
    return 0;
}

static bool has_earlier_same_stream(size_t idx, uint32_t stream_id) {
    size_t j;
    for (j = 0; j < idx; j++) {
        if (g_wu.queue[j].stream_id == stream_id) {
            return true;
        }
    }
    return false;
}

/* Drain up to WAKEUP_DRAIN_BATCH eligible events on the event-loop thread.
 * Skips blocked streams (via can_consume) while still guaranteeing strict
 * per-stream FIFO order so EXEC_EXIT is never delivered ahead of queued output. */
bool wakeup_drain(void) {
    size_t processed = 0u;

    if (!g_wu.initialized) {
        return false;
    }

    while (processed < WAKEUP_DRAIN_BATCH) {
        wakeup_event_t ev;
        bool has_ev = false;
        size_t i;

        pal_mutex_lock(g_wu.mu);
        for (i = 0; i < g_wu.count; i++) {
            /* Maintain strict per-stream FIFO ordering (never reorder EXEC_EXIT before EXEC_OUTPUT) */
            if (has_earlier_same_stream(i, g_wu.queue[i].stream_id)) {
                continue;
            }
            if (g_wu.can_consume != NULL &&
                !g_wu.can_consume(&g_wu.queue[i], g_wu.user_data)) {
                continue;
            }
            ev = g_wu.queue[i];
            if (i + 1u < g_wu.count) {
                memmove(&g_wu.queue[i], &g_wu.queue[i + 1u],
                        (g_wu.count - i - 1u) * sizeof(wakeup_event_t));
            }
            g_wu.count--;
            memset(&g_wu.queue[g_wu.count], 0, sizeof(wakeup_event_t));
            has_ev = true;
            pal_cond_broadcast(g_wu.not_full);
            break;
        }
        if (g_wu.count == 0u) {
            g_wu.notified = false;
        }
        pal_mutex_unlock(g_wu.mu);

        if (!has_ev) {
            break;
        }
        if (g_wu.handler != NULL) {
            g_wu.handler(&ev, g_wu.user_data);
        }
        free(ev.data);
        processed++;
    }

    return processed > 0u;
}

bool wakeup_has_pending(void) {
    bool pending;
    if (!g_wu.initialized) {
        return false;
    }
    pal_mutex_lock(g_wu.mu);
    pending = (g_wu.count > 0u);
    pal_mutex_unlock(g_wu.mu);
    return pending;
}
