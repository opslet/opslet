/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_TRANSPORT_H
#define OPSLET_AGENT_TRANSPORT_H

#include "config.h"
#include "opslet/protocol.h"

#include "opslet/mg.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    TRANSPORT_CH_HTTP_SRV = 1,
    TRANSPORT_CH_WS_SRV,
    TRANSPORT_CH_HTTP_CLI,
    TRANSPORT_CH_WS_CLI,
    TRANSPORT_CH_MQTT,
} transport_ch_kind_t;

typedef struct transport_channel transport_channel_t;

struct transport_channel {
    transport_ch_kind_t kind;
    uint64_t            id;
    bool                can_stream;
    bool                default_stream;
    bool                use_http_xfer;
    void               *impl;

    int  (*send_ctrl)(transport_channel_t *ch, const char *json_str, size_t len);
    int  (*send_frame)(transport_channel_t *ch, const opslet_frame_hdr_t *hdr, const void *payload);
    bool (*can_write)(transport_channel_t *ch);

    /* Optional reverse-HTTP file transfer bridge hooks (only set by http_client) */
    int  (*start_http_file_pull)(transport_channel_t *ch, const char *xfer_id,
                                 uint32_t stream_id, uint64_t expected_size,
                                 uint64_t start_offset, uint32_t chunk_size);
    void (*notify_http_file_get)(transport_channel_t *ch, uint32_t stream_id);
    void (*abort_http_file)(transport_channel_t *ch, const char *xfer_id);
};

typedef struct {
    int  (*init)(struct mg_mgr *mgr, const opslet_config_t *cfg);
    void (*tick)(uint64_t now_ms);
    void (*shutdown)(void);
    void (*begin_drain)(uint64_t reload_ch_id);
    bool (*is_drained)(bool *out_is_rev_http);
    void (*stop_ingress)(void);
} transport_ops_t;

/* Schedule exponential reconnect backoff with +/-20% jitter using an LCG state */
static inline void transport_schedule_backoff(uint64_t now_ms, uint64_t min_ms,
                                              uint64_t max_ms, uint64_t *backoff_ms,
                                              uint64_t *next_reconnect_ms,
                                              uint32_t *rng_state) {
    uint32_t r;
    uint64_t base_ms;
    uint64_t span;
    uint64_t delay;

    if (*backoff_ms < min_ms) {
        *backoff_ms = min_ms;
    }
    base_ms = *backoff_ms;
    *rng_state = *rng_state * 1664525u + 1013904223u;
    r = (*rng_state >> 16) & 0x7FFFu;
    span = (base_ms * 2u) / 5u; /* +/- 20% = 40% total window */
    delay = (span == 0u)
                ? base_ms
                : (base_ms - span / 2u) + (span * (uint64_t) r) / 32768ULL;
    *next_reconnect_ms = now_ms + delay;
    if (*backoff_ms < max_ms) {
        *backoff_ms *= 2ULL;
        if (*backoff_ms > max_ms) {
            *backoff_ms = max_ms;
        }
    }
}

#endif /* OPSLET_AGENT_TRANSPORT_H */
