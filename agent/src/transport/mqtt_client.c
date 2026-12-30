/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "dispatcher.h"
#include "opslet/fmt.h"
#include "opslet/config_defs.h"
#include "opslet/log.h"
#include "opslet/dns.h"
#include "opslet/mqtt_ws.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "transport/transport_mgr.h"

#if OPSLET_ENABLE_EXEC
#include "exec/exec_mgr.h"
#endif
#if OPSLET_ENABLE_FILE_XFER
#include "file/file_xfer.h"
#endif

#include <stdlib.h>
#include <string.h>

#define MQTT_KEEPALIVE_SEC        30u
#define MQTT_PING_INTERVAL_MS     20000ULL
#define MQTT_PING_TIMEOUT_MS      10000ULL
#define MQTT_CONNECT_TMO_MS       15000ULL
#define MQTT_BACKOFF_MIN_MS       1000ULL
#define MQTT_BACKOFF_MAX_MS       60000ULL
#define MQTT_SEND_HIGH_WATER      524288u
#define MQTT_CTRL_SEND_MAX        (1024u * 1024u)
#define MQTT_SHUTDOWN_DRAIN_MS    300ULL

#define MQTT_MAX_SESSIONS         16u
#define MQTT_PENDING_SLOT_TTL_MS  15000ULL
#define MQTT_PENDING_MIN_HOLD_MS  1000ULL
#define MQTT_ACTIVE_PROTECT_MS    60000ULL
#define MQTT_SESSION_IDLE_TTL_MS  300000ULL
#define MQTT_TOPIC_BUF_SIZE       384u
#define MQTT_AAD_BUF_SIZE         400u
#define MQTT_CHID_BUF_SIZE        352u
#define MQTT_RESET_MIN_GAP_MS     1000ULL
#define MQTT_RESET_GLOBAL_WINDOW_MS 1000ULL
#define MQTT_RESET_GLOBAL_MAX     4u
#define MQTT_RESET_RECENT_CAP     8u
#define MQTT_SEEN_INIT_CAP        128u
#define MQTT_VER_MISMATCH_LOG_MS  60000ULL

typedef struct {
    bool                  in_use;
    bool                  ch_registered;
    char                  ctrl_id[OPSLET_SEC_MAX_CTRL_ID_LEN + 1u];
    transport_channel_t   ch;
    opslet_sec_session_t  sec;
    uint64_t              created_ms;
    uint64_t              last_active_ms;
    uint64_t              last_reset_ms;
} mqtt_session_slot_t;

typedef struct {
    char     ctrl_id[OPSLET_SEC_MAX_CTRL_ID_LEN + 1u];
    uint64_t ts_ms;
} mqtt_reset_recent_t;

typedef struct {
    uint64_t win_start_ms;
    uint32_t win_count;
} mqtt_reset_bucket_t;

typedef struct {
    struct mg_mgr         *mgr;
    const opslet_config_t *cfg;
    struct mg_connection  *conn;
    opslet_dns_req_t      *dns_req;
    bool                   connected;
    bool                   sub_ready;
    uint16_t               sub_ctrl_pid;
    uint16_t               sub_stream_pid;
    bool                   sub_ctrl_acked;
    bool                   sub_stream_acked;
    bool                   draining;
    bool                   shutting_down;
    uint16_t               last_ctrl_pub_pid;
    uint16_t               reload_pub_pid;
    bool                   reload_pub_acked;
    uint64_t               connect_start_ms;
    uint64_t               sub_start_ms;

    char                   client_id[264];
    char                   topic_status[MQTT_TOPIC_BUF_SIZE];
    char                   topic_sub_ctrl[MQTT_TOPIC_BUF_SIZE];
    char                   topic_sub_stream[MQTT_TOPIC_BUF_SIZE];
    char                   topic_prefix_c[MQTT_TOPIC_BUF_SIZE];
    size_t                 topic_prefix_c_len;

    uint8_t               *tx_buf;
    size_t                 tx_cap;
    uint8_t               *sec_buf;
    size_t                 sec_cap;
    struct mg_iobuf        ws_rx;

    uint64_t               last_rx_ms;
    uint64_t               last_tx_ms;
    uint64_t               ping_sent_ms;
    bool                   ping_pending;
    uint64_t               backoff_ms;
    uint64_t               next_reconnect_ms;
    uint32_t               rng_state;

    mqtt_reset_bucket_t    reset_slot_bucket;
    mqtt_reset_bucket_t    reset_unknown_bucket;
    mqtt_reset_recent_t    reset_recent[MQTT_RESET_RECENT_CAP];
    uint8_t                reset_recent_next;

    uint8_t                seen_init_nonces[MQTT_SEEN_INIT_CAP][OPSLET_SEC_NONCE_SIZE];
    uint16_t               seen_init_count;
    uint16_t               seen_init_next;
    uint64_t               last_ver_mismatch_log_ms;
    uint32_t               ver_mismatch_suppressed;

    mqtt_session_slot_t    slots[MQTT_MAX_SESSIONS];
} mqtt_client_state_t;

static mqtt_client_state_t g_mq;

static int mqtt_send_ctrl(transport_channel_t *ch, const char *json_str, size_t len);
static int mqtt_send_frame(transport_channel_t *ch, const opslet_frame_hdr_t *hdr,
                           const void *payload);
static bool mqtt_can_write(transport_channel_t *ch);

static void mqtt_schedule_backoff(uint64_t now_ms) {
    transport_schedule_backoff(now_ms, MQTT_BACKOFF_MIN_MS, MQTT_BACKOFF_MAX_MS,
                               &g_mq.backoff_ms, &g_mq.next_reconnect_ms, &g_mq.rng_state);
}

static bool mqtt_ensure_sec_buf(size_t need) {
    if (need <= g_mq.sec_cap) {
        return true;
    }
    {
        uint8_t *nb = (uint8_t *) realloc(g_mq.sec_buf, need);
        if (nb == NULL) {
            return false;
        }
        g_mq.sec_buf = nb;
        g_mq.sec_cap = need;
    }
    return true;
}

static bool mqtt_seen_init_has(const uint8_t nonce[OPSLET_SEC_NONCE_SIZE]) {
    size_t i;
    size_t n = g_mq.seen_init_count;
    if (n > MQTT_SEEN_INIT_CAP) {
        n = MQTT_SEEN_INIT_CAP;
    }
    for (i = 0u; i < n; i++) {
        if (opslet_sec_ct_equal(g_mq.seen_init_nonces[i], nonce, OPSLET_SEC_NONCE_SIZE)) {
            return true;
        }
    }
    return false;
}

static void mqtt_seen_init_record(const uint8_t nonce[OPSLET_SEC_NONCE_SIZE]) {
    size_t idx = g_mq.seen_init_next % MQTT_SEEN_INIT_CAP;
    memcpy(g_mq.seen_init_nonces[idx], nonce, OPSLET_SEC_NONCE_SIZE);
    g_mq.seen_init_next = (uint16_t) ((idx + 1u) % MQTT_SEEN_INIT_CAP);
    if (g_mq.seen_init_count < MQTT_SEEN_INIT_CAP) {
        g_mq.seen_init_count++;
    }
}

/* =========================================================================
 * Topic / AAD / channel_id formatting and inbound topic parsing
 * ========================================================================= */

static bool mqtt_format_topic(char *buf, size_t cap, const char *ctrl_id,
                              bool is_stream, bool is_up) {
    const char *suffix;
    int n;
    if (buf == NULL || cap == 0u || ctrl_id == NULL || ctrl_id[0] == '\0') {
        return false;
    }
    suffix = is_stream ? (is_up ? "stream/up" : "stream/down")
                       : (is_up ? "ctrl/up" : "ctrl/down");
    n = opslet_snprintf(buf, cap, "%s%s/%s", g_mq.topic_prefix_c, ctrl_id, suffix);
    return n > 0 && (size_t) n < cap;
}

static bool mqtt_format_aad(char *buf, size_t cap, bool is_a2c, const char *topic) {
    int n;
    if (buf == NULL || cap == 0u || topic == NULL) {
        return false;
    }
    n = opslet_snprintf(buf, cap, "mqtt:%s:%s", is_a2c ? "a2c" : "c2a", topic);
    return n > 0 && (size_t) n < cap;
}

static bool mqtt_format_channel_id(char *buf, size_t cap, const char *ctrl_id) {
    int n;
    if (buf == NULL || cap == 0u || ctrl_id == NULL || ctrl_id[0] == '\0') {
        return false;
    }
    n = opslet_snprintf(buf, cap, "mqtt:%s%s", g_mq.topic_prefix_c, ctrl_id);
    return n > 0 && (size_t) n < cap;
}

/* Parse "{prefix}/{node_id}/c/{ctrl_id}/{ctrl,stream}/down" relative to the
 * configured topic_prefix_c so prefixes containing '/' remain supported. */
static bool mqtt_parse_down_topic(const char *topic, size_t topic_len,
                                  char *ctrl_out, size_t ctrl_cap, bool *out_is_stream) {
    const char *rest;
    const char *slash;
    size_t remain;
    size_t ctrl_len;
    size_t suffix_len;

    if (topic == NULL || ctrl_out == NULL || ctrl_cap < 2u || out_is_stream == NULL) {
        return false;
    }
    if (topic_len <= g_mq.topic_prefix_c_len ||
        memcmp(topic, g_mq.topic_prefix_c, g_mq.topic_prefix_c_len) != 0) {
        return false;
    }
    rest = topic + g_mq.topic_prefix_c_len;
    remain = topic_len - g_mq.topic_prefix_c_len;
    slash = (const char *) memchr(rest, '/', remain);
    if (slash == NULL) {
        return false;
    }
    ctrl_len = (size_t) (slash - rest);
    if (ctrl_len == 0u || ctrl_len >= ctrl_cap ||
        !opslet_sec_valid_ctrl_id(rest, ctrl_len)) {
        return false;
    }
    memcpy(ctrl_out, rest, ctrl_len);
    ctrl_out[ctrl_len] = '\0';

    rest = slash + 1;
    suffix_len = remain - ctrl_len - 1u;
    if (suffix_len == 9u && memcmp(rest, "ctrl/down", 9u) == 0) {
        *out_is_stream = false;
        return true;
    }
    if (suffix_len == 11u && memcmp(rest, "stream/down", 11u) == 0) {
        *out_is_stream = true;
        return true;
    }
    return false;
}

/* =========================================================================
 * Session slot lifecycle
 * ========================================================================= */

static void mqtt_slot_setup_channel(mqtt_session_slot_t *slot, const char *ctrl_id) {
    memset(&slot->ch, 0, sizeof(slot->ch));
    slot->ch.kind = TRANSPORT_CH_MQTT;
    slot->ch.can_stream = true;
    slot->ch.default_stream = true;
    slot->ch.use_http_xfer = false;
    slot->ch.impl = slot;
    slot->ch.send_ctrl = mqtt_send_ctrl;
    slot->ch.send_frame = mqtt_send_frame;
    slot->ch.can_write = mqtt_can_write;
    opslet_snprintf(slot->ctrl_id, sizeof(slot->ctrl_id), "%s", ctrl_id);
}

static void mqtt_slot_release(mqtt_session_slot_t *slot, bool notify_close) {
    if (slot == NULL) {
        return;
    }
    if (slot->ch.id != 0u) {
        transport_mgr_unregister_channel(slot->ch.id, notify_close);
    }
    opslet_sec_wipe(slot, sizeof(*slot));
    opslet_sec_session_init_ex(&slot->sec, true, g_mq.cfg != NULL && g_mq.cfg->encrypt);
}

static mqtt_session_slot_t *mqtt_find_slot(const char *ctrl_id) {
    size_t i;
    if (ctrl_id == NULL || ctrl_id[0] == '\0') {
        return NULL;
    }
    for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
        if (g_mq.slots[i].in_use && strcmp(g_mq.slots[i].ctrl_id, ctrl_id) == 0) {
            return &g_mq.slots[i];
        }
    }
    return NULL;
}

static bool mqtt_slot_has_active_work(const mqtt_session_slot_t *slot) {
    bool active = false;
    if (slot == NULL || !slot->ch_registered || slot->ch.id == 0u) {
        return false;
    }
#if OPSLET_ENABLE_EXEC
    if (exec_mgr_channel_has_active(slot->ch.id)) {
        active = true;
    }
#endif
#if OPSLET_ENABLE_FILE_XFER
    if (file_xfer_channel_has_active(slot->ch.id)) {
        active = true;
    }
#endif
    return active;
}

static mqtt_session_slot_t *mqtt_select_auth_slot(uint64_t now_ms) {
    size_t i;
    mqtt_session_slot_t *best = NULL;

    /* Priority 1: free slot */
    for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
        if (!g_mq.slots[i].in_use) {
            return &g_mq.slots[i];
        }
    }

    /* Priority 2: expired pending slot (not yet promoted, >= 15s old) */
    for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
        mqtt_session_slot_t *s = &g_mq.slots[i];
        if (!s->sec.active.active && now_ms >= s->created_ms &&
            (now_ms - s->created_ms) >= MQTT_PENDING_SLOT_TTL_MS) {
            if (best == NULL || s->created_ms < best->created_ms) {
                best = s;
            }
        }
    }
    if (best != NULL) {
        return best;
    }

    /* Priority 3: oldest pending slot past minimum hold */
    best = NULL;
    for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
        mqtt_session_slot_t *s = &g_mq.slots[i];
        if (!s->sec.active.active && now_ms >= s->created_ms &&
            (now_ms - s->created_ms) >= MQTT_PENDING_MIN_HOLD_MS) {
            if (best == NULL || s->created_ms < best->created_ms) {
                best = s;
            }
        }
    }
    if (best != NULL) {
        return best;
    }

    /* Priority 4: authenticated slot with no active work, idle past protect window */
    best = NULL;
    for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
        mqtt_session_slot_t *s = &g_mq.slots[i];
        if (s->sec.active.active && !mqtt_slot_has_active_work(s) &&
            now_ms >= s->last_active_ms &&
            (now_ms - s->last_active_ms) >= MQTT_ACTIVE_PROTECT_MS) {
            if (best == NULL || s->last_active_ms < best->last_active_ms) {
                best = s;
            }
        }
    }
    return best;
}

/* =========================================================================
 * Publish & AUTH_RESET helpers
 * ========================================================================= */

static bool mqtt_publish_raw(const char *topic, const uint8_t *data, size_t len,
                             uint8_t qos, bool retain) {
    struct mg_mqtt_opts pub;
    if (g_mq.conn == NULL || !g_mq.connected || g_mq.conn->is_closing) {
        return false;
    }
    memset(&pub, 0, sizeof(pub));
    pub.topic = mg_str(topic);
    pub.message = mg_str_n((const char *) data, len);
    pub.qos = qos;
    pub.retain = retain;
    if (opslet_mqtt_pub(g_mq.conn, &pub, NULL) != 0) {
        return false;
    }
    g_mq.last_tx_ms = pal_time_ms();
    return true;
}

static bool mqtt_build_status_payload(const char *json, size_t json_len,
                                      uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (g_mq.cfg == NULL || json == NULL || out_buf == NULL || out_len == NULL) {
        return false;
    }
    if (!g_mq.cfg->encrypt) {
        if (json_len > out_cap) {
            return false;
        }
        memcpy(out_buf, json, json_len);
        *out_len = json_len;
        return true;
    }
    return opslet_sec_mqtt_status_seal(
               g_mq.cfg->token, strlen(g_mq.cfg->token),
               g_mq.topic_status, strlen(g_mq.topic_status),
               (const uint8_t *) json, json_len,
               out_buf, out_cap, out_len) == 0;
}

static void mqtt_publish_status_online(void) {
    char online_msg[256];
    uint8_t pkt[384];
    size_t pkt_len = 0u;
    int n;
    if (g_mq.cfg == NULL || g_mq.conn == NULL || !g_mq.connected ||
        g_mq.conn->is_closing) {
        return;
    }
    n = opslet_snprintf(online_msg, sizeof(online_msg),
                 "{\"node_id\":\"%s\",\"online\":true,\"ts\":%llu}",
                 g_mq.cfg->node_id, (unsigned long long) pal_wall_time_ms());
    if (n <= 0 || (size_t) n >= sizeof(online_msg) ||
        !mqtt_build_status_payload(online_msg, (size_t) n, pkt, sizeof(pkt), &pkt_len)) {
        OPSLET_LOGE("mqtt", "failed to seal online status payload (fail-closed)");
        g_mq.conn->is_closing = 1;
        return;
    }
    (void) mqtt_publish_raw(g_mq.topic_status, pkt, pkt_len, 1u, true);
    OPSLET_LOGI("mqtt", "status online published node_id=%s client_id=%s",
                g_mq.cfg->node_id, g_mq.client_id);
}

static void mqtt_maybe_send_auth_reset(mqtt_session_slot_t *slot, const char *ctrl_id,
                                       uint64_t unknown_sid, uint64_t now_ms) {
    char topic[MQTT_TOPIC_BUF_SIZE];
    char aad[MQTT_AAD_BUF_SIZE];
    uint8_t pkt[OPSLET_SEC_RESET_PKT_SIZE];
    size_t pkt_len = 0u;
    uint64_t min_gap = MQTT_RESET_MIN_GAP_MS;
    mqtt_reset_bucket_t *bucket;
    size_t i;

    if (g_mq.cfg == NULL || g_mq.conn == NULL || !g_mq.connected || !g_mq.sub_ready ||
        g_mq.shutting_down || g_mq.conn->is_closing ||
        g_mq.conn->send.len >= MQTT_SEND_HIGH_WATER ||
        ctrl_id == NULL || ctrl_id[0] == '\0' || unknown_sid == 0u) {
        return;
    }

    if (slot != NULL) {
        if (slot->last_reset_ms != 0u && now_ms >= slot->last_reset_ms &&
            (now_ms - slot->last_reset_ms) < min_gap) {
            return;
        }
    } else {
        for (i = 0; i < MQTT_RESET_RECENT_CAP; i++) {
            if (g_mq.reset_recent[i].ctrl_id[0] != '\0' &&
                strcmp(g_mq.reset_recent[i].ctrl_id, ctrl_id) == 0 &&
                now_ms >= g_mq.reset_recent[i].ts_ms &&
                (now_ms - g_mq.reset_recent[i].ts_ms) < min_gap) {
                return;
            }
        }
    }

    /* Isolate budgets so unauthenticated traffic for unknown ctrl_ids cannot
     * starve AUTH_RESET recovery or rekey notices for authenticated slots. */
    bucket = (slot != NULL) ? &g_mq.reset_slot_bucket : &g_mq.reset_unknown_bucket;
    if (bucket->win_start_ms == 0u ||
        (now_ms >= bucket->win_start_ms &&
         (now_ms - bucket->win_start_ms) >= MQTT_RESET_GLOBAL_WINDOW_MS)) {
        bucket->win_start_ms = now_ms;
        bucket->win_count = 0u;
    }
    if (bucket->win_count >= MQTT_RESET_GLOBAL_MAX) {
        return;
    }

    if (!mqtt_format_topic(topic, sizeof(topic), ctrl_id, false, true) ||
        !mqtt_format_aad(aad, sizeof(aad), true, topic)) {
        return;
    }
    if (opslet_sec_build_reset_ex(g_mq.cfg->token, strlen(g_mq.cfg->token),
                                  aad, strlen(aad), unknown_sid, g_mq.cfg->encrypt,
                                  pkt, sizeof(pkt), &pkt_len) != 0) {
        return;
    }
    if (!mqtt_publish_raw(topic, pkt, pkt_len, 1u, false)) {
        return;
    }
    OPSLET_LOGW("mqtt", "AUTH_RESET sent ctrl_id=%s", ctrl_id);
    bucket->win_count++;
    if (slot != NULL) {
        slot->last_reset_ms = now_ms;
    } else {
        for (i = 0; i < MQTT_RESET_RECENT_CAP; i++) {
            if (strcmp(g_mq.reset_recent[i].ctrl_id, ctrl_id) == 0) {
                g_mq.reset_recent[i].ts_ms = now_ms;
                return;
            }
        }
        i = g_mq.reset_recent_next % MQTT_RESET_RECENT_CAP;
        g_mq.reset_recent_next = (uint8_t) ((i + 1u) % MQTT_RESET_RECENT_CAP);
        opslet_snprintf(g_mq.reset_recent[i].ctrl_id,
                 sizeof(g_mq.reset_recent[i].ctrl_id), "%s", ctrl_id);
        g_mq.reset_recent[i].ts_ms = now_ms;
    }
}

/* =========================================================================
 * Transport send callbacks
 * ========================================================================= */

static int mqtt_send_ctrl(transport_channel_t *ch, const char *json_str, size_t len) {
    mqtt_session_slot_t *slot = (ch != NULL) ? (mqtt_session_slot_t *) ch->impl : NULL;
    char topic[MQTT_TOPIC_BUF_SIZE];
    char aad[MQTT_AAD_BUF_SIZE];
    struct mg_mqtt_opts pub;
    size_t need;
    size_t out_len = 0u;
    bool need_rekey = false;

    g_mq.last_ctrl_pub_pid = 0u;
    if (slot == NULL || !slot->in_use || !g_mq.connected || g_mq.conn == NULL ||
        g_mq.conn->is_closing || json_str == NULL) {
        return -1;
    }
    if (g_mq.conn->send.len >= MQTT_CTRL_SEND_MAX ||
        len > MQTT_CTRL_SEND_MAX - g_mq.conn->send.len) {
        return -1;
    }
    if (!mqtt_format_topic(topic, sizeof(topic), slot->ctrl_id, false, true) ||
        !mqtt_format_aad(aad, sizeof(aad), true, topic)) {
        return -1;
    }
    memset(&pub, 0, sizeof(pub));
    pub.topic = mg_str(topic);
    pub.qos = 1;
    pub.retain = false;

    if (!slot->sec.active.active || len > SIZE_MAX - OPSLET_SEC_OVERHEAD) {
        return -1;
    }
    need = len + OPSLET_SEC_OVERHEAD;
    if (need > MQTT_CTRL_SEND_MAX - g_mq.conn->send.len) {
        return -1;
    }
    if (!mqtt_ensure_sec_buf(need)) {
        return -1;
    }
    if (opslet_sec_session_wrap_data(&slot->sec, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                     aad, strlen(aad),
                                     (const uint8_t *) json_str, len,
                                     g_mq.sec_buf, g_mq.sec_cap, &out_len, &need_rekey) != 0) {
        return -1;
    }
    pub.message = mg_str_n((const char *) g_mq.sec_buf, out_len);
    if (opslet_mqtt_pub(g_mq.conn, &pub, &g_mq.last_ctrl_pub_pid) != 0) {
        return -1;
    }
    slot->last_active_ms = pal_time_ms();
    g_mq.last_tx_ms = slot->last_active_ms;
    if (need_rekey) {
        mqtt_maybe_send_auth_reset(slot, slot->ctrl_id,
                                   slot->sec.active.sid, slot->last_active_ms);
    }
    return 0;
}

static int mqtt_send_frame(transport_channel_t *ch, const opslet_frame_hdr_t *hdr,
                           const void *payload) {
    mqtt_session_slot_t *slot = (ch != NULL) ? (mqtt_session_slot_t *) ch->impl : NULL;
    char topic[MQTT_TOPIC_BUF_SIZE];
    char aad[MQTT_AAD_BUF_SIZE];
    size_t need;
    size_t written = 0u;
    size_t out_len = 0u;
    bool need_rekey = false;
    struct mg_mqtt_opts pub;

    if (slot == NULL || !slot->in_use || !g_mq.connected || g_mq.conn == NULL ||
        g_mq.conn->is_closing || hdr == NULL) {
        return -1;
    }
    if (hdr->len > OPSLET_MAX_FRAME_PAYLOAD) {
        return -1;
    }
    need = OPSLET_FRAME_HDR_SIZE + (size_t) hdr->len;
    if (g_mq.conn->send.len >= MQTT_CTRL_SEND_MAX ||
        need > MQTT_CTRL_SEND_MAX - g_mq.conn->send.len) {
        return -1;
    }
    if (need > g_mq.tx_cap) {
        uint8_t *nb = (uint8_t *) realloc(g_mq.tx_buf, need);
        if (nb == NULL) {
            return -1;
        }
        g_mq.tx_buf = nb;
        g_mq.tx_cap = need;
    }
    if (opslet_frame_encode(hdr, payload, g_mq.tx_buf, g_mq.tx_cap, &written) != OPSLET_OK) {
        return -1;
    }
    if (!mqtt_format_topic(topic, sizeof(topic), slot->ctrl_id, true, true) ||
        !mqtt_format_aad(aad, sizeof(aad), true, topic)) {
        return -1;
    }

    memset(&pub, 0, sizeof(pub));
    pub.topic = mg_str(topic);
    pub.qos = (hdr->kind == (uint8_t) OPSLET_KIND_FILE_CHUNK ||
               hdr->kind == (uint8_t) OPSLET_KIND_FILE_ACK)
                  ? 1u
                  : 0u;
    pub.retain = false;

    if (!slot->sec.active.active || written > SIZE_MAX - OPSLET_SEC_OVERHEAD) {
        return -1;
    }
    if (written + OPSLET_SEC_OVERHEAD > MQTT_CTRL_SEND_MAX - g_mq.conn->send.len) {
        return -1;
    }
    if (!mqtt_ensure_sec_buf(written + OPSLET_SEC_OVERHEAD)) {
        return -1;
    }
    if (opslet_sec_session_wrap_data(&slot->sec, (uint8_t) OPSLET_SEC_REC_DATA_FRAME,
                                     aad, strlen(aad),
                                     g_mq.tx_buf, written,
                                     g_mq.sec_buf, g_mq.sec_cap, &out_len, &need_rekey) != 0) {
        return -1;
    }
    pub.message = mg_str_n((const char *) g_mq.sec_buf, out_len);
    if (opslet_mqtt_pub(g_mq.conn, &pub, NULL) != 0) {
        return -1;
    }
    slot->last_active_ms = pal_time_ms();
    g_mq.last_tx_ms = slot->last_active_ms;
    if (need_rekey) {
        mqtt_maybe_send_auth_reset(slot, slot->ctrl_id,
                                   slot->sec.active.sid, slot->last_active_ms);
    }
    return 0;
}

static bool mqtt_can_write(transport_channel_t *ch) {
    (void) ch;
    if (!g_mq.connected || g_mq.conn == NULL || g_mq.conn->is_closing) {
        return false;
    }
    return g_mq.conn->send.len < MQTT_SEND_HIGH_WATER;
}

/* =========================================================================
 * Inbound message handling
 * ========================================================================= */

static void mqtt_handle_suback(struct mg_connection *c,
                               const struct mg_mqtt_message *mm) {
    const uint8_t *buf;
    size_t len;
    size_t off;
    size_t hdr_len;
    uint64_t rem_len = 0u;
    uint64_t mult = 1u;
    size_t i;
    bool got_len = false;
    bool ok = true;

    if (c == NULL || c->is_closing) {
        return;
    }
    if (mm == NULL || mm->dgram.buf == NULL) {
        c->is_closing = 1;
        return;
    }
    buf = (const uint8_t *) mm->dgram.buf;
    len = mm->dgram.len;
    if (len < 2u) {
        c->is_closing = 1;
        return;
    }
    off = 1u;
    for (i = 0u; i < 4u && off < len; i++) {
        uint8_t b = buf[off++];
        rem_len += (uint64_t) (b & 0x7fu) * mult;
        mult *= 128u;
        if ((b & 0x80u) == 0u) {
            got_len = true;
            break;
        }
    }
    if (!got_len) {
        c->is_closing = 1;
        return;
    }
    hdr_len = off;
    if (rem_len < 3u || (uint64_t) hdr_len + rem_len != (uint64_t) len) {
        c->is_closing = 1;
        return;
    }
    /* Skip 2-byte Packet ID, then validate every granted QoS byte. */
    off = hdr_len + 2u;
    if (off >= len) {
        c->is_closing = 1;
        return;
    }
    for (i = off; i < len; i++) {
        if (buf[i] == 0x80u || buf[i] > 0x02u) {
            ok = false;
            break;
        }
    }
    if (!ok) {
        OPSLET_LOGE("mqtt", "SUBACK rejected subscription packet_id=%u", (unsigned) mm->id);
        c->is_closing = 1;
        return;
    }

    if (g_mq.sub_ctrl_pid != 0u && mm->id == g_mq.sub_ctrl_pid) {
        g_mq.sub_ctrl_acked = true;
    } else if (g_mq.sub_stream_pid != 0u && mm->id == g_mq.sub_stream_pid) {
        g_mq.sub_stream_acked = true;
    }
    if (g_mq.sub_ctrl_acked && g_mq.sub_stream_acked && !g_mq.sub_ready) {
        g_mq.sub_ready = true;
        g_mq.backoff_ms = MQTT_BACKOFF_MIN_MS;
        mqtt_publish_status_online();
    }
}

static void mqtt_handle_auth_msg(const struct mg_mqtt_message *mm,
                                 const char *ctrl_id, bool is_stream,
                                 uint64_t now_ms) {
    const opslet_config_t *cfg = g_mq.cfg;
    const uint8_t *data;
    size_t data_len;
    opslet_sec_rec_hdr_t hdr;
    const uint8_t *rec_payload = NULL;
    size_t rec_payload_len = 0u;
    char rx_topic[MQTT_TOPIC_BUF_SIZE];
    char tx_topic[MQTT_TOPIC_BUF_SIZE];
    char rx_aad[MQTT_AAD_BUF_SIZE];
    char tx_aad[MQTT_AAD_BUF_SIZE];
    char channel_id[MQTT_CHID_BUF_SIZE];
    mqtt_session_slot_t *slot;

    if (cfg == NULL || mm == NULL) {
        return;
    }
    data = (const uint8_t *) mm->data.buf;
    data_len = mm->data.len;
    if (data == NULL || data_len < OPSLET_SEC_OVERHEAD) {
        return;
    }
    if (!opslet_sec_rec_peek(data, data_len, &hdr, &rec_payload, &rec_payload_len)) {
        return;
    }
    {
        uint8_t expected_ver_alg = cfg->encrypt ? OPSLET_SEC_VER_ALG_AEAD : OPSLET_SEC_VER_ALG;
        if (hdr.ver_alg != expected_ver_alg) {
            if (g_mq.last_ver_mismatch_log_ms == 0u ||
                (now_ms >= g_mq.last_ver_mismatch_log_ms &&
                 (now_ms - g_mq.last_ver_mismatch_log_ms) >= MQTT_VER_MISMATCH_LOG_MS)) {
                OPSLET_LOGW("mqtt",
                            "protocol mode mismatch ctrl_id=%s got=0x%02x expected=0x%02x suppressed=%u",
                            ctrl_id, (unsigned) hdr.ver_alg, (unsigned) expected_ver_alg,
                            (unsigned) g_mq.ver_mismatch_suppressed);
                g_mq.last_ver_mismatch_log_ms = now_ms;
                g_mq.ver_mismatch_suppressed = 0u;
            } else if (g_mq.ver_mismatch_suppressed < UINT32_MAX) {
                g_mq.ver_mismatch_suppressed++;
            }
            return;
        }
    }

    if (!is_stream && hdr.flags == (uint8_t) OPSLET_SEC_REC_AUTH_INIT) {
        uint8_t resp[OPSLET_SEC_OVERHEAD + OPSLET_SEC_NONCE_SIZE * 2u];
        size_t resp_len = 0u;

        if (rec_payload == NULL || rec_payload_len < OPSLET_SEC_NONCE_SIZE + 1u) {
            return;
        }
        if (g_mq.conn == NULL || !g_mq.connected || g_mq.conn->is_closing ||
            g_mq.conn->send.len >= MQTT_CTRL_SEND_MAX ||
            sizeof(resp) > MQTT_CTRL_SEND_MAX - g_mq.conn->send.len) {
            return;
        }
        if (mqtt_seen_init_has(rec_payload)) {
            return;
        }

        if (!mqtt_format_topic(rx_topic, sizeof(rx_topic), ctrl_id, false, false) ||
            !mqtt_format_topic(tx_topic, sizeof(tx_topic), ctrl_id, false, true) ||
            !mqtt_format_aad(rx_aad, sizeof(rx_aad), false, rx_topic) ||
            !mqtt_format_aad(tx_aad, sizeof(tx_aad), true, tx_topic) ||
            !mqtt_format_channel_id(channel_id, sizeof(channel_id), ctrl_id)) {
            return;
        }

        slot = mqtt_find_slot(ctrl_id);
        if (slot != NULL) {
            if (opslet_sec_session_handle_init(&slot->sec,
                                               cfg->token, strlen(cfg->token),
                                               rx_aad, strlen(rx_aad),
                                               tx_aad, strlen(tx_aad),
                                               channel_id, strlen(channel_id),
                                               cfg->node_id, false, now_ms,
                                               data, data_len,
                                               NULL, 0u,
                                               resp, sizeof(resp), &resp_len) == 0) {
                mqtt_seen_init_record(rec_payload);
                if (!slot->sec.active.active) {
                    slot->created_ms = now_ms;
                    slot->last_active_ms = now_ms;
                }
                if (resp_len <= MQTT_CTRL_SEND_MAX - g_mq.conn->send.len) {
                    (void) mqtt_publish_raw(tx_topic, resp, resp_len, 1u, false);
                }
                opslet_sec_wipe(resp, sizeof(resp));
            }
            return;
        }

        {
            opslet_sec_session_t tmp_sec;
            opslet_sec_session_init_ex(&tmp_sec, true, cfg->encrypt);
            if (opslet_sec_session_handle_init(&tmp_sec,
                                               cfg->token, strlen(cfg->token),
                                               rx_aad, strlen(rx_aad),
                                               tx_aad, strlen(tx_aad),
                                               channel_id, strlen(channel_id),
                                               cfg->node_id, false, now_ms,
                                               data, data_len,
                                               NULL, 0u,
                                               resp, sizeof(resp), &resp_len) != 0) {
                opslet_sec_wipe(&tmp_sec, sizeof(tmp_sec));
                return;
            }
            slot = mqtt_select_auth_slot(now_ms);
            if (slot == NULL) {
                opslet_sec_wipe(&tmp_sec, sizeof(tmp_sec));
                opslet_sec_wipe(resp, sizeof(resp));
                return;
            }
            if (slot->in_use) {
                OPSLET_LOGW("mqtt", "session slot evicted ctrl_id=%s", slot->ctrl_id);
                mqtt_slot_release(slot, true);
            }
            opslet_sec_wipe(slot, sizeof(*slot));
            slot->sec = tmp_sec;
            opslet_sec_wipe(&tmp_sec, sizeof(tmp_sec));
            slot->in_use = true;
            slot->ch_registered = false;
            slot->created_ms = now_ms;
            slot->last_active_ms = now_ms;
            slot->last_reset_ms = 0u;
            mqtt_slot_setup_channel(slot, ctrl_id);
            OPSLET_LOGI("mqtt", "session authenticated ctrl_id=%s", ctrl_id);
            mqtt_seen_init_record(rec_payload);
            if (resp_len <= MQTT_CTRL_SEND_MAX - g_mq.conn->send.len) {
                (void) mqtt_publish_raw(tx_topic, resp, resp_len, 1u, false);
            }
            opslet_sec_wipe(resp, sizeof(resp));
        }
        return;
    }

    if ((!is_stream && hdr.flags == (uint8_t) OPSLET_SEC_REC_DATA_CTRL) ||
        (is_stream && hdr.flags == (uint8_t) OPSLET_SEC_REC_DATA_FRAME)) {
        uint8_t rec_type = 0u;
        const uint8_t *payload = NULL;
        size_t payload_len = 0u;
        opslet_sec_unwrap_rc_t urc;

        if (!mqtt_format_topic(rx_topic, sizeof(rx_topic), ctrl_id, is_stream, false) ||
            !mqtt_format_aad(rx_aad, sizeof(rx_aad), false, rx_topic)) {
            return;
        }
        slot = mqtt_find_slot(ctrl_id);
        if (slot == NULL) {
            if (hdr.sid != 0u && hdr.seq != 0u) {
                mqtt_maybe_send_auth_reset(NULL, ctrl_id, hdr.sid, now_ms);
            }
            return;
        }
        {
            uint8_t stack_pt[2048];
            uint8_t *pt_buf = NULL;
            size_t pt_cap = 0u;
            if (slot->sec.encrypt && data_len > OPSLET_SEC_OVERHEAD) {
                size_t need = data_len - OPSLET_SEC_OVERHEAD;
                if (need <= sizeof(stack_pt)) {
                    pt_buf = stack_pt;
                    pt_cap = sizeof(stack_pt);
                } else {
                    pt_buf = (uint8_t *) malloc(need);
                    if (pt_buf == NULL) {
                        return;
                    }
                    pt_cap = need;
                }
            }
            urc = opslet_sec_session_unwrap_data_ex(&slot->sec,
                                                    rx_aad, strlen(rx_aad),
                                                    now_ms, data, data_len,
                                                    &rec_type, pt_buf, pt_cap,
                                                    &payload, &payload_len,
                                                    NULL);
            if (urc == OPSLET_SEC_UNWRAP_UNKNOWN_SID) {
                if (pt_buf != NULL && pt_buf != stack_pt) free(pt_buf);
                mqtt_maybe_send_auth_reset(slot, ctrl_id, hdr.sid, now_ms);
                return;
            }
            if (urc != OPSLET_SEC_UNWRAP_OK) {
                if (pt_buf != NULL && pt_buf != stack_pt) free(pt_buf);
                return;
            }
            if ((!is_stream && rec_type != (uint8_t) OPSLET_SEC_REC_DATA_CTRL) ||
                (is_stream && rec_type != (uint8_t) OPSLET_SEC_REC_DATA_FRAME)) {
                if (pt_buf != NULL && pt_buf != stack_pt) free(pt_buf);
                return;
            }
            if (!slot->ch_registered) {
                if (transport_mgr_register_channel(&slot->ch) == 0u) {
                    if (pt_buf != NULL && pt_buf != stack_pt) free(pt_buf);
                    mqtt_slot_release(slot, false);
                    return;
                }
                slot->ch_registered = true;
            }
            slot->last_active_ms = now_ms;
            if (!is_stream) {
                dispatcher_handle_ctrl(slot->ch.id, (const char *) payload, payload_len);
            } else {
                dispatcher_handle_frame(slot->ch.id, payload, payload_len);
            }
            if (pt_buf != NULL && pt_buf != stack_pt) {
                free(pt_buf);
            }
        }
    }
}

/* =========================================================================
 * MQTT connection lifecycle
 * ========================================================================= */

static bool mqtt_build_connect_opts(struct mg_mqtt_opts *opts,
                                    uint8_t *lwt_pkt, size_t lwt_cap,
                                    size_t *lwt_pkt_len) {
    char lwt_msg[256];
    int n;

    n = opslet_snprintf(lwt_msg, sizeof(lwt_msg), "{\"node_id\":\"%s\",\"online\":false}",
                 g_mq.cfg->node_id);
    if (n <= 0 || (size_t) n >= sizeof(lwt_msg) ||
        !mqtt_build_status_payload(lwt_msg, (size_t) n, lwt_pkt, lwt_cap, lwt_pkt_len)) {
        OPSLET_LOGE("mqtt", "failed to seal LWT status payload (fail-closed)");
        return false;
    }

    memset(opts, 0, sizeof(*opts));
    opts->client_id = mg_str(g_mq.client_id);
    opts->clean = true;
    opts->version = 4; /* MQTT 3.1.1 */
    opts->keepalive = MQTT_KEEPALIVE_SEC;
    if (g_mq.cfg->mqtt_user[0] != '\0') {
        opts->user = mg_str(g_mq.cfg->mqtt_user);
    }
    if (g_mq.cfg->mqtt_pass[0] != '\0') {
        opts->pass = mg_str(g_mq.cfg->mqtt_pass);
    }
    /* Mongoose 7.16 LWT fields in mg_mqtt_opts */
    opts->topic = mg_str(g_mq.topic_status);
    opts->message = mg_str_n((const char *) lwt_pkt, *lwt_pkt_len);
    opts->qos = 1;
    opts->retain = true;
    return true;
}

static void mqtt_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    if (g_mq.shutting_down) {
        if (ev == MG_EV_CLOSE && c == g_mq.conn) {
            opslet_mqtt_ws_rx_reset(&g_mq.ws_rx);
            g_mq.conn = NULL;
            g_mq.connected = false;
            g_mq.sub_ready = false;
            g_mq.ping_pending = false;
        }
        return;
    }
    if (ev == MG_EV_CONNECT) {
        if (c->is_closing) {
            return;
        }
        if (g_mq.cfg != NULL && mg_url_is_ssl(g_mq.cfg->mqtt_url)) {
            if (transport_tls_init_conn(c, g_mq.cfg->mqtt_url, false) != 0 || c->is_closing) {
                c->is_closing = 1;
                return;
            }
        }
    } else if (ev == MG_EV_WS_OPEN) {
        struct mg_mqtt_opts opts;
        uint8_t lwt_pkt[384];
        size_t lwt_pkt_len = 0u;

        if (c != g_mq.conn || c->is_closing || g_mq.cfg == NULL) {
            return;
        }
        if (!mqtt_build_connect_opts(&opts, lwt_pkt, sizeof(lwt_pkt), &lwt_pkt_len) ||
            opslet_mqtt_login(c, &opts) != 0) {
            c->is_closing = 1;
        }
    } else if (ev == MG_EV_WS_MSG) {
        if (c != g_mq.conn || c->is_closing || c->is_draining) {
            return;
        }
        opslet_mqtt_ws_process_msg(c, &g_mq.ws_rx, (const struct mg_ws_message *) ev_data);
    } else if (ev == MG_EV_WS_CTL) {
        if (c != g_mq.conn || c->is_closing || c->is_draining) {
            return;
        }
        opslet_mqtt_ws_process_ctl(c, (const struct mg_ws_message *) ev_data);
    } else if (ev == MG_EV_MQTT_OPEN) {
        /* Note: mongoose 7.16 passes &mm.ack where mm.ack is uint8_t */
        uint8_t ack = (ev_data != NULL) ? (*(const uint8_t *) ev_data) : 1u;
        uint64_t now_ms = pal_time_ms();
        struct mg_mqtt_opts sub;

        if (c->is_closing) {
            return;
        }
        if (ack != 0u) {
            OPSLET_LOGW("mqtt", "CONNECT rejected rc=%u", (unsigned) ack);
            c->is_closing = 1;
            return;
        }

        g_mq.connected = true;
        g_mq.sub_start_ms = now_ms;
        g_mq.last_rx_ms = now_ms;
        g_mq.last_tx_ms = now_ms;
        g_mq.ping_pending = false;
        g_mq.sub_ready = false;
        g_mq.sub_ctrl_pid = 0u;
        g_mq.sub_stream_pid = 0u;
        g_mq.sub_ctrl_acked = false;
        g_mq.sub_stream_acked = false;

        memset(&sub, 0, sizeof(sub));
        sub.qos = 1;
        sub.topic = mg_str(g_mq.topic_sub_ctrl);
        if (opslet_mqtt_sub(c, &sub, &g_mq.sub_ctrl_pid) != 0) {
            c->is_closing = 1;
            return;
        }

        sub.topic = mg_str(g_mq.topic_sub_stream);
        if (opslet_mqtt_sub(c, &sub, &g_mq.sub_stream_pid) != 0) {
            c->is_closing = 1;
            return;
        }
    } else if (ev == MG_EV_MQTT_MSG) {
        const struct mg_mqtt_message *mm = (const struct mg_mqtt_message *) ev_data;
        uint64_t now_ms = pal_time_ms();
        char ctrl_id[OPSLET_SEC_MAX_CTRL_ID_LEN + 1u];
        bool is_stream = false;

        if (c->is_closing || mm == NULL || !g_mq.sub_ready || g_mq.draining) {
            return;
        }
        g_mq.last_rx_ms = now_ms;
        g_mq.ping_pending = false;
        if (!mqtt_parse_down_topic(mm->topic.buf, mm->topic.len,
                                   ctrl_id, sizeof(ctrl_id), &is_stream)) {
            return;
        }
        mqtt_handle_auth_msg(mm, ctrl_id, is_stream, now_ms);
    } else if (ev == MG_EV_MQTT_CMD) {
        const struct mg_mqtt_message *mm = (const struct mg_mqtt_message *) ev_data;
        if (c->is_closing || mm == NULL) {
            return;
        }
        if (mm->cmd == MQTT_CMD_PINGRESP) {
            g_mq.last_rx_ms = pal_time_ms();
            g_mq.ping_pending = false;
        } else if (mm->cmd == MQTT_CMD_SUBACK) {
            mqtt_handle_suback(c, mm);
        } else if (mm->cmd == MQTT_CMD_PUBACK) {
            g_mq.last_rx_ms = pal_time_ms();
            if (g_mq.last_ctrl_pub_pid != 0u && mm->id == g_mq.last_ctrl_pub_pid) {
                g_mq.last_ctrl_pub_pid = 0u;
            }
            if (g_mq.reload_pub_pid != 0u && mm->id == g_mq.reload_pub_pid) {
                g_mq.reload_pub_acked = true;
            }
        }
    } else if (ev == MG_EV_CLOSE) {
        uint64_t now_ms = pal_time_ms();
        size_t i;
        if (c != g_mq.conn) {
            return;
        }
        opslet_mqtt_ws_rx_reset(&g_mq.ws_rx);
        g_mq.conn = NULL;
        g_mq.connected = false;
        g_mq.sub_ready = false;
        g_mq.sub_start_ms = 0u;
        g_mq.ping_pending = false;
        g_mq.sub_ctrl_pid = 0u;
        g_mq.sub_stream_pid = 0u;
        g_mq.sub_ctrl_acked = false;
        g_mq.sub_stream_acked = false;
        {
            uint32_t released = 0u;
            for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
                if (g_mq.slots[i].in_use) {
                    mqtt_slot_release(&g_mq.slots[i], true);
                    released++;
                }
            }
            mqtt_schedule_backoff(now_ms);
            OPSLET_LOGW("mqtt", "broker disconnected sessions=%u backoff_ms=%llu",
                        (unsigned) released, (unsigned long long) g_mq.backoff_ms);
        }
    }
}

/* Open MQTT 3.1.1 broker session with retained LWT online=false status. */
static void mqtt_open_url(const char *connect_url) {
    struct mg_mqtt_opts opts;
    uint8_t lwt_pkt[384];
    size_t lwt_pkt_len = 0u;
    const struct mg_mqtt_opts *connect_opts = NULL;

    opslet_mqtt_ws_rx_reset(&g_mq.ws_rx);
    if (!opslet_mqtt_url_is_ws(connect_url)) {
        if (!mqtt_build_connect_opts(&opts, lwt_pkt, sizeof(lwt_pkt), &lwt_pkt_len)) {
            mqtt_schedule_backoff(pal_time_ms());
            return;
        }
        connect_opts = &opts;
    }

    g_mq.connect_start_ms = pal_time_ms();
    OPSLET_LOGD("mqtt", "connecting client_id=%s", g_mq.client_id);
    g_mq.conn = opslet_mqtt_connect(g_mq.mgr, connect_url, g_mq.cfg->mqtt_url,
                                    connect_opts, mqtt_ev_handler, NULL);
    if (g_mq.conn == NULL) {
        mqtt_schedule_backoff(pal_time_ms());
        OPSLET_LOGW("mqtt", "connect failed client_id=%s backoff_ms=%llu",
                    g_mq.client_id, (unsigned long long) g_mq.backoff_ms);
    }
}

static void mqtt_connect_now(void) {
    struct mg_str host;

    if (g_mq.mgr == NULL || g_mq.cfg == NULL || g_mq.conn != NULL || g_mq.dns_req != NULL) {
        return;
    }

    host = mg_url_host(g_mq.cfg->mqtt_url);
    if (g_mq.cfg->dns_server[0] != '\0' || opslet_dns_host_is_literal(host.buf, host.len)) {
        mqtt_open_url(g_mq.cfg->mqtt_url);
        return;
    }

    g_mq.dns_req = opslet_dns_start(host.buf, host.len, MQTT_CONNECT_TMO_MS);
    if (g_mq.dns_req == NULL) {
        mqtt_schedule_backoff(pal_time_ms());
    }
}

static int mqtt_client_init(struct mg_mgr *mgr, const opslet_config_t *cfg) {
    const char *pfx = (cfg->mqtt_prefix[0] != '\0') ? cfg->mqtt_prefix : "opslet";
    size_t i;
    int n;

    memset(&g_mq, 0, sizeof(g_mq));
    g_mq.mgr = mgr;
    g_mq.cfg = cfg;
    g_mq.backoff_ms = MQTT_BACKOFF_MIN_MS;
    g_mq.rng_state = (uint32_t) (pal_wall_time_ms() ^ 0xA5A5A5A5u);

    if (opslet_sec_format_mqtt_client_id(pfx, cfg->node_id,
                                         g_mq.client_id, sizeof(g_mq.client_id)) < 0) {
        return -1;
    }
    n = opslet_snprintf(g_mq.topic_prefix_c, sizeof(g_mq.topic_prefix_c),
                 "%s/%s/c/", pfx, cfg->node_id);
    if (n <= 0 || (size_t) n >= sizeof(g_mq.topic_prefix_c)) {
        return -1;
    }
    g_mq.topic_prefix_c_len = (size_t) n;
    n = opslet_snprintf(g_mq.topic_status, sizeof(g_mq.topic_status), "%s/%s/status",
                 pfx, cfg->node_id);
    if (n <= 0 || (size_t) n >= sizeof(g_mq.topic_status)) {
        return -1;
    }
    n = opslet_snprintf(g_mq.topic_sub_ctrl, sizeof(g_mq.topic_sub_ctrl),
                 "%s+/ctrl/down", g_mq.topic_prefix_c);
    if (n <= 0 || (size_t) n >= sizeof(g_mq.topic_sub_ctrl)) {
        return -1;
    }
    n = opslet_snprintf(g_mq.topic_sub_stream, sizeof(g_mq.topic_sub_stream),
                 "%s+/stream/down", g_mq.topic_prefix_c);
    if (n <= 0 || (size_t) n >= sizeof(g_mq.topic_sub_stream)) {
        return -1;
    }

    for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
        opslet_sec_session_init_ex(&g_mq.slots[i].sec, true, cfg->encrypt);
    }

    mqtt_connect_now();
    return 0;
}

static void mqtt_client_tick(uint64_t now_ms) {
    if (g_mq.draining || g_mq.shutting_down) {
        return;
    }
    if (g_mq.connected && g_mq.conn != NULL) {
        size_t i;

        if (!g_mq.sub_ready) {
            if (now_ms >= g_mq.sub_start_ms &&
                (now_ms - g_mq.sub_start_ms) >= MQTT_CONNECT_TMO_MS) {
                g_mq.conn->is_closing = 1;
                return;
            }
        }

        for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
            mqtt_session_slot_t *s = &g_mq.slots[i];
            if (!s->in_use) {
                continue;
            }
            if (mqtt_slot_has_active_work(s)) {
                s->last_active_ms = now_ms;
                continue;
            }
            if (!s->sec.active.active) {
                if (now_ms >= s->created_ms &&
                    (now_ms - s->created_ms) >= MQTT_PENDING_SLOT_TTL_MS) {
                    mqtt_slot_release(s, true);
                }
                continue;
            }
            if (now_ms >= s->last_active_ms &&
                (now_ms - s->last_active_ms) >= MQTT_SESSION_IDLE_TTL_MS) {
                mqtt_slot_release(s, true);
            }
        }

        if (g_mq.ping_pending) {
            if (now_ms >= g_mq.ping_sent_ms &&
                (now_ms - g_mq.ping_sent_ms) >= MQTT_PING_TIMEOUT_MS) {
                g_mq.conn->is_closing = 1;
            }
        } else if ((now_ms >= g_mq.last_rx_ms &&
                    (now_ms - g_mq.last_rx_ms) >= MQTT_PING_INTERVAL_MS) ||
                   (now_ms >= g_mq.last_tx_ms &&
                    (now_ms - g_mq.last_tx_ms) >= MQTT_PING_INTERVAL_MS)) {
            if (opslet_mqtt_ping(g_mq.conn) == 0) {
                g_mq.ping_pending = true;
                g_mq.ping_sent_ms = now_ms;
                g_mq.last_tx_ms = now_ms;
            }
        }
    } else if (g_mq.conn != NULL) {
        if (now_ms >= g_mq.connect_start_ms &&
            (now_ms - g_mq.connect_start_ms) >= MQTT_CONNECT_TMO_MS) {
            g_mq.conn->is_closing = 1;
        }
    } else if (g_mq.dns_req != NULL) {
        char ip[64];
        char err[128];
        opslet_dns_state_t st = opslet_dns_poll(g_mq.dns_req, now_ms,
                                                ip, sizeof(ip), err, sizeof(err));
        if (st == OPSLET_DNS_OK) {
            char resolved_url[640];
            opslet_dns_cancel(g_mq.dns_req);
            g_mq.dns_req = NULL;
            if (opslet_url_replace_host(g_mq.cfg->mqtt_url, ip,
                                        resolved_url, sizeof(resolved_url)) == 0) {
                OPSLET_LOGD("mqtt", "dns resolved ip=%s", ip);
                mqtt_open_url(resolved_url);
            } else {
                mqtt_schedule_backoff(now_ms);
            }
        } else if (st != OPSLET_DNS_PENDING) {
            opslet_dns_cancel(g_mq.dns_req);
            g_mq.dns_req = NULL;
            OPSLET_LOGW("mqtt", "dns resolution failed reason=%s",
                        err[0] != '\0' ? err : "unknown");
            mqtt_schedule_backoff(now_ms);
        }
    } else if (now_ms >= g_mq.next_reconnect_ms) {
        mqtt_connect_now();
    }
}

/* Publish offline status and DISCONNECT cleanly during shutdown; detaches
 * pfn while draining so incoming QoS packets cannot interfere. */
static void mqtt_client_shutdown(void) {
    size_t i;

    g_mq.shutting_down = true;
    if (g_mq.dns_req != NULL) {
        opslet_dns_cancel(g_mq.dns_req);
        g_mq.dns_req = NULL;
    }
    for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
        if (g_mq.slots[i].in_use) {
            mqtt_slot_release(&g_mq.slots[i], true);
        } else {
            opslet_sec_session_reset(&g_mq.slots[i].sec);
        }
    }
    if (g_mq.conn != NULL) {
        if (g_mq.connected && !g_mq.conn->is_closing &&
            g_mq.mgr != NULL && g_mq.cfg != NULL) {
            struct mg_mqtt_opts pub;
            char offline_msg[256];
            uint8_t offline_pkt[384];
            size_t offline_pkt_len = 0u;
            int n;
            uint64_t deadline = pal_time_ms() + MQTT_SHUTDOWN_DRAIN_MS;

            bool offline_pub_ok = false;

            n = opslet_snprintf(offline_msg, sizeof(offline_msg),
                         "{\"node_id\":\"%s\",\"online\":false}", g_mq.cfg->node_id);
            if (n > 0 && (size_t) n < sizeof(offline_msg) &&
                mqtt_build_status_payload(offline_msg, (size_t) n,
                                          offline_pkt, sizeof(offline_pkt), &offline_pkt_len)) {
                memset(&pub, 0, sizeof(pub));
                pub.topic = mg_str(g_mq.topic_status);
                pub.message = mg_str_n((const char *) offline_pkt, offline_pkt_len);
                pub.qos = 1;
                pub.retain = true;
                offline_pub_ok = (opslet_mqtt_pub(g_mq.conn, &pub, NULL) == 0);
            }
            if (offline_pub_ok) {
                (void) opslet_mqtt_disconnect(g_mq.conn);
                /* Detach MQTT protocol callback so incoming QoS 1/2 frames cannot append PUBACK after DISCONNECT */
                g_mq.conn->pfn = NULL;
                g_mq.conn->is_draining = 1;
                g_mq.connected = false;

                while (g_mq.conn != NULL && pal_time_ms() < deadline) {
                    mg_mgr_poll(g_mq.mgr, 20);
                }
            } else {
                /* Skip DISCONNECT so broker publishes the pre-registered LWT on abrupt close */
                g_mq.connected = false;
            }
        }
        if (g_mq.conn != NULL) {
            g_mq.conn->is_closing = 1;
            g_mq.conn = NULL;
        }
    }
    opslet_mqtt_ws_rx_reset(&g_mq.ws_rx);
    g_mq.connected = false;
    g_mq.sub_ready = false;
    free(g_mq.tx_buf);
    g_mq.tx_buf = NULL;
    g_mq.tx_cap = 0u;
    free(g_mq.sec_buf);
    g_mq.sec_buf = NULL;
    g_mq.sec_cap = 0u;
    opslet_sec_wipe(g_mq.reset_recent, sizeof(g_mq.reset_recent));
    opslet_sec_wipe(g_mq.seen_init_nonces, sizeof(g_mq.seen_init_nonces));
    g_mq.seen_init_count = 0u;
    g_mq.seen_init_next = 0u;
}

static void mqtt_client_begin_drain(uint64_t reload_ch_id) {
    size_t i;
    g_mq.draining = true;
    g_mq.reload_pub_pid = 0u;
    g_mq.reload_pub_acked = true;
    if (reload_ch_id != 0u) {
        for (i = 0; i < MQTT_MAX_SESSIONS; i++) {
            if (g_mq.slots[i].in_use && g_mq.slots[i].ch.id == reload_ch_id) {
                g_mq.reload_pub_pid = g_mq.last_ctrl_pub_pid;
                g_mq.reload_pub_acked = (g_mq.reload_pub_pid == 0u);
                break;
            }
        }
    }
}

static bool mqtt_client_is_drained(bool *out_is_rev_http) {
    if (out_is_rev_http != NULL) {
        *out_is_rev_http = false;
    }
    if (g_mq.conn == NULL || g_mq.conn->is_closing || !g_mq.connected) {
        return true;
    }
    if (g_mq.reload_pub_pid != 0u && !g_mq.reload_pub_acked) {
        return false;
    }
    if (g_mq.conn->send.len > 0u) {
        return false;
    }
    return true;
}

static void mqtt_client_stop_ingress(void) {
    g_mq.draining = true;
}

const transport_ops_t g_mqtt_client_ops = {
    mqtt_client_init,
    mqtt_client_tick,
    mqtt_client_shutdown,
    mqtt_client_begin_drain,
    mqtt_client_is_drained,
    mqtt_client_stop_ingress,
};
