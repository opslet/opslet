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

#include "client_internal.h"

#include "opslet/fmt.h"
#include "opslet/log.h"
#include "opslet/mqtt_ws.h"
#include "opslet/pal.h"
#include "opslet/sec.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Persistent MQTT transport (single-node direct mode)
 * ========================================================================= */

/* Normalize MQTT URL/identity/topic/AAD state for --proto mqtt. */
int cli_mqtt_configure(cli_client_t *cli, const cli_args_t *args, cli_err_t *err) {
    char norm[512];
    char url_buf[576];
    char base[352];
    char hex[25];
    uint8_t rnd[12];
    const char *pfx;
    size_t hlen;
    int n;
    int rc = CLI_E_PROTO;

    memset(norm, 0, sizeof(norm));
    memset(url_buf, 0, sizeof(url_buf));
    opslet_snprintf(norm, sizeof(norm), "%s", args->host);
    if (!opslet_mqtt_url_is_ws(norm)) {
        hlen = strlen(norm);
        while (hlen > 0u && norm[hlen - 1u] == '/') {
            norm[--hlen] = '\0';
        }
    }

    if (strncmp(norm, "tcp://", 6) == 0) {
        n = opslet_snprintf(url_buf, sizeof(url_buf), "mqtt://%s", norm + 6);
    } else if (strncmp(norm, "tcps://", 7) == 0) {
        n = opslet_snprintf(url_buf, sizeof(url_buf), "mqtts://%s", norm + 7);
    } else if (strncmp(norm, "ssl://", 6) == 0) {
        n = opslet_snprintf(url_buf, sizeof(url_buf), "mqtts://%s", norm + 6);
    } else if (strncmp(norm, "tls://", 6) == 0) {
        n = opslet_snprintf(url_buf, sizeof(url_buf), "mqtts://%s", norm + 6);
    } else if (strncmp(norm, "mqtt://", 7) == 0 || strncmp(norm, "mqtts://", 8) == 0 ||
               opslet_mqtt_url_is_ws(norm)) {
        n = opslet_snprintf(url_buf, sizeof(url_buf), "%s", norm);
    } else {
        opslet_sec_wipe(norm, sizeof(norm));
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "unsupported MQTT host URL scheme");
        return CLI_E_PROTO;
    }
    opslet_sec_wipe(norm, sizeof(norm));
    if (n <= 0 || (size_t) n >= sizeof(url_buf)) {
        opslet_sec_wipe(url_buf, sizeof(url_buf));
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "MQTT host URL is too long");
        return CLI_E_PROTO;
    }
    opslet_snprintf(cli->mqtt_url, sizeof(cli->mqtt_url), "%s", url_buf);
    opslet_sec_wipe(url_buf, sizeof(url_buf));

    if (mg_url_host(cli->mqtt_url).len == 0u) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid --host URL: missing host");
        return CLI_E_PROTO;
    }

    opslet_snprintf(cli->node_id, sizeof(cli->node_id), "%s", args->node_id);
    pfx = (args->mqtt_prefix[0] != '\0') ? args->mqtt_prefix : "opslet";
    opslet_snprintf(cli->mqtt_prefix, sizeof(cli->mqtt_prefix), "%s", pfx);
    opslet_snprintf(cli->mqtt_user, sizeof(cli->mqtt_user), "%s", args->mqtt_user);
    opslet_snprintf(cli->mqtt_pass, sizeof(cli->mqtt_pass), "%s", args->mqtt_pass);

    if (pal_random_bytes(rnd, sizeof(rnd)) != 0) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to generate MQTT controller id");
        return CLI_E_IO;
    }
    opslet_sec_hex_encode(rnd, sizeof(rnd), hex);
    opslet_sec_wipe(rnd, sizeof(rnd));
    n = opslet_snprintf(cli->mqtt_ctrl_id, sizeof(cli->mqtt_ctrl_id), "c-%s", hex);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_ctrl_id)) {
        rc = CLI_E_PROTO;
        goto fail;
    }
    n = opslet_snprintf(cli->mqtt_client_id, sizeof(cli->mqtt_client_id), "opsctl-%s", hex);
    opslet_sec_wipe(hex, sizeof(hex));
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_client_id)) {
        rc = CLI_E_PROTO;
        goto fail;
    }

    n = opslet_snprintf(base, sizeof(base), "%s/%s/c/%s",
                 cli->mqtt_prefix, cli->node_id, cli->mqtt_ctrl_id);
    if (n <= 0 || (size_t) n >= sizeof(base)) {
        goto fail;
    }
    n = opslet_snprintf(cli->mqtt_topic_ctrl_down, sizeof(cli->mqtt_topic_ctrl_down),
                 "%s/ctrl/down", base);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_topic_ctrl_down)) goto fail;
    n = opslet_snprintf(cli->mqtt_topic_ctrl_up, sizeof(cli->mqtt_topic_ctrl_up),
                 "%s/ctrl/up", base);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_topic_ctrl_up)) goto fail;
    n = opslet_snprintf(cli->mqtt_topic_stream_down, sizeof(cli->mqtt_topic_stream_down),
                 "%s/stream/down", base);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_topic_stream_down)) goto fail;
    n = opslet_snprintf(cli->mqtt_topic_stream_up, sizeof(cli->mqtt_topic_stream_up),
                 "%s/stream/up", base);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_topic_stream_up)) goto fail;

    n = opslet_snprintf(cli->mqtt_aad_ctrl_down, sizeof(cli->mqtt_aad_ctrl_down),
                 "mqtt:c2a:%s", cli->mqtt_topic_ctrl_down);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_aad_ctrl_down)) goto fail;
    n = opslet_snprintf(cli->mqtt_aad_ctrl_up, sizeof(cli->mqtt_aad_ctrl_up),
                 "mqtt:a2c:%s", cli->mqtt_topic_ctrl_up);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_aad_ctrl_up)) goto fail;
    n = opslet_snprintf(cli->mqtt_aad_stream_down, sizeof(cli->mqtt_aad_stream_down),
                 "mqtt:c2a:%s", cli->mqtt_topic_stream_down);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_aad_stream_down)) goto fail;
    n = opslet_snprintf(cli->mqtt_aad_stream_up, sizeof(cli->mqtt_aad_stream_up),
                 "mqtt:a2c:%s", cli->mqtt_topic_stream_up);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_aad_stream_up)) goto fail;
    n = opslet_snprintf(cli->mqtt_channel_id, sizeof(cli->mqtt_channel_id), "mqtt:%s", base);
    if (n <= 0 || (size_t) n >= sizeof(cli->mqtt_channel_id)) goto fail;

    return CLI_OK;

fail:
    set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "MQTT identifiers produce an overlong topic or AAD");
    return rc;
}

/* Initialize CLI client state: normalize http/ws/mqtt target URLs, load/validate
 * TLS PEM files, initialize Mongoose mgr, and apply DNS policy. */

static bool cli_mqtt_publish(cli_client_t *cli, const char *topic,
                             const uint8_t *data, size_t len,
                             uint8_t qos, bool retain) {
    struct mg_mqtt_opts pub;

    if (cli->mqtt_conn == NULL || cli->mqtt_conn->is_closing || topic == NULL) {
        return false;
    }
    memset(&pub, 0, sizeof(pub));
    pub.topic = mg_str(topic);
    pub.message = mg_str_n((const char *) data, len);
    pub.qos = qos;
    pub.retain = retain;

    if (opslet_mqtt_pub(cli->mqtt_conn, &pub, NULL) != 0) {
        return false;
    }
    cli->mqtt_last_tx_ms = pal_time_ms();
    return true;
}

static void mqtt_send_auth_init(cli_client_t *cli) {
    uint8_t pkt[OPSLET_SEC_OVERHEAD + OPSLET_SEC_NONCE_SIZE + 1u +
                OPSLET_SEC_MAX_NODE_ID_LEN];
    size_t pkt_len = 0u;

    if (cli == NULL || cli->mqtt_conn == NULL || cli->mqtt_conn->is_closing ||
        !cli->mqtt_broker_open) {
        return;
    }
    if (opslet_sec_session_build_init(&cli->mqtt_sec,
                                      cli->token, strlen(cli->token),
                                      cli->mqtt_aad_ctrl_down,
                                      strlen(cli->mqtt_aad_ctrl_down),
                                      cli->node_id, strlen(cli->node_id),
                                      pal_time_ms(),
                                      pkt, sizeof(pkt), &pkt_len) != 0) {
        return;
    }
    (void) cli_mqtt_publish(cli, cli->mqtt_topic_ctrl_down,
                            pkt, pkt_len, 1u, false);
    cli->mqtt_last_init_ms = pal_time_ms();
}

int mqtt_send_ctrl(cli_client_t *cli, const char *s, size_t len) {
    uint8_t stack_buf[2048];
    uint8_t *buf = stack_buf;
    size_t cap = sizeof(stack_buf);
    size_t out_len = 0u;
    bool need_rekey = false;
    int rc;

    if (cli == NULL || cli->mqtt_conn == NULL || !cli->mqtt_open ||
        cli->mqtt_conn->is_closing || s == NULL) {
        return -1;
    }
    if (!cli->mqtt_sec_ready || len > SIZE_MAX - OPSLET_SEC_OVERHEAD) {
        return -1;
    }
    if (len + OPSLET_SEC_OVERHEAD > cap) {
        cap = len + OPSLET_SEC_OVERHEAD;
        buf = (uint8_t *) malloc(cap);
        if (buf == NULL) {
            return -1;
        }
    }
    rc = opslet_sec_session_wrap_data(&cli->mqtt_sec,
                                      (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                      cli->mqtt_aad_ctrl_down,
                                      strlen(cli->mqtt_aad_ctrl_down),
                                      (const uint8_t *) s, len,
                                      buf, cap, &out_len, &need_rekey);
    if (rc == 0) {
        if (!cli_mqtt_publish(cli, cli->mqtt_topic_ctrl_down,
                              buf, out_len, 1u, false)) {
            rc = -1;
        }
    }
    if (buf != stack_buf) {
        free(buf);
    }
    if (rc == 0 && need_rekey) {
        cli_sec_expire_rekey(&cli->mqtt_sec, cli->mqtt_sec_ready, pal_time_ms());
        if (!cli->mqtt_sec.hs_in_flight) {
            mqtt_send_auth_init(cli);
        }
    }
    return rc;
}

int mqtt_send_frame(cli_client_t *cli, const opslet_frame_hdr_t *hdr,
                           const void *payload) {
    size_t inner_len;
    uint8_t *inner_buf;
    size_t inner_written = 0u;
    uint8_t *out_buf;
    size_t out_cap;
    size_t out_len = 0u;
    bool need_rekey = false;
    int rc = -1;

    if (cli == NULL || cli->mqtt_conn == NULL || !cli->mqtt_open ||
        cli->mqtt_conn->is_closing || hdr == NULL) {
        return -1;
    }
    if (hdr->len > OPSLET_MAX_FRAME_PAYLOAD || (hdr->len > 0u && payload == NULL)) {
        return -1;
    }
    inner_len = OPSLET_FRAME_HDR_SIZE + (size_t) hdr->len;
    inner_buf = (uint8_t *) malloc(inner_len);
    if (inner_buf == NULL) {
        return -1;
    }
    if (opslet_frame_encode(hdr, payload, inner_buf, inner_len, &inner_written) != OPSLET_OK) {
        if (cli->mqtt_sec.encrypt) {
            opslet_sec_wipe(inner_buf, inner_len);
        }
        free(inner_buf);
        return -1;
    }
    if (!cli->mqtt_sec_ready) {
        if (cli->mqtt_sec.encrypt) {
            opslet_sec_wipe(inner_buf, inner_len);
        }
        free(inner_buf);
        return -1;
    }
    out_cap = inner_written + OPSLET_SEC_OVERHEAD;
    out_buf = (uint8_t *) malloc(out_cap);
    if (out_buf == NULL) {
        if (cli->mqtt_sec.encrypt) {
            opslet_sec_wipe(inner_buf, inner_len);
        }
        free(inner_buf);
        return -1;
    }
    if (opslet_sec_session_wrap_data(&cli->mqtt_sec,
                                     (uint8_t) OPSLET_SEC_REC_DATA_FRAME,
                                     cli->mqtt_aad_stream_down,
                                     strlen(cli->mqtt_aad_stream_down),
                                     inner_buf, inner_written,
                                     out_buf, out_cap, &out_len, &need_rekey) == 0 &&
        cli_mqtt_publish(cli, cli->mqtt_topic_stream_down,
                         out_buf, out_len, 1u, false)) {
        rc = 0;
    }
    if (cli->mqtt_sec.encrypt) {
        opslet_sec_wipe(inner_buf, inner_len);
    }
    free(inner_buf);
    free(out_buf);
    if (rc == 0 && need_rekey) {
        cli_sec_expire_rekey(&cli->mqtt_sec, cli->mqtt_sec_ready, pal_time_ms());
        if (!cli->mqtt_sec.hs_in_flight) {
            mqtt_send_auth_init(cli);
        }
    }
    return rc;
}

static bool mqtt_suback_codes_ok(const struct mg_mqtt_message *mm) {
    const uint8_t *buf;
    size_t len;
    size_t off;
    size_t hdr_len;
    uint64_t rem_len = 0u;
    uint64_t mult = 1u;
    size_t i;
    bool got_len = false;

    if (mm == NULL || mm->dgram.buf == NULL) {
        return false;
    }
    buf = (const uint8_t *) mm->dgram.buf;
    len = mm->dgram.len;
    if (len < 2u) {
        return false;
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
        return false;
    }
    hdr_len = off;
    if (rem_len < 3u || (uint64_t) hdr_len + rem_len != (uint64_t) len) {
        return false;
    }
    off = hdr_len + 2u;
    if (off >= len) {
        return false;
    }
    for (i = off; i < len; i++) {
        if (buf[i] == 0x80u || buf[i] > 0x02u) {
            return false;
        }
    }
    return true;
}

static void cli_mqtt_fill_connect_opts(const cli_client_t *cli,
                                       struct mg_mqtt_opts *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->client_id = mg_str(cli->mqtt_client_id);
    opts->clean = true;
    opts->version = 4;
    opts->keepalive = 30;
    if (cli->mqtt_user[0] != '\0') {
        opts->user = mg_str(cli->mqtt_user);
    }
    if (cli->mqtt_pass[0] != '\0') {
        opts->pass = mg_str(cli->mqtt_pass);
    }
}

static void mqtt_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    cli_client_t *cli = (cli_client_t *) c->fn_data;
    if (cli == NULL) {
        return;
    }
    if (cli->mqtt_conn != NULL && c != cli->mqtt_conn) {
        return;
    }
    if (cli->mqtt_conn == NULL && ev != MG_EV_CONNECT && ev != MG_EV_ERROR) {
        return;
    }

    if (ev == MG_EV_CONNECT) {
        if (mg_url_is_ssl(cli->mqtt_url)) {
            cli_tls_init_conn(cli, c, cli->mqtt_url);
            if (c->is_closing) {
                return;
            }
        }
    } else if (ev == MG_EV_WS_OPEN) {
        struct mg_mqtt_opts opts;
        if (c->is_closing) {
            return;
        }
        cli_mqtt_fill_connect_opts(cli, &opts);
        if (opslet_mqtt_login(c, &opts) != 0) {
            c->is_closing = 1;
        }
    } else if (ev == MG_EV_WS_MSG) {
        if (c->is_closing || c->is_draining) {
            return;
        }
        opslet_mqtt_ws_process_msg(c, &cli->mqtt_ws_rx, (const struct mg_ws_message *) ev_data);
    } else if (ev == MG_EV_WS_CTL) {
        if (c->is_closing || c->is_draining) {
            return;
        }
        opslet_mqtt_ws_process_ctl(c, (const struct mg_ws_message *) ev_data);
    } else if (ev == MG_EV_MQTT_OPEN) {
        uint8_t ack = (ev_data != NULL) ? (*(const uint8_t *) ev_data) : 1u;
        if (ack != 0u) {
            cli->mqtt_handshake_status = (ack == 4u || ack == 5u) ? 401 : -1;
            cli->mqtt_handshake_done = true;
            c->is_closing = 1;
            return;
        }
        cli->mqtt_broker_open = true;
        cli->mqtt_last_rx_ms = pal_time_ms();
        cli->mqtt_last_tx_ms = cli->mqtt_last_rx_ms;
        cli->mqtt_ping_pending = false;
        cli->mqtt_sub_ready = false;
        cli->mqtt_sub_ctrl_pid = 0u;
        cli->mqtt_sub_stream_pid = 0u;
        cli->mqtt_sub_ctrl_acked = false;
        cli->mqtt_sub_stream_acked = false;
        {
            struct mg_mqtt_opts sub;
            memset(&sub, 0, sizeof(sub));
            sub.qos = 1;
            sub.topic = mg_str(cli->mqtt_topic_ctrl_up);
            if (opslet_mqtt_sub(c, &sub, &cli->mqtt_sub_ctrl_pid) != 0) {
                c->is_closing = 1;
                return;
            }
            sub.topic = mg_str(cli->mqtt_topic_stream_up);
            if (opslet_mqtt_sub(c, &sub, &cli->mqtt_sub_stream_pid) != 0) {
                c->is_closing = 1;
                return;
            }
        }
    } else if (ev == MG_EV_MQTT_CMD) {
        const struct mg_mqtt_message *mm = (const struct mg_mqtt_message *) ev_data;
        if (mm == NULL) {
            return;
        }
        if (mm->cmd == MQTT_CMD_PINGRESP) {
            cli->mqtt_last_rx_ms = pal_time_ms();
            cli->mqtt_ping_pending = false;
        } else if (mm->cmd == MQTT_CMD_SUBACK) {
            if (!mqtt_suback_codes_ok(mm)) {
                cli->mqtt_handshake_status = 401;
                cli->mqtt_handshake_done = true;
                c->is_closing = 1;
                return;
            }
            if (cli->mqtt_sub_ctrl_pid != 0u && mm->id == cli->mqtt_sub_ctrl_pid) {
                cli->mqtt_sub_ctrl_acked = true;
            } else if (cli->mqtt_sub_stream_pid != 0u && mm->id == cli->mqtt_sub_stream_pid) {
                cli->mqtt_sub_stream_acked = true;
            }
            if (cli->mqtt_sub_ctrl_acked && cli->mqtt_sub_stream_acked &&
                !cli->mqtt_sub_ready) {
                cli->mqtt_sub_ready = true;
                opslet_sec_session_reset(&cli->mqtt_sec);
                cli->mqtt_last_init_ms = 0u;
                mqtt_send_auth_init(cli);
            }
        }
    } else if (ev == MG_EV_MQTT_MSG) {
        const struct mg_mqtt_message *mm = (const struct mg_mqtt_message *) ev_data;
        const uint8_t *pkt;
        size_t pkt_len;
        opslet_sec_rec_hdr_t hdr;
        uint64_t now_ms;
        bool is_ctrl;
        bool is_stream;

        if (mm == NULL) {
            return;
        }
        cli->mqtt_last_rx_ms = pal_time_ms();
        cli->mqtt_ping_pending = false;
        is_ctrl = (mg_strcmp(mm->topic, mg_str(cli->mqtt_topic_ctrl_up)) == 0);
        is_stream = (mg_strcmp(mm->topic, mg_str(cli->mqtt_topic_stream_up)) == 0);
        if (!is_ctrl && !is_stream) {
            return;
        }
        pkt = (const uint8_t *) mm->data.buf;
        pkt_len = mm->data.len;
        if (pkt == NULL || pkt_len < OPSLET_SEC_OVERHEAD) {
            return;
        }
        if (!opslet_sec_rec_peek(pkt, pkt_len, &hdr, NULL, NULL)) {
            return;
        }
        if (hdr.ver_alg != opslet_sec_session_expected_ver_alg(&cli->mqtt_sec)) {
            return;
        }
        now_ms = pal_time_ms();

        if (is_ctrl) {
            if (hdr.flags == (uint8_t) OPSLET_SEC_REC_AUTH_RESP &&
                cli->mqtt_sec.hs_in_flight) {
                if (opslet_sec_session_handle_resp_at(&cli->mqtt_sec,
                                                      cli->token, strlen(cli->token),
                                                      cli->mqtt_aad_ctrl_up,
                                                      strlen(cli->mqtt_aad_ctrl_up),
                                                      cli->mqtt_channel_id,
                                                      strlen(cli->mqtt_channel_id),
                                                      now_ms, pkt, pkt_len) != 0) {
                    /* Stale/ignored response after AUTH_INIT retry; keep waiting. */
                    return;
                }
                cli->mqtt_sec_ready = true;
                cli->mqtt_open = true;
                cli->mqtt_handshake_done = true;
                cli->mqtt_handshake_status = 0;
                cli->mqtt_auth_reset_flag = false;
                cli->mqtt_last_err[0] = '\0';
                return;
            }
            if (hdr.flags == (uint8_t) OPSLET_SEC_REC_AUTH_RESET) {
                cli_sec_expire_rekey(&cli->mqtt_sec, cli->mqtt_sec_ready, now_ms);
                if (cli->mqtt_sec_ready && !cli->mqtt_sec.hs_in_flight &&
                    (cli->mqtt_last_reset_ms == 0u ||
                     (now_ms >= cli->mqtt_last_reset_ms &&
                      (now_ms - cli->mqtt_last_reset_ms) >= 1000ULL))) {
                    if (opslet_sec_session_verify_reset(&cli->mqtt_sec,
                                                        cli->token, strlen(cli->token),
                                                        cli->mqtt_aad_ctrl_up,
                                                        strlen(cli->mqtt_aad_ctrl_up),
                                                        pkt, pkt_len)) {
                        cli->mqtt_last_reset_ms = now_ms;
                        cli->mqtt_auth_reset_flag = true;
                        OPSLET_LOGW("cli", "AUTH_RESET received, re-handshaking proto=mqtt target=%s",
                                    cli_target_redacted(cli));
                        cli->mqtt_open = false;
                        cli->mqtt_sec_ready = false;
                        opslet_sec_session_reset(&cli->mqtt_sec);
                    }
                }
                return;
            }
            if (hdr.flags == (uint8_t) OPSLET_SEC_REC_DATA_CTRL && cli->mqtt_sec_ready) {
                uint8_t rec_type = 0u;
                const uint8_t *payload = NULL;
                size_t payload_len = 0u;
                uint8_t stack_pt[2048];
                uint8_t *pt_buf = NULL;
                size_t pt_cap = 0u;
                size_t pt_wipe_len = 0u;

                if (cli->mqtt_sec.encrypt && pkt_len > OPSLET_SEC_OVERHEAD) {
                    size_t need = pkt_len - OPSLET_SEC_OVERHEAD;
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
                    pt_wipe_len = need;
                }
                if (opslet_sec_session_unwrap_data_ex(&cli->mqtt_sec,
                                                      cli->mqtt_aad_ctrl_up,
                                                      strlen(cli->mqtt_aad_ctrl_up),
                                                      now_ms, pkt, pkt_len,
                                                      &rec_type, pt_buf, pt_cap,
                                                      &payload, &payload_len,
                                                      NULL) == OPSLET_SEC_UNWRAP_OK &&
                    rec_type == (uint8_t) OPSLET_SEC_REC_DATA_CTRL) {
                    if (cli->ws_msg_cb != NULL) {
                        struct mg_ws_message wm;
                        memset(&wm, 0, sizeof(wm));
                        wm.data = mg_str_n((const char *) payload, payload_len);
                        wm.flags = WEBSOCKET_OP_TEXT;
                        cli->ws_msg_cb(cli, &wm, cli->ws_cb_ctx);
                    }
                }
                if (pt_buf != NULL) {
                    opslet_sec_wipe(pt_buf, pt_wipe_len);
                    if (pt_buf != stack_pt) {
                        free(pt_buf);
                    }
                }
                return;
            }
        } else if (cli->mqtt_sec_ready) {
            uint8_t rec_type = 0u;
            const uint8_t *payload = NULL;
            size_t payload_len = 0u;
            uint8_t stack_pt[2048];
            uint8_t *pt_buf = NULL;
            size_t pt_cap = 0u;
            size_t pt_wipe_len = 0u;

            if (cli->mqtt_sec.encrypt && pkt_len > OPSLET_SEC_OVERHEAD) {
                size_t need = pkt_len - OPSLET_SEC_OVERHEAD;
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
                pt_wipe_len = need;
            }
            if (opslet_sec_session_unwrap_data_ex(&cli->mqtt_sec,
                                                  cli->mqtt_aad_stream_up,
                                                  strlen(cli->mqtt_aad_stream_up),
                                                  now_ms, pkt, pkt_len,
                                                  &rec_type, pt_buf, pt_cap,
                                                  &payload, &payload_len,
                                                  NULL) == OPSLET_SEC_UNWRAP_OK &&
                rec_type == (uint8_t) OPSLET_SEC_REC_DATA_FRAME) {
                if (cli->ws_msg_cb != NULL) {
                    struct mg_ws_message wm;
                    memset(&wm, 0, sizeof(wm));
                    wm.data = mg_str_n((const char *) payload, payload_len);
                    wm.flags = WEBSOCKET_OP_BINARY;
                    cli->ws_msg_cb(cli, &wm, cli->ws_cb_ctx);
                }
            }
            if (pt_buf != NULL) {
                opslet_sec_wipe(pt_buf, pt_wipe_len);
                if (pt_buf != stack_pt) {
                    free(pt_buf);
                }
            }
        }
    } else if (ev == MG_EV_ERROR) {
        if (ev_data != NULL) {
            opslet_snprintf(cli->mqtt_last_err, sizeof(cli->mqtt_last_err), "%s",
                     (const char *) ev_data);
        }
    } else if (ev == MG_EV_CLOSE) {
        c->fn_data = NULL;
        opslet_mqtt_ws_rx_reset(&cli->mqtt_ws_rx);
        cli->mqtt_conn = NULL;
        cli->mqtt_open = false;
        cli->mqtt_broker_open = false;
        cli->mqtt_sub_ready = false;
        cli->mqtt_sec_ready = false;
        cli->mqtt_ping_pending = false;
        cli->mqtt_sub_ctrl_pid = 0u;
        cli->mqtt_sub_stream_pid = 0u;
        cli->mqtt_sub_ctrl_acked = false;
        cli->mqtt_sub_stream_acked = false;
        cli->mqtt_closed_flag = true;
        opslet_sec_session_reset(&cli->mqtt_sec);
        if (!cli->mqtt_handshake_done) {
            cli->mqtt_handshake_done = true;
            if (cli->mqtt_handshake_status == 0 && cli->mqtt_last_err[0] == '\0') {
                opslet_snprintf(cli->mqtt_last_err, sizeof(cli->mqtt_last_err), "%s",
                         "MQTT connection closed during handshake");
            }
        }
    }
}

void mqtt_poll_tick(cli_client_t *cli) {
    uint64_t now_ms;

    if (cli == NULL || cli->proto != CLI_PROTO_MQTT) {
        return;
    }
    if (cli->mqtt_conn == NULL || cli->mqtt_conn->is_closing ||
        !cli->mqtt_broker_open) {
        return;
    }
    now_ms = pal_time_ms();
    cli_sec_expire_rekey(&cli->mqtt_sec, cli->mqtt_sec_ready, now_ms);
    if (cli->mqtt_ping_pending) {
        if (now_ms >= cli->mqtt_ping_sent_ms &&
            (now_ms - cli->mqtt_ping_sent_ms) >= 10000ULL) {
            cli->mqtt_conn->is_closing = 1;
        }
    } else if ((now_ms >= cli->mqtt_last_rx_ms &&
                (now_ms - cli->mqtt_last_rx_ms) >= 20000ULL) ||
               (now_ms >= cli->mqtt_last_tx_ms &&
                (now_ms - cli->mqtt_last_tx_ms) >= 20000ULL)) {
        if (opslet_mqtt_ping(cli->mqtt_conn) == 0) {
            cli->mqtt_ping_pending = true;
            cli->mqtt_ping_sent_ms = now_ms;
            cli->mqtt_last_tx_ms = now_ms;
        }
    }
}

void mqtt_abort_connection(cli_client_t *cli) {
    if (cli->mqtt_conn != NULL) {
        struct mg_connection *old = cli->mqtt_conn;
        cli->mqtt_conn = NULL;
        old->fn_data = NULL;
        old->is_closing = 1;
        mg_mgr_poll(&cli->mgr, 1);
    }
    opslet_mqtt_ws_rx_reset(&cli->mqtt_ws_rx);
    cli->mqtt_open = false;
    cli->mqtt_broker_open = false;
    cli->mqtt_sub_ctrl_pid = 0u;
    cli->mqtt_sub_stream_pid = 0u;
    cli->mqtt_sub_ctrl_acked = false;
    cli->mqtt_sub_stream_acked = false;
    cli->mqtt_sub_ready = false;
    cli->mqtt_sec_ready = false;
    cli->mqtt_auth_reset_flag = false;
    cli->mqtt_handshake_done = true;
    cli->mqtt_ping_pending = false;
    opslet_sec_session_reset(&cli->mqtt_sec);
}

int mqtt_ensure_connected_ex(cli_client_t *cli, uint32_t timeout_ms,
                             bool allow_sigint_cancel, cli_err_t *err) {
    uint64_t eff_timeout_ms;
    uint64_t deadline;
    bool reuse;
    int rrc;

    if (cli->mqtt_conn != NULL) {
        cli_poll_events(cli, 0);
        if (cli->mqtt_conn != NULL &&
            (cli->mqtt_conn->send.len > 0u || cli->mqtt_conn->is_closing)) {
            mg_mgr_poll(&cli->mgr, 0);
        }
    }

    if (cli->mqtt_conn != NULL && cli->mqtt_open && !cli->mqtt_conn->is_closing &&
        !cli->mqtt_auth_reset_flag) {
        return CLI_OK;
    }

    eff_timeout_ms = (timeout_ms > 0u) ? (uint64_t) timeout_ms
                                       : (uint64_t) (cli->timeout_ms > 0u ? cli->timeout_ms : 15000u);
    deadline = pal_time_ms() + eff_timeout_ms;

    reuse = (cli->mqtt_conn != NULL && cli->mqtt_broker_open &&
             cli->mqtt_sub_ready && cli->mqtt_auth_reset_flag &&
             !cli->mqtt_conn->is_closing);

    if (reuse) {
        cli->mqtt_auth_reset_flag = false;
        cli->mqtt_open = false;
        cli->mqtt_sec_ready = false;
        cli->mqtt_handshake_done = false;
        cli->mqtt_handshake_status = 0;
        cli->mqtt_closed_flag = false;
        cli->mqtt_last_err[0] = '\0';
        opslet_sec_session_reset(&cli->mqtt_sec);
        cli->mqtt_last_init_ms = 0u;
        mqtt_send_auth_init(cli);
    } else {
        mqtt_abort_connection(cli);
        rrc = cli_ensure_host_resolved(cli, (uint32_t) eff_timeout_ms, allow_sigint_cancel, err);
        if (rrc != CLI_OK) {
            return rrc;
        }
        cli->mqtt_open = false;
        cli->mqtt_broker_open = false;
        cli->mqtt_sub_ctrl_pid = 0u;
        cli->mqtt_sub_stream_pid = 0u;
        cli->mqtt_sub_ctrl_acked = false;
        cli->mqtt_sub_stream_acked = false;
        cli->mqtt_sub_ready = false;
        cli->mqtt_sec_ready = false;
        cli->mqtt_handshake_done = false;
        cli->mqtt_handshake_status = 0;
        cli->mqtt_closed_flag = false;
        cli->mqtt_auth_reset_flag = false;
        cli->mqtt_ping_pending = false;
        cli->mqtt_last_reset_ms = 0u;
        cli->mqtt_last_init_ms = 0u;
        cli->mqtt_last_err[0] = '\0';
        opslet_sec_session_reset(&cli->mqtt_sec);

        {
            struct mg_mqtt_opts opts;
            const struct mg_mqtt_opts *connect_opts = NULL;
            if (!opslet_mqtt_url_is_ws(cli->connect_mqtt_url)) {
                cli_mqtt_fill_connect_opts(cli, &opts);
                connect_opts = &opts;
            }
            opslet_mqtt_ws_rx_reset(&cli->mqtt_ws_rx);
            cli->mqtt_conn = opslet_mqtt_connect(&cli->mgr, cli->connect_mqtt_url,
                                                 cli->mqtt_url, connect_opts,
                                                 mqtt_ev_handler, cli);
        }
        if (cli->mqtt_conn == NULL) {
            cli_invalidate_host_resolved(cli);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to initiate MQTT connection");
            return CLI_E_NET;
        }
    }

    while (!cli->mqtt_handshake_done) {
        uint64_t now_ms = pal_time_ms();

        if (allow_sigint_cancel && cli_sigint_pending()) {
            mqtt_abort_connection(cli);
            set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
            return CLI_E_INTERRUPTED;
        }
        if (now_ms >= deadline) {
            bool waiting_auth = cli->mqtt_broker_open && cli->mqtt_sub_ready && !cli->mqtt_sec_ready;
            mqtt_abort_connection(cli);
            cli_invalidate_host_resolved(cli);
            set_cli_err(err, OPSLET_ERR_TIMEOUT,
                        waiting_auth
                            ? "MQTT auth handshake timeout (check node online, token, and encrypt mode)"
                            : "MQTT connect timeout");
            return CLI_E_TIMEOUT;
        }
        if (cli->mqtt_broker_open && cli->mqtt_sub_ready && !cli->mqtt_sec_ready) {
            if (cli->mqtt_last_init_ms == 0u ||
                (now_ms >= cli->mqtt_last_init_ms &&
                 (now_ms - cli->mqtt_last_init_ms) >= 1500ULL)) {
                mqtt_send_auth_init(cli);
            }
        }
        cli_poll_events(cli, 20);
    }

    if (cli->mqtt_open && cli->mqtt_sec_ready) {
        return CLI_OK;
    }
    if (cli->mqtt_handshake_status == 401) {
        set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "MQTT authentication or subscription rejected");
        return CLI_E_AUTH;
    }
    cli_invalidate_host_resolved(cli);
    if (cli->mqtt_handshake_status < 0) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "MQTT broker rejected connection");
        return CLI_E_NET;
    }
    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                cli->mqtt_last_err[0] != '\0' ? cli->mqtt_last_err : "MQTT connection failed");
    return CLI_E_NET;
}

int mqtt_ensure_connected(cli_client_t *cli, uint32_t timeout_ms, cli_err_t *err) {
    return mqtt_ensure_connected_ex(cli, timeout_ms, true, err);
}

