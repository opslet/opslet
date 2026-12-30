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
#include "opslet/dns.h"
#include "opslet/log.h"
#include "opslet/mqtt_ws.h"
#include "opslet/pal.h"
#include "opslet/sec.h"
#include "opslet/tls_pem.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * General helpers
 * ========================================================================= */

const char *cli_proto_name(cli_proto_t proto) {
    switch (proto) {
        case CLI_PROTO_HTTP: return "http";
        case CLI_PROTO_WS:   return "ws";
        case CLI_PROTO_MQTT: return "mqtt";
        default:             return "auto";
    }
}

/* Current target URL with any userinfo credentials masked. */
const char *cli_target_redacted(const cli_client_t *cli) {
    static char buf[640];
    const char *src = NULL;
    if (cli != NULL) {
        if (cli->proto == CLI_PROTO_MQTT) {
            src = cli->mqtt_url;
        } else if (cli->proto == CLI_PROTO_WS || cli->host_is_ws) {
            src = cli->ws_url;
        } else {
            src = cli->http_base;
        }
    }
    opslet_log_redact_url(src, buf, sizeof(buf));
    return buf;
}

void set_cli_err(cli_err_t *err, int code, const char *msg) {
    if (err == NULL) {
        return;
    }
    err->code = code;
    opslet_snprintf(err->msg, sizeof(err->msg), "%s", msg != NULL ? msg : "unknown error");
}

void next_req_id(cli_client_t *cli, char *out, size_t cap) {
    cli->next_req_id++;
    opslet_snprintf(out, cap, "c-%llu", (unsigned long long) cli->next_req_id);
}

int url_encode(const char *src, char *dst, size_t cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t i;
    size_t j = 0u;
    if (src == NULL || dst == NULL || cap == 0u) {
        return -1;
    }
    for (i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char) src[i];
        bool unreserved = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                          c == '.' || c == '~';
        if (unreserved) {
            if (j + 1u >= cap) {
                return -1;
            }
            dst[j++] = (char) c;
        } else {
            if (j + 3u >= cap) {
                return -1;
            }
            dst[j++] = '%';
            dst[j++] = hex[(c >> 4) & 0x0Fu];
            dst[j++] = hex[c & 0x0Fu];
        }
    }
    dst[j] = '\0';
    return 0;
}

static void format_bytes(uint64_t n, char *buf, size_t cap) {
    if (n >= 1024ULL * 1024ULL * 1024ULL) {
        uint64_t whole = n >> 30;
        uint64_t rem = n & ((1ULL << 30) - 1ULL);
        uint64_t frac = (rem * 100ULL + (1ULL << 29)) >> 30;
        if (frac >= 100ULL) {
            whole++;
            frac = 0ULL;
        }
        opslet_snprintf(buf, cap, "%llu.%02u GiB", (unsigned long long) whole, (unsigned) frac);
    } else if (n >= 1024ULL * 1024ULL) {
        uint64_t whole = n >> 20;
        uint64_t rem = n & ((1ULL << 20) - 1ULL);
        uint64_t frac = (rem * 100ULL + (1ULL << 19)) >> 20;
        if (frac >= 100ULL) {
            whole++;
            frac = 0ULL;
        }
        opslet_snprintf(buf, cap, "%llu.%02u MiB", (unsigned long long) whole, (unsigned) frac);
    } else if (n >= 1024ULL) {
        uint64_t whole = n >> 10;
        uint64_t rem = n & 1023ULL;
        uint64_t frac = (rem * 10ULL + 512ULL) >> 10;
        if (frac >= 10ULL) {
            whole++;
            frac = 0ULL;
        }
        opslet_snprintf(buf, cap, "%llu.%u KiB", (unsigned long long) whole, (unsigned) frac);
    } else {
        opslet_snprintf(buf, cap, "%llu B", (unsigned long long) n);
    }
}

void print_progress(const char *label, uint64_t done, uint64_t total,
                           uint64_t start_ms, bool final_line) {
    uint64_t elapsed_ms = pal_time_ms() - start_ms;
    char done_s[32];
    char total_s[32];
    char rate_s[32];
    uint64_t rate = 0ULL;
    unsigned pct = 100u;

    if (elapsed_ms > 0u) {
        rate = (done / elapsed_ms) * 1000ULL + ((done % elapsed_ms) * 1000ULL) / elapsed_ms;
    }
    if (total > 0u) {
        pct = (unsigned) ((done * 100ULL) / total);
        if (pct > 100u) {
            pct = 100u;
        }
    }

    format_bytes(done, done_s, sizeof(done_s));
    format_bytes(total, total_s, sizeof(total_s));
    format_bytes(rate, rate_s, sizeof(rate_s));

    if (total > 0u) {
        cli_printf_stderr("\r%s %s / %s (%u%%) %s/s   ",
                          label, done_s, total_s, pct, rate_s);
    } else {
        cli_printf_stderr("\r%s %s (%s/s)   ", label, done_s, rate_s);
    }
    if (final_line) {
        cli_fputs_stderr("\n");
    }
}

#if !OPSLET_TLS_NONE
static int cli_load_pem_file(const char *path, char **out_buf, size_t *out_len, cli_err_t *err) {
    char msg[256] = {0};
    int rc = opslet_tls_load_pem_file(path, out_buf, out_len, msg, sizeof(msg));
    if (rc != 0) {
        set_cli_err(err, rc == -2 ? OPSLET_ERR_BAD_REQUEST : OPSLET_ERR_INTERNAL_ERROR,
                    msg[0] != '\0' ? msg : "failed to load TLS PEM file");
        return -1;
    }
    return 0;
}
#endif

void cli_tls_init_conn(const cli_client_t *cli, struct mg_connection *c, const char *url) {
#if OPSLET_TLS_NONE
    (void) cli;
    (void) url;
    c->is_closing = 1;
#else
    opslet_tls_conn_cfg_t tcfg;
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.is_server = false;
    tcfg.insecure = cli->tls_insecure;
    if (!tcfg.insecure) {
        tcfg.ca_buf = cli->tls_ca_buf;
        tcfg.ca_len = cli->tls_ca_len;
    }
    tcfg.cert_buf = cli->tls_cert_buf;
    tcfg.cert_len = cli->tls_cert_len;
    tcfg.key_buf = cli->tls_key_buf;
    tcfg.key_len = cli->tls_key_len;

    if (opslet_tls_init_conn(c, url, &tcfg, NULL, 0u) == 0) {
        OPSLET_LOGD("cli", "tls initialized target=%s insecure=%d",
                    cli_target_redacted(cli), cli->tls_insecure ? 1 : 0);
    }
#endif
}

/* =========================================================================
 * Client init / free
 * ========================================================================= */

int cli_client_init(cli_client_t *cli, const cli_args_t *args, cli_err_t *err) {
    char norm_host[512];
    size_t hlen;

    memset(cli, 0, sizeof(*cli));
    if (args == NULL) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid client args");
        return CLI_E_PROTO;
    }

    cli->proto = args->proto;

    if (cli->proto == CLI_PROTO_MQTT) {
        int mrc = cli_mqtt_configure(cli, args, err);
        if (mrc != CLI_OK) {
            cli_client_free(cli);
            return mrc;
        }
    } else {
    memset(norm_host, 0, sizeof(norm_host));
    opslet_snprintf(norm_host, sizeof(norm_host), "%s", args->host);
    hlen = strlen(norm_host);
    while (hlen > 0u && norm_host[hlen - 1u] == '/') {
        norm_host[--hlen] = '\0';
    }

    if (strncmp(norm_host, "ws://", 5) == 0 || strncmp(norm_host, "wss://", 6) == 0) {
        bool is_wss = (norm_host[2] == 's');
        const char *http_pfx = is_wss ? "https://" : "http://";
        size_t ws_pfx_len = is_wss ? 6u : 5u;

        cli->host_is_ws = true;
        opslet_snprintf(cli->http_base, sizeof(cli->http_base), "%s%s",
                 http_pfx, norm_host + ws_pfx_len);
        if (hlen >= 6u && strcmp(norm_host + hlen - 6u, "/v1/ws") == 0) {
            opslet_snprintf(cli->ws_url, sizeof(cli->ws_url), "%s", norm_host);
            /* Strip /v1/ws from http_base too */
            size_t blen = strlen(cli->http_base);
            if (blen >= 6u && strcmp(cli->http_base + blen - 6u, "/v1/ws") == 0) {
                cli->http_base[blen - 6u] = '\0';
            }
        } else {
            opslet_snprintf(cli->ws_url, sizeof(cli->ws_url), "%s/v1/ws", norm_host);
        }
    } else if (strncmp(norm_host, "https://", 8) == 0) {
        cli->host_is_ws = false;
        opslet_snprintf(cli->http_base, sizeof(cli->http_base), "%s", norm_host);
        opslet_snprintf(cli->ws_url, sizeof(cli->ws_url), "wss://%s/v1/ws", norm_host + 8);
    } else if (strncmp(norm_host, "http://", 7) == 0) {
        cli->host_is_ws = false;
        opslet_snprintf(cli->http_base, sizeof(cli->http_base), "%s", norm_host);
        opslet_snprintf(cli->ws_url, sizeof(cli->ws_url), "ws://%s/v1/ws", norm_host + 7);
    } else {
        opslet_sec_wipe(norm_host, sizeof(norm_host));
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "unsupported host URL scheme");
        return CLI_E_PROTO;
    }
    opslet_sec_wipe(norm_host, sizeof(norm_host));

    if (mg_url_host(cli->http_base).len == 0u) {
        cli_client_free(cli);
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid --host URL: missing host");
        return CLI_E_PROTO;
    }
    }

    opslet_snprintf(cli->token, sizeof(cli->token), "%s", args->token);
    cli->timeout_ms = (args->timeout_sec > 0u) ? (args->timeout_sec * 1000u) : 60000u;
    cli->encrypt = args->encrypt;
    opslet_sec_session_init_ex(&cli->ws_sec, false, cli->encrypt);
    opslet_sec_session_init_ex(&cli->mqtt_sec, false, cli->encrypt);

#if !OPSLET_TLS_NONE
    cli->tls_insecure = args->tls_insecure;
#if OPSLET_TLS_BUILTIN
    if (cli_load_pem_file(args->tls_cert, &cli->tls_cert_buf, &cli->tls_cert_len, err) != 0 ||
        cli_load_pem_file(args->tls_key, &cli->tls_key_buf, &cli->tls_key_len, err) != 0) {
        cli_client_free(cli);
        return CLI_E_IO;
    }
#else
    if ((!cli->tls_insecure &&
         cli_load_pem_file(args->tls_ca, &cli->tls_ca_buf, &cli->tls_ca_len, err) != 0) ||
        cli_load_pem_file(args->tls_cert, &cli->tls_cert_buf, &cli->tls_cert_len, err) != 0 ||
        cli_load_pem_file(args->tls_key, &cli->tls_key_buf, &cli->tls_key_len, err) != 0) {
        cli_client_free(cli);
        return CLI_E_IO;
    }
#endif
#if OPSLET_TLS_BUILTIN
    {
        const char *pem_err = opslet_tls_validate_builtin_cert_pem(cli->tls_cert_buf, cli->tls_cert_len);
        if (pem_err == NULL) {
            pem_err = opslet_tls_validate_builtin_key_pem(cli->tls_key_buf, cli->tls_key_len);
        }
        if (pem_err != NULL) {
            cli_client_free(cli);
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, pem_err);
            return CLI_E_PROTO;
        }
    }
#endif
#endif

    mg_mgr_init(&cli->mgr);
    cli->mgr_inited = true;
    if (opslet_mgr_apply_dns(&cli->mgr, args->dns_server,
                             cli->dns_url, sizeof(cli->dns_url)) != 0) {
        cli_client_free(cli);
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid --dns server address");
        return CLI_E_PROTO;
    }
    cli->use_custom_dns = (cli->dns_url[0] != '\0');
    opslet_snprintf(cli->connect_http_base, sizeof(cli->connect_http_base), "%s", cli->http_base);
    opslet_snprintf(cli->connect_ws_url, sizeof(cli->connect_ws_url), "%s", cli->ws_url);
    opslet_snprintf(cli->connect_mqtt_url, sizeof(cli->connect_mqtt_url), "%s", cli->mqtt_url);
    {
        struct mg_str host = mg_url_host(cli->proto == CLI_PROTO_MQTT ? cli->mqtt_url
                                                                      : cli->http_base);
        cli->host_resolved = cli->use_custom_dns ||
                             opslet_dns_host_is_literal(host.buf, host.len);
    }
#if OPSLET_TLS_BUILTIN
    if (args->tls_ca[0] != '\0') {
        OPSLET_LOGW("tls", "BUILTIN TLS: ignoring --tls-ca (CA verification unsupported)");
    }
    if (cli->tls_insecure) {
        OPSLET_LOGW("tls", "BUILTIN TLS: skipping server CA verification");
    }
#endif
    OPSLET_LOGI("cli", "target selected proto=%s target=%s timeout_ms=%u",
                cli_proto_name(cli->proto), cli_target_redacted(cli),
                (unsigned) cli->timeout_ms);
    return CLI_OK;
}

/* Resolve non-literal target hostname once via async OS getaddrinfo() and
 * cache numeric-IP connect URLs so Mongoose does not use 8.8.8.8. */
int cli_ensure_host_resolved(cli_client_t *cli, uint32_t timeout_ms,
                                    bool allow_sigint_cancel, cli_err_t *err) {
    struct mg_str host;
    uint64_t eff_timeout_ms;
    opslet_dns_req_t *req;

    if (cli->host_resolved) {
        return CLI_OK;
    }

    host = mg_url_host(cli->proto == CLI_PROTO_MQTT ? cli->mqtt_url : cli->http_base);
    if (host.len == 0u) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid --host URL: missing host");
        return CLI_E_PROTO;
    }

    eff_timeout_ms = (uint64_t) (timeout_ms > 0u ? timeout_ms
                                                 : (cli->timeout_ms > 0u ? cli->timeout_ms : 15000u));
    req = opslet_dns_start(host.buf, host.len, eff_timeout_ms);
    if (req == NULL) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to start host DNS resolution");
        return CLI_E_NET;
    }

    for (;;) {
        char ip[64];
        char derr[128];
        opslet_dns_state_t st;

        if (allow_sigint_cancel && cli_sigint_pending()) {
            opslet_dns_cancel(req);
            set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
            return CLI_E_INTERRUPTED;
        }

        st = opslet_dns_poll(req, pal_time_ms(), ip, sizeof(ip), derr, sizeof(derr));
        if (st == OPSLET_DNS_OK) {
            opslet_dns_cancel(req);
            if (cli->proto == CLI_PROTO_MQTT) {
                if (opslet_url_replace_host(cli->mqtt_url, ip,
                                            cli->connect_mqtt_url,
                                            sizeof(cli->connect_mqtt_url)) != 0) {
                    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                                "failed to build resolved target URL");
                    return CLI_E_NET;
                }
            } else if (opslet_url_replace_host(cli->http_base, ip,
                                               cli->connect_http_base,
                                               sizeof(cli->connect_http_base)) != 0 ||
                       opslet_url_replace_host(cli->ws_url, ip,
                                               cli->connect_ws_url,
                                               sizeof(cli->connect_ws_url)) != 0) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to build resolved target URL");
                return CLI_E_NET;
            }
            cli->host_resolved = true;
            OPSLET_LOGD("cli", "dns resolved target=%s ip=%s",
                        cli_target_redacted(cli), ip);
            return CLI_OK;
        }
        if (st == OPSLET_DNS_TIMEOUT) {
            opslet_dns_cancel(req);
            set_cli_err(err, OPSLET_ERR_TIMEOUT, derr[0] != '\0' ? derr : "DNS resolution timed out");
            return CLI_E_TIMEOUT;
        }
        if (st == OPSLET_DNS_ERR) {
            opslet_dns_cancel(req);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                        derr[0] != '\0' ? derr : "DNS lookup failed");
            return CLI_E_NET;
        }
        mg_mgr_poll(&cli->mgr, 10);
    }
}

void cli_invalidate_host_resolved(cli_client_t *cli) {
    struct mg_str host;
    if (cli == NULL || cli->use_custom_dns) {
        return;
    }
    host = mg_url_host(cli->proto == CLI_PROTO_MQTT ? cli->mqtt_url : cli->http_base);
    if (!opslet_dns_host_is_literal(host.buf, host.len)) {
        cli->host_resolved = false;
    }
}

int cli_build_connect_http_url(const cli_client_t *cli, const char *orig_url,
                                      char *out, size_t out_cap) {
    size_t base_len = strlen(cli->http_base);
    int n;

    if (strncmp(orig_url, cli->http_base, base_len) == 0) {
        n = opslet_snprintf(out, out_cap, "%s%s", cli->connect_http_base, orig_url + base_len);
    } else {
        n = opslet_snprintf(out, out_cap, "%s", orig_url);
    }
    if (n < 0 || (size_t) n >= out_cap) {
        return -1;
    }
    return 0;
}

void cli_client_free(cli_client_t *cli) {
    if (cli == NULL) {
        return;
    }
    if (cli->mqtt_conn != NULL) {
        if (cli->mqtt_broker_open && !cli->mqtt_conn->is_closing) {
            uint64_t deadline = pal_time_ms() + 100ULL;
            (void) opslet_mqtt_disconnect(cli->mqtt_conn);
            cli->mqtt_conn->pfn = NULL;
            cli->mqtt_conn->is_draining = 1;
            cli->mqtt_open = false;
            while (cli->mqtt_conn != NULL && pal_time_ms() < deadline) {
                mg_mgr_poll(&cli->mgr, 10);
            }
        }
        if (cli->mqtt_conn != NULL) {
            cli->mqtt_conn->fn_data = NULL;
            cli->mqtt_conn->is_closing = 1;
            cli->mqtt_conn = NULL;
        }
    }
    opslet_mqtt_ws_rx_reset(&cli->mqtt_ws_rx);
    opslet_sec_session_reset(&cli->mqtt_sec);
    opslet_sec_wipe(cli->mqtt_pass, sizeof(cli->mqtt_pass));
    if (cli->ws_conn != NULL) {
        cli->ws_conn->fn_data = NULL;
        cli->ws_conn->is_closing = 1;
        cli->ws_conn = NULL;
    }
    opslet_sec_session_reset(&cli->ws_sec);
    opslet_sec_wipe(cli->token, sizeof(cli->token));
    opslet_sec_wipe(cli->http_base, sizeof(cli->http_base));
    opslet_sec_wipe(cli->ws_url, sizeof(cli->ws_url));
    opslet_sec_wipe(cli->connect_http_base, sizeof(cli->connect_http_base));
    opslet_sec_wipe(cli->connect_ws_url, sizeof(cli->connect_ws_url));
    opslet_sec_wipe(cli->mqtt_url, sizeof(cli->mqtt_url));
    opslet_sec_wipe(cli->connect_mqtt_url, sizeof(cli->connect_mqtt_url));
    cli->ws_open = false;
    if (cli->mgr_inited) {
        mg_mgr_free(&cli->mgr);
        cli->mgr_inited = false;
    }
#if !OPSLET_TLS_NONE
    if (cli->tls_key_buf != NULL) {
        opslet_sec_wipe(cli->tls_key_buf, cli->tls_key_len);
    }
    free(cli->tls_ca_buf);
    free(cli->tls_cert_buf);
    free(cli->tls_key_buf);
    cli->tls_ca_buf = NULL;
    cli->tls_cert_buf = NULL;
    cli->tls_key_buf = NULL;
    cli->tls_ca_len = 0u;
    cli->tls_cert_len = 0u;
    cli->tls_key_len = 0u;
#endif
}

void cli_sec_expire_rekey(opslet_sec_session_t *sec, bool sec_ready, uint64_t now_ms) {
    if (sec_ready && sec->hs_in_flight &&
        now_ms >= sec->hs_started_ms &&
        (now_ms - sec->hs_started_ms) >= OPSLET_SEC_HANDSHAKE_TIMEOUT_MS) {
        sec->hs_in_flight = false;
        sec->hs_started_ms = 0u;
        opslet_sec_wipe(sec->hs_nonce_init, sizeof(sec->hs_nonce_init));
    }
}

void cli_client_tick(cli_client_t *cli) {
    if (cli == NULL) {
        return;
    }
    if (cli->proto == CLI_PROTO_MQTT && cli->mgr_inited) {
        mg_mgr_poll(&cli->mgr, 0);
        mqtt_poll_tick(cli);
        if (cli->mqtt_conn != NULL &&
            (cli->mqtt_conn->send.len > 0u || cli->mqtt_conn->is_closing)) {
            mg_mgr_poll(&cli->mgr, 0);
        }
    }
}

void cli_poll_events(cli_client_t *cli, int ms) {
    mg_mgr_poll(&cli->mgr, ms);
    mqtt_poll_tick(cli);
}

bool cli_stream_closed(const cli_client_t *cli) {
    if (cli->proto == CLI_PROTO_MQTT) {
        return cli->mqtt_closed_flag || cli->mqtt_conn == NULL;
    }
    return cli->ws_closed_flag || cli->ws_conn == NULL;
}

void cli_stream_clear_closed(cli_client_t *cli) {
    if (cli->proto == CLI_PROTO_MQTT) {
        cli->mqtt_closed_flag = false;
    } else {
        cli->ws_closed_flag = false;
    }
}

size_t cli_send_buf_len(const cli_client_t *cli) {
    if (cli->proto == CLI_PROTO_MQTT) {
        return (cli->mqtt_conn != NULL) ? cli->mqtt_conn->send.len : (size_t) -1;
    }
    return (cli->ws_conn != NULL) ? cli->ws_conn->send.len : (size_t) -1;
}

const char *cli_stream_proto_name(const cli_client_t *cli) {
    return (cli->proto == CLI_PROTO_MQTT) ? "mqtt" : "ws";
}

static bool prefer_ws_for_rpc(const cli_client_t *cli) {
    if (cli->proto == CLI_PROTO_WS || cli->proto == CLI_PROTO_MQTT) {
        return true;
    }
    if (cli->proto == CLI_PROTO_HTTP) {
        return false;
    }
    return cli->host_is_ws || cli->http_unavailable || cli->ws_open;
}

/* Dispatch a control-plane RPC over WS, MQTT, or HTTP according to --proto,
 * falling back transparently between WS and HTTP under --proto auto. */
static int cli_rpc_call_ex(cli_client_t *cli, const char *op, const char *data_json,
                           uint32_t timeout_ms, bool allow_sigint_cancel,
                           opslet_envelope_t *out_env, cli_err_t *err) {
    uint64_t start_ms = pal_time_ms();
    const char *used_proto;
    int rc;

    if (prefer_ws_for_rpc(cli)) {
        used_proto = (cli->proto == CLI_PROTO_MQTT) ? "mqtt" : "ws";
        rc = ws_rpc_call(cli, op, data_json, timeout_ms, allow_sigint_cancel, out_env, err);
        if (rc == CLI_INTERNAL_FALLBACK_HTTP && cli->proto == CLI_PROTO_AUTO && !cli->host_is_ws) {
            OPSLET_LOGW("cli", "websocket unavailable, falling back to HTTP op=%s target=%s",
                        op, cli_target_redacted(cli));
            cli->ws_unavailable = true;
            used_proto = "http";
            rc = http_rpc_call(cli, op, data_json, timeout_ms, allow_sigint_cancel, out_env, err);
        }
        OPSLET_LOGD("cli", "rpc op=%s proto=%s rtt_ms=%llu rc=%d", op, used_proto,
                    (unsigned long long) (pal_time_ms() - start_ms), rc);
        return (rc == CLI_INTERNAL_FALLBACK_HTTP || rc == CLI_INTERNAL_FALLBACK_WS) ? CLI_E_NET : rc;
    }

    used_proto = "http";
    rc = http_rpc_call(cli, op, data_json, timeout_ms, allow_sigint_cancel, out_env, err);
    if (rc == CLI_INTERNAL_FALLBACK_WS && cli->proto == CLI_PROTO_AUTO) {
        OPSLET_LOGW("cli", "http unavailable, falling back to WebSocket op=%s target=%s",
                    op, cli_target_redacted(cli));
        cli->http_unavailable = true;
        used_proto = "ws";
        rc = ws_rpc_call(cli, op, data_json, timeout_ms, allow_sigint_cancel, out_env, err);
    }
    OPSLET_LOGD("cli", "rpc op=%s proto=%s rtt_ms=%llu rc=%d", op, used_proto,
                (unsigned long long) (pal_time_ms() - start_ms), rc);
    return (rc == CLI_INTERNAL_FALLBACK_HTTP || rc == CLI_INTERNAL_FALLBACK_WS) ? CLI_E_NET : rc;
}

int cli_rpc_call(cli_client_t *cli, const char *op, const char *data_json,
                 uint32_t timeout_ms, opslet_envelope_t *out_env, cli_err_t *err) {
    return cli_rpc_call_ex(cli, op, data_json, timeout_ms, true, out_env, err);
}

int cli_task_log_fetch_timeout(cli_client_t *cli, const char *task_id,
                                      uint64_t offset, uint32_t limit, uint32_t timeout_ms,
                                      bool allow_sigint_cancel,
                                      opslet_envelope_t *out_env, cli_err_t *err) {
    uint32_t eff_timeout = (timeout_ms > 0u) ? timeout_ms : cli->timeout_ms;

    if (prefer_ws_for_rpc(cli)) {
        opslet_jbuf_t jb;
        char *data;
        int rc;
        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
        (void) opslet_jbuf_append_json_cstr(&jb, task_id);
        (void) opslet_jbuf_append_cstr(&jb, ",\"offset\":");
        (void) opslet_jbuf_append_u64(&jb, offset);
        (void) opslet_jbuf_append_cstr(&jb, ",\"limit\":");
        (void) opslet_jbuf_append_u64(&jb, limit);
        (void) opslet_jbuf_append_char(&jb, '}');
        data = opslet_jbuf_detach(&jb, NULL);
        if (data == NULL) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return CLI_E_PROTO;
        }
        rc = cli_rpc_call_ex(cli, "exec.log", data, eff_timeout, allow_sigint_cancel, out_env, err);
        free(data);
        return rc;
    }

    {
        char enc_id[192];
        char url[1024];
        int status = 0;
        char *body = NULL;
        size_t body_len = 0u;
        int rc;
        int n;

        if (url_encode(task_id, enc_id, sizeof(enc_id)) != 0) {
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid task_id");
            return CLI_E_PROTO;
        }
        n = opslet_snprintf(url, sizeof(url), "%s/v1/tasks/%s/log?offset=%llu&limit=%u",
                     cli->http_base, enc_id, (unsigned long long) offset, (unsigned) limit);
        if (n < 0 || (size_t) n >= sizeof(url)) {
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "task log URL too long");
            return CLI_E_PROTO;
        }

        rc = http_do_simple(cli, "GET", url, NULL, NULL, 0u, eff_timeout,
                            allow_sigint_cancel, &status, &body, &body_len, err);
        if (rc != CLI_OK) {
            return rc;
        }
        rc = parse_rpc_envelope_result(body, body_len, status, out_env, err);
        free(body);
        if (rc == CLI_INTERNAL_FALLBACK_WS && cli->proto == CLI_PROTO_AUTO) {
            cli->http_unavailable = true;
            return cli_task_log_fetch_timeout(cli, task_id, offset, limit, eff_timeout,
                                              allow_sigint_cancel, out_env, err);
        }
        return (rc == CLI_INTERNAL_FALLBACK_WS) ? CLI_E_NET : rc;
    }
}

int cli_task_log_fetch(cli_client_t *cli, const char *task_id, uint64_t offset, uint32_t limit,
                       opslet_envelope_t *out_env, cli_err_t *err) {
    return cli_task_log_fetch_timeout(cli, task_id, offset, limit, cli->timeout_ms,
                                      true, out_env, err);
}
