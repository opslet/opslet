/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_DNS_H
#define OPSLET_DNS_H

#include "mongoose.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Normalize and validate an explicit DNS server override option.
 * Accepted inputs:
 *   - NULL or ""             -> clears out (use OS host resolver), returns 0
 *   - "127.0.0.11"           -> "udp://127.0.0.11:53"
 *   - "10.0.0.2:5353"        -> "udp://10.0.0.2:5353"
 *   - "udp://127.0.0.11"     -> "udp://127.0.0.11:53"
 *   - "udp://127.0.0.11:53"  -> "udp://127.0.0.11:53"
 * Host must be a numeric IP literal (IPv4, or [IPv6] when MG_ENABLE_IPV6=1).
 * Returns 0 on success, -1 on invalid format. */
int opslet_dns_normalize_server(const char *raw, char *out, size_t out_cap);

/* Apply DNS policy to an initialized mg_mgr.
 * - Always clears Mongoose's hardcoded 8.8.8.8 / 2001:4860:4860::8888 defaults.
 * - If dns_opt is non-empty, normalizes into url_buf (must outlive mgr) and sets
 *   mgr->dns4.url (or mgr->dns6.url + use_dns6 for IPv6).
 * Returns 0 on success, -1 on invalid dns_opt or buffer error. */
int opslet_mgr_apply_dns(struct mg_mgr *mgr, const char *dns_opt,
                         char *url_buf, size_t url_cap);

/* Returns true if host is an IP literal (IPv4, or IPv6 when MG_ENABLE_IPV6=1)
 * or "localhost" (case-insensitive), requiring no background DNS lookup. */
bool opslet_dns_host_is_literal(const char *host, size_t host_len);

/* Replace the host component of orig_url with resolved_ip, preserving scheme,
 * userinfo, port, path, query, and fragment. IPv6 addresses are wrapped in [].
 * Returns 0 on success, -1 on malformed URL or insufficient out_cap. */
int opslet_url_replace_host(const char *orig_url, const char *resolved_ip,
                            char *out_url, size_t out_cap);

/* Format HTTP/WebSocket Host header value from url ("host" or "host:port"
 * when the URL uses a non-default port for its scheme; preserves IPv6 []).
 * Returns 0 on success, -1 on malformed URL or insufficient out_cap. */
int opslet_url_host_header(const char *url, char *out, size_t out_cap);

/* Asynchronous OS host resolver (threaded getaddrinfo) */
typedef enum {
    OPSLET_DNS_PENDING = 0,
    OPSLET_DNS_OK      = 1,
    OPSLET_DNS_ERR     = -1,
    OPSLET_DNS_TIMEOUT = -2,
} opslet_dns_state_t;

typedef struct opslet_dns_req opslet_dns_req_t;

/* Start non-blocking host resolution via OS getaddrinfo().
 * If host is already an IP literal or "localhost", completes immediately with
 * zero thread creation. timeout_ms == 0 defaults to 5000 ms.
 * Returns NULL only on invalid arguments or OOM. */
opslet_dns_req_t *opslet_dns_start(const char *host, size_t host_len, uint64_t timeout_ms);

/* Non-blocking poll from the main event loop.
 * On OPSLET_DNS_OK, writes textual IP to ip_out.
 * On OPSLET_DNS_ERR or OPSLET_DNS_TIMEOUT, writes reason to err_out. */
opslet_dns_state_t opslet_dns_poll(opslet_dns_req_t *req, uint64_t now_ms,
                                   char *ip_out, size_t ip_cap,
                                   char *err_out, size_t err_cap);

/* Cancel and release handle without blocking on a potentially stuck worker thread. */
void opslet_dns_cancel(opslet_dns_req_t *req);

/* Wrapper around mg_ws_connect() that patches the buffered HTTP "Host:" header
 * to orig_host (or connect_url's host[:non-default-port] when orig_host is
 * NULL/empty) before any bytes are sent, preserving virtual-host routing and
 * non-default ports. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 6, 7)))
#endif
struct mg_connection *opslet_ws_connect(struct mg_mgr *mgr,
                                        const char *connect_url,
                                        const char *orig_host,
                                        mg_event_handler_t fn,
                                        void *fn_data,
                                        const char *fmt, ...);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_DNS_H */
