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

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(_WIN32_WINNT) || (_WIN32_WINNT < 0x0600)
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#endif

#include "opslet/dns.h"
#include "opslet/pal.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OPSLET_DNS_DEFAULT_TIMEOUT_MS 5000ULL
#define OPSLET_DNS_MAX_CONCURRENT     8u

/* Async DNS request state shared between the caller (event loop) and the
 * detached resolver thread. Lifetime is jointly governed by worker_done and
 * caller_gone under mu so opslet_dns_cancel() never has to join a blocked
 * getaddrinfo() call; whichever side finishes last frees the struct. */
struct opslet_dns_req {
    pal_mutex_t *mu;
    char         host[256];
    uint64_t     deadline_ms;
    bool         worker_done;
    bool         caller_gone;
    int          status;
    char         ip[64];
    char         err[128];
};

/* Global cap on concurrent background getaddrinfo() worker threads */
#ifdef _WIN32
static INIT_ONCE g_dns_wsa_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK dns_wsa_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    WSADATA wsa;
    (void) once;
    (void) param;
    (void) ctx;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
}

static void dns_ensure_wsa(void) {
    (void) InitOnceExecuteOnce(&g_dns_wsa_once, dns_wsa_init_cb, NULL, NULL);
}

static volatile LONG g_dns_inflight = 0;

static bool dns_inflight_try_acquire(void) {
    for (;;) {
        LONG cur = g_dns_inflight;
        if (cur >= (LONG) OPSLET_DNS_MAX_CONCURRENT) {
            return false;
        }
        if (InterlockedCompareExchange(&g_dns_inflight, cur + 1, cur) == cur) {
            return true;
        }
    }
}

static void dns_inflight_release(void) {
    InterlockedDecrement(&g_dns_inflight);
}
#else
static pthread_mutex_t g_dns_inflight_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned int    g_dns_inflight = 0u;

static bool dns_inflight_try_acquire(void) {
    bool ok = false;
    pthread_mutex_lock(&g_dns_inflight_mu);
    if (g_dns_inflight < OPSLET_DNS_MAX_CONCURRENT) {
        g_dns_inflight++;
        ok = true;
    }
    pthread_mutex_unlock(&g_dns_inflight_mu);
    return ok;
}

static void dns_inflight_release(void) {
    pthread_mutex_lock(&g_dns_inflight_mu);
    if (g_dns_inflight > 0u) {
        g_dns_inflight--;
    }
    pthread_mutex_unlock(&g_dns_inflight_mu);
}

static void dns_ensure_wsa(void) {
}
#endif

static void dns_copy_str(char *dst, size_t cap, const char *src) {
    size_t len;
    if (dst == NULL || cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= cap) {
        len = cap - 1u;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static bool is_localhost_slice(const char *s, size_t len) {
    static const char kLocal[] = "localhost";
    size_t i;
    if (len != 9u) {
        return false;
    }
    for (i = 0u; i < 9u; i++) {
        if (tolower((unsigned char) s[i]) != kLocal[i]) {
            return false;
        }
    }
    return true;
}

static bool parse_port_str(const char *s, uint16_t *out_port) {
    unsigned long v = 0UL;
    size_t i;
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    for (i = 0u; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char) s[i])) {
            return false;
        }
        v = v * 10UL + (unsigned long) (s[i] - '0');
        if (v > 65535UL) {
            return false;
        }
    }
    if (v == 0UL || v > 65535UL) {
        return false;
    }
    *out_port = (uint16_t) v;
    return true;
}

/* Normalize an explicit DNS server string into "udp://IP:port" (or "udp://[IPv6]:port").
 * Rejects control characters, hostnames, paths, and unbracketed IPv6 literals. */
int opslet_dns_normalize_server(const char *raw, char *out, size_t out_cap) {
    const char *p;
    const char *scheme_sep;
    char host_buf[128];
    uint16_t port = 53u;
    bool is_ip6 = false;
    size_t i;
    int n;

    if (out != NULL && out_cap == 0u) {
        return -1;
    }

    if (raw == NULL || raw[0] == '\0') {
        if (out != NULL) {
            out[0] = '\0';
        }
        return 0;
    }

    dns_ensure_wsa();

    for (i = 0u; raw[i] != '\0'; i++) {
        unsigned char c = (unsigned char) raw[i];
        if (c <= 0x20u || c == 0x7Fu) {
            return -1;
        }
    }

    p = raw;
    scheme_sep = strstr(p, "://");
    if (scheme_sep != NULL) {
        if ((size_t) (scheme_sep - p) != 3u || memcmp(p, "udp", 3u) != 0) {
            return -1;
        }
        p = scheme_sep + 3u;
    }

    if (*p == '\0' || strchr(p, '/') != NULL) {
        return -1;
    }

    if (*p == '[') {
#if MG_ENABLE_IPV6
        const char *rb = strchr(p + 1, ']');
        size_t hlen;
        struct in6_addr addr6;
        if (rb == NULL) {
            return -1;
        }
        hlen = (size_t) (rb - (p + 1));
        if (hlen == 0u || hlen >= sizeof(host_buf)) {
            return -1;
        }
        memcpy(host_buf, p + 1, hlen);
        host_buf[hlen] = '\0';
        if (inet_pton(AF_INET6, host_buf, &addr6) != 1) {
            return -1;
        }
        if (rb[1] == ':') {
            if (!parse_port_str(rb + 2, &port)) {
                return -1;
            }
        } else if (rb[1] != '\0') {
            return -1;
        }
        is_ip6 = true;
#else
        return -1;
#endif
    } else {
        const char *colon = strchr(p, ':');
        size_t hlen;
        struct in_addr addr4;
        if (colon != NULL) {
            if (strchr(colon + 1, ':') != NULL) {
                /* Bare IPv6 without brackets is rejected */
                return -1;
            }
            hlen = (size_t) (colon - p);
            if (!parse_port_str(colon + 1, &port)) {
                return -1;
            }
        } else {
            hlen = strlen(p);
        }
        if (hlen == 0u || hlen >= sizeof(host_buf)) {
            return -1;
        }
        memcpy(host_buf, p, hlen);
        host_buf[hlen] = '\0';
        if (inet_pton(AF_INET, host_buf, &addr4) != 1) {
            return -1;
        }
    }

    if (out != NULL) {
        if (is_ip6) {
            n = snprintf(out, out_cap, "udp://[%s]:%u", host_buf, (unsigned) port);
        } else {
            n = snprintf(out, out_cap, "udp://%s:%u", host_buf, (unsigned) port);
        }
        out[out_cap - 1u] = '\0';
        if (n < 0 || (size_t) n >= out_cap) {
            return -1;
        }
    }
    return 0;
}

int opslet_mgr_apply_dns(struct mg_mgr *mgr, const char *dns_opt,
                         char *url_buf, size_t url_cap) {
    if (mgr == NULL) {
        return -1;
    }

    /* Always clear Mongoose's hardcoded 8.8.8.8 / Google IPv6 DNS defaults */
    mgr->dns4.url = NULL;
    mgr->dns6.url = NULL;
    mgr->use_dns6 = false;

    if (dns_opt == NULL || dns_opt[0] == '\0') {
        if (url_buf != NULL && url_cap > 0u) {
            url_buf[0] = '\0';
        }
        return 0;
    }

    if (url_buf == NULL || url_cap == 0u) {
        return -1;
    }
    if (opslet_dns_normalize_server(dns_opt, url_buf, url_cap) != 0) {
        return -1;
    }

    if (strncmp(url_buf, "udp://[", 7u) == 0) {
        mgr->dns6.url = url_buf;
        mgr->use_dns6 = true;
    } else {
        mgr->dns4.url = url_buf;
    }
    return 0;
}

bool opslet_dns_host_is_literal(const char *host, size_t host_len) {
    char buf[128];
    struct in_addr addr4;
#if MG_ENABLE_IPV6
    struct in6_addr addr6;
#endif

    if (host == NULL || host_len == 0u) {
        return false;
    }
    if (is_localhost_slice(host, host_len)) {
        return true;
    }
    if (host_len >= 2u && host[0] == '[' && host[host_len - 1u] == ']') {
        host++;
        host_len -= 2u;
    }
    if (host_len == 0u || host_len >= sizeof(buf)) {
        return false;
    }
    memcpy(buf, host, host_len);
    buf[host_len] = '\0';

    dns_ensure_wsa();
    if (inet_pton(AF_INET, buf, &addr4) == 1) {
        return true;
    }
#if MG_ENABLE_IPV6
    if (inet_pton(AF_INET6, buf, &addr6) == 1) {
        return true;
    }
#endif
    return false;
}

/* Replace only the host subcomponent of orig_url while keeping scheme, optional
 * userinfo@, port, path, query, and fragment intact. */
int opslet_url_replace_host(const char *orig_url, const char *resolved_ip,
                            char *out_url, size_t out_cap) {
    const char *sep;
    const char *auth_start;
    const char *auth_end;
    const char *at;
    const char *host_start;
    const char *host_end;
    const char *p;
    bool ip_is_v6;
    size_t prefix_len;
    size_t ip_len;
    size_t tail_len;
    size_t need;

    if (orig_url == NULL || resolved_ip == NULL || resolved_ip[0] == '\0' ||
        out_url == NULL || out_cap == 0u) {
        return -1;
    }
    for (p = resolved_ip; *p != '\0'; p++) {
        unsigned char c = (unsigned char) *p;
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F') || c == '.' || c == ':';
        if (!ok) {
            return -1;
        }
    }

    sep = strstr(orig_url, "://");
    if (sep == NULL) {
        return -1;
    }
    auth_start = sep + 3;

    auth_end = auth_start;
    while (*auth_end != '\0' && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') {
        auth_end++;
    }
    if (auth_end == auth_start) {
        return -1;
    }

    /* Skip optional userinfo@ */
    at = NULL;
    for (p = auth_start; p < auth_end; p++) {
        if (*p == '@') {
            at = p;
        }
    }
    host_start = (at != NULL) ? (at + 1) : auth_start;
    if (host_start >= auth_end) {
        return -1;
    }

    if (*host_start == '[') {
        const char *rb = (const char *) memchr(host_start + 1, ']',
                                               (size_t) (auth_end - (host_start + 1)));
        if (rb == NULL || rb == host_start + 1) {
            return -1;
        }
        host_end = rb + 1;
        if (host_end != auth_end && *host_end != ':') {
            return -1;
        }
    } else {
        const char *colon = (const char *) memchr(host_start, ':',
                                                  (size_t) (auth_end - host_start));
        host_end = (colon != NULL) ? colon : auth_end;
        if (host_end == host_start) {
            return -1;
        }
    }

    ip_is_v6 = (strchr(resolved_ip, ':') != NULL);
    prefix_len = (size_t) (host_start - orig_url);
    ip_len = strlen(resolved_ip);
    tail_len = strlen(host_end);
    need = prefix_len + ip_len + (ip_is_v6 ? 2u : 0u) + tail_len + 1u;
    if (need > out_cap) {
        return -1;
    }

    memcpy(out_url, orig_url, prefix_len);
    {
        size_t pos = prefix_len;
        if (ip_is_v6) {
            out_url[pos++] = '[';
        }
        memcpy(out_url + pos, resolved_ip, ip_len);
        pos += ip_len;
        if (ip_is_v6) {
            out_url[pos++] = ']';
        }
        memcpy(out_url + pos, host_end, tail_len + 1u);
    }
    return 0;
}

int opslet_url_host_header(const char *url, char *out, size_t out_cap) {
    struct mg_str host;
    unsigned short port;
    unsigned short def_port;
    int n;

    if (url == NULL || out == NULL || out_cap == 0u) {
        return -1;
    }
    host = mg_url_host(url);
    if (host.len == 0u) {
        out[0] = '\0';
        return -1;
    }
    port = mg_url_port(url);
    def_port = mg_url_is_ssl(url) ? 443u : 80u;
    if (port != 0u && port != def_port) {
        n = snprintf(out, out_cap, "%.*s:%u", (int) host.len, host.buf, (unsigned) port);
    } else {
        n = snprintf(out, out_cap, "%.*s", (int) host.len, host.buf);
    }
    if (n < 0 || (size_t) n >= out_cap) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

/* Worker thread body: performs blocking getaddrinfo(), publishes the first
 * usable IPv4 (or IPv6 fallback) result under mu, releases the global inflight
 * slot, and self-frees if the caller already cancelled. */
static void dns_run_resolve(opslet_dns_req_t *req) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    int rc;
    int final_status = OPSLET_DNS_ERR;
    char resolved_ip[64];
    char err_msg[128];
    bool should_free = false;

    resolved_ip[0] = '\0';
    err_msg[0] = '\0';

    memset(&hints, 0, sizeof(hints));
#if MG_ENABLE_IPV6
    hints.ai_family = AF_UNSPEC;
#else
    hints.ai_family = AF_INET;
#endif
    hints.ai_socktype = SOCK_STREAM;

    rc = getaddrinfo(req->host, NULL, &hints, &res);
    if (rc == 0 && res != NULL) {
        const struct addrinfo *ai;
        const struct addrinfo *chosen = NULL;

        /* Prefer IPv4 when AF_UNSPEC returns both families */
        for (ai = res; ai != NULL; ai = ai->ai_next) {
            if (ai->ai_family == AF_INET) {
                chosen = ai;
                break;
            }
#if MG_ENABLE_IPV6
            if (chosen == NULL && ai->ai_family == AF_INET6) {
                chosen = ai;
            }
#endif
        }

        if (chosen != NULL) {
            const void *src_addr = NULL;
            if (chosen->ai_family == AF_INET) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *) chosen->ai_addr;
                src_addr = &sin->sin_addr;
            }
#if MG_ENABLE_IPV6
            else if (chosen->ai_family == AF_INET6) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) chosen->ai_addr;
                src_addr = &sin6->sin6_addr;
            }
#endif
            if (src_addr != NULL &&
#ifdef _WIN32
                inet_ntop(chosen->ai_family, (PVOID) src_addr, resolved_ip, sizeof(resolved_ip)) != NULL
#else
                inet_ntop(chosen->ai_family, src_addr, resolved_ip, sizeof(resolved_ip)) != NULL
#endif
            ) {
                final_status = OPSLET_DNS_OK;
            } else {
                snprintf(err_msg, sizeof(err_msg), "failed to format resolved IP for '%.80s'",
                         req->host);
                err_msg[sizeof(err_msg) - 1u] = '\0';
            }
        } else {
            snprintf(err_msg, sizeof(err_msg), "no usable IP address for '%.80s'", req->host);
            err_msg[sizeof(err_msg) - 1u] = '\0';
        }
        freeaddrinfo(res);
    } else {
#ifdef _WIN32
        snprintf(err_msg, sizeof(err_msg), "DNS lookup failed for '%.80s' (err %d)",
                 req->host, rc);
        err_msg[sizeof(err_msg) - 1u] = '\0';
#else
        const char *gerr = gai_strerror(rc);
        snprintf(err_msg, sizeof(err_msg), "DNS lookup failed for '%.80s': %s",
                 req->host, gerr != NULL ? gerr : "unknown error");
        err_msg[sizeof(err_msg) - 1u] = '\0';
#endif
    }

    pal_mutex_lock(req->mu);
    req->status = final_status;
    if (final_status == OPSLET_DNS_OK) {
        dns_copy_str(req->ip, sizeof(req->ip), resolved_ip);
    } else {
        dns_copy_str(req->err, sizeof(req->err), err_msg);
    }
    req->worker_done = true;
    should_free = req->caller_gone;
    pal_mutex_unlock(req->mu);

    dns_inflight_release();

    if (should_free) {
        pal_mutex_destroy(req->mu);
        free(req);
    }
}

#ifdef _WIN32
static unsigned __stdcall dns_worker_entry(void *arg) {
    dns_run_resolve((opslet_dns_req_t *) arg);
    return 0u;
}
#else
static void *dns_worker_entry(void *arg) {
    dns_run_resolve((opslet_dns_req_t *) arg);
    return NULL;
}
#endif

opslet_dns_req_t *opslet_dns_start(const char *host, size_t host_len, uint64_t timeout_ms) {
    opslet_dns_req_t *req;

    if (host == NULL || host_len == 0u || host_len >= sizeof(req->host)) {
        return NULL;
    }

    req = (opslet_dns_req_t *) calloc(1u, sizeof(*req));
    if (req == NULL) {
        return NULL;
    }

    /* Fast path: IP literal or localhost needs zero threads */
    if (opslet_dns_host_is_literal(host, host_len)) {
        if (is_localhost_slice(host, host_len)) {
            dns_copy_str(req->ip, sizeof(req->ip), "127.0.0.1");
        } else {
            const char *s = host;
            size_t slen = host_len;
            if (slen >= 2u && s[0] == '[' && s[slen - 1u] == ']') {
                s++;
                slen -= 2u;
            }
            if (slen >= sizeof(req->ip)) {
                free(req);
                return NULL;
            }
            memcpy(req->ip, s, slen);
            req->ip[slen] = '\0';
        }
        req->worker_done = true;
        req->status = OPSLET_DNS_OK;
        return req;
    }

    memcpy(req->host, host, host_len);
    req->host[host_len] = '\0';
    {
        uint64_t now_ms = pal_time_ms();
        uint64_t eff_ms = (timeout_ms > 0ULL) ? timeout_ms : OPSLET_DNS_DEFAULT_TIMEOUT_MS;
        req->deadline_ms = (eff_ms > UINT64_MAX - now_ms) ? UINT64_MAX : (now_ms + eff_ms);
    }

    dns_ensure_wsa();

    if (!dns_inflight_try_acquire()) {
        req->worker_done = true;
        req->status = OPSLET_DNS_ERR;
        dns_copy_str(req->err, sizeof(req->err), "too many concurrent DNS lookups");
        return req;
    }

    if (pal_mutex_init(&req->mu) != 0) {
        dns_inflight_release();
        free(req);
        return NULL;
    }

#ifdef _WIN32
    {
        uintptr_t h = _beginthreadex(NULL, 0u, dns_worker_entry, req, 0u, NULL);
        if (h == 0u) {
            dns_inflight_release();
            pal_mutex_destroy(req->mu);
            req->mu = NULL;
            req->worker_done = true;
            req->status = OPSLET_DNS_ERR;
            dns_copy_str(req->err, sizeof(req->err), "failed to start DNS resolver thread");
            return req;
        }
        CloseHandle((HANDLE) h);
    }
#else
    {
        pthread_t tid;
        pthread_attr_t attr;
        int prc;
        if (pthread_attr_init(&attr) != 0) {
            dns_inflight_release();
            pal_mutex_destroy(req->mu);
            req->mu = NULL;
            req->worker_done = true;
            req->status = OPSLET_DNS_ERR;
            dns_copy_str(req->err, sizeof(req->err), "failed to init DNS thread attributes");
            return req;
        }
        (void) pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        prc = pthread_create(&tid, &attr, dns_worker_entry, req);
        (void) pthread_attr_destroy(&attr);
        if (prc != 0) {
            dns_inflight_release();
            pal_mutex_destroy(req->mu);
            req->mu = NULL;
            req->worker_done = true;
            req->status = OPSLET_DNS_ERR;
            dns_copy_str(req->err, sizeof(req->err), "failed to start DNS resolver thread");
            return req;
        }
    }
#endif

    return req;
}

opslet_dns_state_t opslet_dns_poll(opslet_dns_req_t *req, uint64_t now_ms,
                                   char *ip_out, size_t ip_cap,
                                   char *err_out, size_t err_cap) {
    opslet_dns_state_t st = OPSLET_DNS_PENDING;

    if (req == NULL) {
        dns_copy_str(err_out, err_cap, "invalid DNS request");
        return OPSLET_DNS_ERR;
    }

    if (req->mu == NULL) {
        if (req->status == OPSLET_DNS_OK) {
            dns_copy_str(ip_out, ip_cap, req->ip);
            return OPSLET_DNS_OK;
        }
        dns_copy_str(err_out, err_cap, req->err[0] != '\0' ? req->err : "DNS lookup failed");
        return OPSLET_DNS_ERR;
    }

    pal_mutex_lock(req->mu);
    if (req->worker_done) {
        if (req->status == OPSLET_DNS_OK) {
            dns_copy_str(ip_out, ip_cap, req->ip);
            st = OPSLET_DNS_OK;
        } else {
            dns_copy_str(err_out, err_cap, req->err[0] != '\0' ? req->err : "DNS lookup failed");
            st = OPSLET_DNS_ERR;
        }
    } else if (now_ms >= req->deadline_ms) {
        dns_copy_str(err_out, err_cap, "DNS resolution timed out");
        st = OPSLET_DNS_TIMEOUT;
    }
    pal_mutex_unlock(req->mu);
    return st;
}

void opslet_dns_cancel(opslet_dns_req_t *req) {
    bool done;

    if (req == NULL) {
        return;
    }
    if (req->mu == NULL) {
        free(req);
        return;
    }

    /* Signal cancellation without blocking on getaddrinfo(); free immediately
     * only if the worker has already published its result. */
    pal_mutex_lock(req->mu);
    req->caller_gone = true;
    done = req->worker_done;
    pal_mutex_unlock(req->mu);

    if (done) {
        pal_mutex_destroy(req->mu);
        free(req);
    }
}

static const unsigned char *find_subbytes(const unsigned char *hay, size_t hay_len,
                                          const char *needle, size_t needle_len) {
    size_t i;
    if (needle_len == 0u || hay_len < needle_len) {
        return NULL;
    }
    for (i = 0u; i + needle_len <= hay_len; i++) {
        if (memcmp(hay + i, needle, needle_len) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

/* Connect a WebSocket via Mongoose and rewrite its queued "Host:" header
 * before mg_mgr_poll() flushes bytes. Needed when connect_url was rewritten
 * to a resolved numeric IP so virtual-host routing and SNI/HTTP Host match. */
struct mg_connection *opslet_ws_connect(struct mg_mgr *mgr,
                                        const char *connect_url,
                                        const char *orig_host,
                                        mg_event_handler_t fn,
                                        void *fn_data,
                                        const char *fmt, ...) {
    char stack_hdrs[1024];
    char auto_host[300];
    char *heap_hdrs = NULL;
    const char *extra = NULL;
    const char *target_host = NULL;
    struct mg_connection *c;

    if (orig_host != NULL && orig_host[0] != '\0') {
        target_host = orig_host;
    } else if (connect_url != NULL &&
               opslet_url_host_header(connect_url, auto_host, sizeof(auto_host)) == 0) {
        target_host = auto_host;
    }

    if (target_host != NULL &&
        (strchr(target_host, '\r') != NULL || strchr(target_host, '\n') != NULL)) {
        return NULL;
    }

    if (fmt != NULL && fmt[0] != '\0') {
        va_list ap;
        va_list ap2;
        int need;

        va_start(ap, fmt);
        va_copy(ap2, ap);
#ifdef _WIN32
        need = _vscprintf(fmt, ap);
        va_end(ap);
        if (need < 0) {
            va_end(ap2);
            return NULL;
        }
        if ((size_t) need < sizeof(stack_hdrs)) {
            (void) _vsnprintf(stack_hdrs, sizeof(stack_hdrs), fmt, ap2);
            stack_hdrs[need] = '\0';
            extra = stack_hdrs;
        } else {
            heap_hdrs = (char *) malloc((size_t) need + 1u);
            if (heap_hdrs == NULL) {
                va_end(ap2);
                return NULL;
            }
            (void) _vsnprintf(heap_hdrs, (size_t) need + 1u, fmt, ap2);
            heap_hdrs[need] = '\0';
            extra = heap_hdrs;
        }
#else
        need = vsnprintf(stack_hdrs, sizeof(stack_hdrs), fmt, ap);
        va_end(ap);

        if (need < 0) {
            va_end(ap2);
            return NULL;
        }
        if ((size_t) need < sizeof(stack_hdrs)) {
            extra = stack_hdrs;
        } else {
            heap_hdrs = (char *) malloc((size_t) need + 1u);
            if (heap_hdrs == NULL) {
                va_end(ap2);
                return NULL;
            }
            vsnprintf(heap_hdrs, (size_t) need + 1u, fmt, ap2);
            extra = heap_hdrs;
        }
#endif
        va_end(ap2);
    }

    if (extra != NULL && extra[0] != '\0') {
        c = mg_ws_connect(mgr, connect_url, fn, fn_data, "%s", extra);
    } else {
        c = mg_ws_connect(mgr, connect_url, fn, fn_data, NULL);
    }
    free(heap_hdrs);

    if (c == NULL || target_host == NULL || target_host[0] == '\0') {
        return c;
    }

    /* Patch buffered "Host: <connect_host>\r\n" -> "Host: <target_host>\r\n" before socket flush */
    {
        static const char kHostKey[] = "\r\nHost: ";
        const unsigned char *hdr = find_subbytes(c->send.buf, c->send.len, kHostKey, 8u);
        if (hdr != NULL) {
            size_t val_ofs = (size_t) (hdr - c->send.buf) + 8u;
            const unsigned char *eol = find_subbytes(c->send.buf + val_ofs,
                                                     c->send.len - val_ofs, "\r\n", 2u);
            if (eol != NULL) {
                size_t old_len = (size_t) (eol - (c->send.buf + val_ofs));
                size_t new_len = strlen(target_host);
                if (old_len != new_len ||
                    memcmp(c->send.buf + val_ofs, target_host, new_len) != 0) {
                    mg_iobuf_del(&c->send, val_ofs, old_len);
                    if (mg_iobuf_add(&c->send, val_ofs, target_host, new_len) != new_len) {
                        c->fn = NULL;
                        c->fn_data = NULL;
                        c->send.len = 0u;
                        c->is_closing = 1;
                        return NULL;
                    }
                }
            }
        }
    }

    return c;
}
