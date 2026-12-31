/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "dispatcher.h"
#include "opslet/config_defs.h"
#include "transport/http_ingress.h"
#include "test_util.h"

#if OPSLET_ENABLE_FILE_XFER && OPSLET_ENABLE_HTTP_SERVER
#include "file/file_http.h"
#endif

#include <stdlib.h>

/* Minimal deterministic stubs for agent symbols referenced by http_ingress.c.
 * Header validation (dispatcher_validate_http_headers) and Mongoose HTTP
 * parsing/replying are linked directly from real production sources. */
static const char *g_test_draining_reason = "reload in progress";

const char *dispatcher_draining_reason(void) {
    return g_test_draining_reason;
}

#if OPSLET_ENABLE_FILE_XFER && OPSLET_ENABLE_HTTP_SERVER
bool file_http_is_upload_seg_uri(struct mg_str uri, char *upload_id_out, size_t cap) {
    static const char k_prefix[] = "/v1/file/upload/";
    static const char k_suffix[] = "/seg";
    size_t prefix_len = sizeof(k_prefix) - 1u;
    size_t suffix_len = sizeof(k_suffix) - 1u;
    if (uri.buf == NULL || uri.len <= prefix_len + suffix_len) {
        return false;
    }
    if (memcmp(uri.buf, k_prefix, prefix_len) != 0 ||
        memcmp(uri.buf + uri.len - suffix_len, k_suffix, suffix_len) != 0) {
        return false;
    }
    if (upload_id_out != NULL && cap > 0u) {
        size_t id_len = uri.len - prefix_len - suffix_len;
        if (id_len >= cap) {
            id_len = cap - 1u;
        }
        memcpy(upload_id_out, uri.buf + prefix_len, id_len);
        upload_id_out[id_len] = '\0';
    }
    return true;
}
#endif

static void dummy_pfn(struct mg_connection *c, int ev, void *ev_data) {
    (void) c;
    (void) ev;
    (void) ev_data;
}

static void init_mock_conn(struct mg_connection *c) {
    memset(c, 0, sizeof(*c));
    c->id = 42u;
    c->pfn = dummy_pfn;
    c->pfn_data = (void *) (uintptr_t) 0x1234u;
    mg_iobuf_add(&c->recv, 0u, "pending", 7u);
}

static void free_mock_conn(struct mg_connection *c) {
    mg_iobuf_free(&c->recv);
    mg_iobuf_free(&c->send);
}

static http_ingress_policy_t make_ws_policy(bool draining) {
    http_ingress_policy_t p;
    memset(&p, 0, sizeof(p));
    p.ws_only = true;
    p.draining = draining;
    p.allow_file_put = false;
    p.allow_cors = false;
    p.max_body_size = 0u;
    return p;
}

static http_ingress_policy_t make_http_policy(bool draining, uint64_t max_body) {
    http_ingress_policy_t p;
    memset(&p, 0, sizeof(p));
    p.ws_only = false;
    p.draining = draining;
    p.allow_file_put = true;
    p.allow_cors = true;
    p.max_body_size = max_body;
    return p;
}

static bool send_contains(const struct mg_connection *c, const char *needle) {
    size_t nlen;
    if (c == NULL || c->send.buf == NULL || needle == NULL) {
        return false;
    }
    nlen = strlen(needle);
    if (nlen == 0u || c->send.len < nlen) {
        return false;
    }
    for (size_t i = 0u; i + nlen <= c->send.len; i++) {
        if (memcmp(c->send.buf + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

static void run_hdrs_msg_case(const char *case_name,
                              const http_ingress_policy_t *policy,
                              const struct mg_http_message *hm,
                              http_ingress_action_t expect_act,
                              const char *expect_status_line,
                              const char *expect_extra_hdr,
                              bool expect_file_put) {
    struct mg_connection c;
    http_ingress_req_t req;
    bool is_file_put = false;
    http_ingress_action_t act;

    init_mock_conn(&c);
    memset(&req, 0, sizeof(req));

    act = http_ingress_on_hdrs(&c, hm, policy, &req, &is_file_put);
    CHECK_MSG(act == expect_act, case_name);
    CHECK_MSG(is_file_put == expect_file_put, case_name);

    if (expect_act == HTTP_INGRESS_HANDLED) {
        CHECK_MSG(c.is_draining == 1u, case_name);
        CHECK_MSG(c.pfn == NULL, case_name);
        CHECK_MSG(c.pfn_data == NULL, case_name);
        CHECK_MSG(c.recv.len == 0u, case_name);
        CHECK_MSG(send_contains(&c, expect_status_line), case_name);
        CHECK_MSG(send_contains(&c, "Connection: close\r\n"), case_name);
        if (expect_extra_hdr != NULL) {
            CHECK_MSG(send_contains(&c, expect_extra_hdr), case_name);
        }
    } else if (expect_act == HTTP_INGRESS_PASS) {
        CHECK_MSG(c.is_draining == 0u, case_name);
        CHECK_MSG(c.pfn == dummy_pfn, case_name);
        CHECK_MSG(c.send.len == 0u, case_name);
        CHECK_MSG(req.hdr_done, case_name);
    }

    free_mock_conn(&c);
}

static void run_hdrs_case(const char *case_name,
                          const http_ingress_policy_t *policy,
                          const char *raw_req,
                          http_ingress_action_t expect_act,
                          const char *expect_status_line,
                          const char *expect_extra_hdr,
                          bool expect_file_put) {
    struct mg_http_message hm;
    int parsed;

    memset(&hm, 0, sizeof(hm));
    parsed = mg_http_parse(raw_req, strlen(raw_req), &hm);
    CHECK_MSG(parsed > 0, case_name);
    run_hdrs_msg_case(case_name, policy, &hm, expect_act,
                      expect_status_line, expect_extra_hdr, expect_file_put);
}

static void test_l1_service_and_conn_state(void) {
    http_ingress_policy_t ws_drain = make_ws_policy(true);
    http_ingress_policy_t http_drain = make_http_policy(true, 1024u);
    http_ingress_policy_t ws_ok = make_ws_policy(false);

    /* L1 draining takes precedence over malformed requests and routes */
    run_hdrs_case("L1 ws_only draining -> 503",
                  &ws_drain,
                  "POST /v1/rpc HTTP/1.1\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 503 ", NULL, false);
    run_hdrs_case("L1 http draining -> 503",
                  &http_drain,
                  "GET /v1/ws HTTP/1.0\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 503 ", NULL, false);

    /* Repeat MG_EV_HTTP_HDRS returns HTTP_INGRESS_REPEAT_HDRS without reply */
    {
        struct mg_connection c;
        struct mg_http_message hm;
        http_ingress_req_t req;
        const char *raw = "GET /v1/ws HTTP/1.1\r\nHost: x\r\n\r\n";

        init_mock_conn(&c);
        memset(&hm, 0, sizeof(hm));
        memset(&req, 0, sizeof(req));
        CHECK(mg_http_parse(raw, strlen(raw), &hm) > 0);
        CHECK_INT_EQ(http_ingress_on_hdrs(&c, &hm, &ws_ok, &req, NULL), HTTP_INGRESS_PASS);
        CHECK_INT_EQ(http_ingress_on_hdrs(&c, &hm, &ws_ok, &req, NULL), HTTP_INGRESS_REPEAT_HDRS);
        CHECK_U64_EQ(c.send.len, 0u);
        free_mock_conn(&c);
    }

    /* Already-upgraded / draining / closing connections are ignored */
    {
        struct mg_connection c;
        init_mock_conn(&c);
        c.is_websocket = 1u;
        CHECK(!http_ingress_allow_http_event(&c));
        c.is_websocket = 0u;
        c.is_draining = 1u;
        CHECK(!http_ingress_allow_http_event(&c));
        CHECK(c.pfn == NULL);
        CHECK_U64_EQ(c.recv.len, 0u);
        free_mock_conn(&c);

        init_mock_conn(&c);
        c.is_closing = 1u;
        CHECK(!http_ingress_allow_http_event(&c));
        CHECK(c.pfn == NULL);
        CHECK_U64_EQ(c.recv.len, 0u);
        free_mock_conn(&c);
    }
}

static void test_l2_protocol_syntax_and_framing(void) {
    http_ingress_policy_t ws_p = make_ws_policy(false);
    http_ingress_policy_t http_p = make_http_policy(false, 1024u);

    /* Response-line method must be rejected as 400 in both modes */
    run_hdrs_case("L2 ws_only HTTP/ method -> 400",
                  &ws_p,
                  "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);
    run_hdrs_case("L2 http HTTP/ method -> 400",
                  &http_p,
                  "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);

    /* Unsupported HTTP protocol version -> 400 (even on ws_only non-/v1/ws) */
    run_hdrs_case("L2 ws_only HTTP/2.0 -> 400",
                  &ws_p,
                  "POST /v1/rpc HTTP/2.0\r\nHost: x\r\nContent-Length: 2\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);

    /* Duplicate Content-Length / Transfer-Encoding / CL+TE / invalid CL -> 400.
     * Build mg_http_message directly so we test http_ingress +
     * dispatcher_validate_http_headers defense-in-depth independently of
     * Mongoose's own mg_http_parse() rejections. */
    {
        struct mg_http_message hm;

        memset(&hm, 0, sizeof(hm));
        hm.method = mg_str("POST");
        hm.uri = mg_str("/v1/rpc");
        hm.proto = mg_str("HTTP/1.1");
        hm.headers[0].name = mg_str("Content-Length");
        hm.headers[0].value = mg_str("2");
        hm.headers[1].name = mg_str("Content-Length");
        hm.headers[1].value = mg_str("2");
        run_hdrs_msg_case("L2 ws_only dup CL -> 400", &ws_p, &hm,
                          HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);

        memset(&hm, 0, sizeof(hm));
        hm.method = mg_str("POST");
        hm.uri = mg_str("/v1/rpc");
        hm.proto = mg_str("HTTP/1.1");
        hm.headers[0].name = mg_str("Content-Length");
        hm.headers[0].value = mg_str("2");
        hm.headers[1].name = mg_str("Transfer-Encoding");
        hm.headers[1].value = mg_str("chunked");
        run_hdrs_msg_case("L2 ws_only CL+TE -> 400", &ws_p, &hm,
                          HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);

        memset(&hm, 0, sizeof(hm));
        hm.method = mg_str("POST");
        hm.uri = mg_str("/v1/rpc");
        hm.proto = mg_str("HTTP/1.1");
        hm.headers[0].name = mg_str("Transfer-Encoding");
        hm.headers[0].value = mg_str("chunked");
        hm.headers[1].name = mg_str("Transfer-Encoding");
        hm.headers[1].value = mg_str("chunked");
        run_hdrs_msg_case("L2 http dup TE -> 400", &http_p, &hm,
                          HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);

        memset(&hm, 0, sizeof(hm));
        hm.method = mg_str("POST");
        hm.uri = mg_str("/v1/rpc");
        hm.proto = mg_str("HTTP/1.1");
        hm.headers[0].name = mg_str("Content-Length");
        hm.headers[0].value = mg_str("-5");
        run_hdrs_msg_case("L2 http negative CL -> 400", &http_p, &hm,
                          HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);

        hm.headers[0].value = mg_str("99999999999999999999999");
        run_hdrs_msg_case("L2 http overflow CL -> 400", &http_p, &hm,
                          HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);
    }
    run_hdrs_case("L2 http HTTP/1.0 + TE -> 400",
                  &http_p,
                  "POST /v1/rpc HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);
    run_hdrs_case("L2 http non-chunked TE -> 400",
                  &http_p,
                  "POST /v1/rpc HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);

    /* POST/PUT missing both CL and TE -> 411 in both ws_only and http modes */
    run_hdrs_case("L2 ws_only POST /v1/rpc no CL/TE -> 411",
                  &ws_p,
                  "POST /v1/rpc HTTP/1.1\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 411 ", NULL, false);
    run_hdrs_case("L2 ws_only POST /v1/ws no CL/TE -> 411",
                  &ws_p,
                  "POST /v1/ws HTTP/1.1\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 411 ", NULL, false);
    run_hdrs_case("L2 http PUT no CL/TE -> 411",
                  &http_p,
                  "PUT /v1/rpc HTTP/1.1\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 411 ", NULL, false);

    /* Header count >= MG_MAX_HTTP_HEADERS -> 431 */
    {
        char big_req[2048];
        size_t pos = 0u;
        int n = opslet_snprintf(big_req, sizeof(big_req), "GET /v1/rpc HTTP/1.1\r\n");
        CHECK(n > 0);
        pos = (size_t) n;
        for (size_t i = 0u; i < (size_t) MG_MAX_HTTP_HEADERS; i++) {
            int w = opslet_snprintf(big_req + pos, sizeof(big_req) - pos,
                                    "X-H-%u: v\r\n", (unsigned) i);
            CHECK(w > 0);
            pos += (size_t) w;
        }
        opslet_snprintf(big_req + pos, sizeof(big_req) - pos, "\r\n");
        run_hdrs_case("L2 ws_only too many headers -> 431",
                      &ws_p, big_req,
                      HTTP_INGRESS_HANDLED, "HTTP/1.1 431 ", NULL, false);
    }
}

static void test_l3_ws_only_policy_matrix(void) {
    http_ingress_policy_t ws_p = make_ws_policy(false);

    /* Non-/v1/ws valid HTTP requests MUST get 426 + Upgrade: websocket immediately */
    run_hdrs_case("L3 ws_only POST /v1/rpc with JSON body -> 426",
                  &ws_p,
                  "POST /v1/rpc HTTP/1.1\r\nHost: x\r\nContent-Length: 64\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 426 ", "Upgrade: websocket\r\n", false);
    run_hdrs_case("L3 ws_only POST /v1/file/upload/init large body -> 426",
                  &ws_p,
                  "POST /v1/file/upload/init HTTP/1.1\r\nHost: x\r\nContent-Length: 104857600\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 426 ", "Upgrade: websocket\r\n", false);
    run_hdrs_case("L3 ws_only POST /v1/rpc chunked -> 426",
                  &ws_p,
                  "POST /v1/rpc HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 426 ", "Upgrade: websocket\r\n", false);
    run_hdrs_case("L3 ws_only GET /v1/file -> 426",
                  &ws_p,
                  "GET /v1/file HTTP/1.1\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 426 ", "Upgrade: websocket\r\n", false);
    run_hdrs_case("L3 ws_only HTTP/1.0 GET /v1/rpc -> 426",
                  &ws_p,
                  "GET /v1/rpc HTTP/1.0\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 426 ", "Upgrade: websocket\r\n", false);

    /* /v1/ws with any body/TE or non-HTTP/1.1 MUST remain 400 Bad Request */
    run_hdrs_case("L3 ws_only GET /v1/ws with CL>0 -> 400",
                  &ws_p,
                  "GET /v1/ws HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);
    run_hdrs_case("L3 ws_only GET /v1/ws with chunked TE -> 400",
                  &ws_p,
                  "GET /v1/ws HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);
    run_hdrs_case("L3 ws_only GET /v1/ws HTTP/1.0 -> 400",
                  &ws_p,
                  "GET /v1/ws HTTP/1.0\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);

    /* Valid zero-body /v1/ws HTTP/1.1 passes to MG_EV_HTTP_MSG / upgrade handler */
    run_hdrs_case("L3 ws_only GET /v1/ws HTTP/1.1 -> PASS",
                  &ws_p,
                  "GET /v1/ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n",
                  HTTP_INGRESS_PASS, NULL, NULL, false);
    run_hdrs_case("L3 ws_only GET /v1/ws CL=0 -> PASS",
                  &ws_p,
                  "GET /v1/ws HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
                  HTTP_INGRESS_PASS, NULL, NULL, false);
}

static void test_l3_http_mode_policy_matrix(void) {
    http_ingress_policy_t http_p = make_http_policy(false, 1024u);

    run_hdrs_case("L3 http POST /v1/rpc within limit -> PASS",
                  &http_p,
                  "POST /v1/rpc HTTP/1.1\r\nHost: x\r\nContent-Length: 1024\r\n\r\n",
                  HTTP_INGRESS_PASS, NULL, NULL, false);
    run_hdrs_case("L3 http POST /v1/rpc over limit -> 413",
                  &http_p,
                  "POST /v1/rpc HTTP/1.1\r\nHost: x\r\nContent-Length: 1025\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 413 ", NULL, false);
#if OPSLET_ENABLE_FILE_XFER && OPSLET_ENABLE_HTTP_SERVER
    run_hdrs_case("L3 http PUT /v1/file/upload/id/seg over limit -> PASS file_put",
                  &http_p,
                  "PUT /v1/file/upload/up123/seg HTTP/1.1\r\nHost: x\r\nContent-Length: 8388608\r\n\r\n",
                  HTTP_INGRESS_PASS, NULL, NULL, true);
#endif
    run_hdrs_case("L3 http GET /v1/ws with body -> 400",
                  &http_p,
                  "GET /v1/ws HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);
    run_hdrs_case("L3 http GET /v1/ws HTTP/1.0 -> 400",
                  &http_p,
                  "GET /v1/ws HTTP/1.0\r\nHost: x\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);
    run_hdrs_case("L3 http OPTIONS with body (CORS) -> 400",
                  &http_p,
                  "OPTIONS /v1/rpc HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n",
                  HTTP_INGRESS_HANDLED, "HTTP/1.1 400 ", NULL, false);
}

static void test_on_msg_completeness_and_limits(void) {
    http_ingress_policy_t ws_p = make_ws_policy(false);
    http_ingress_policy_t http_p = make_http_policy(false, 16u);
    http_ingress_policy_t drain_p = make_http_policy(true, 16u);
    struct mg_connection c;
    struct mg_http_message hm;
    http_ingress_req_t req;

    /* Missing hdr_done -> 400 */
    init_mock_conn(&c);
    memset(&hm, 0, sizeof(hm));
    memset(&req, 0, sizeof(req));
    CHECK_INT_EQ(http_ingress_on_msg(&c, &hm, &http_p, &req), HTTP_INGRESS_HANDLED);
    CHECK(send_contains(&c, "HTTP/1.1 400 "));
    free_mock_conn(&c);

    /* Truncated body (CL mismatch on close) -> 400 */
    init_mock_conn(&c);
    memset(&hm, 0, sizeof(hm));
    memset(&req, 0, sizeof(req));
    req.hdr_done = true;
    req.has_cl = true;
    req.expected_cl = 10u;
    hm.body = mg_str("short");
    CHECK_INT_EQ(http_ingress_on_msg(&c, &hm, &http_p, &req), HTTP_INGRESS_HANDLED);
    CHECK(send_contains(&c, "HTTP/1.1 400 "));
    free_mock_conn(&c);

    /* Unexpected body without CL/TE -> 400 */
    init_mock_conn(&c);
    memset(&hm, 0, sizeof(hm));
    memset(&req, 0, sizeof(req));
    req.hdr_done = true;
    hm.body = mg_str("x");
    CHECK_INT_EQ(http_ingress_on_msg(&c, &hm, &http_p, &req), HTTP_INGRESS_HANDLED);
    CHECK(send_contains(&c, "HTTP/1.1 400 "));
    free_mock_conn(&c);

    /* ws_only non-empty body at msg stage -> 400 */
    init_mock_conn(&c);
    memset(&hm, 0, sizeof(hm));
    memset(&req, 0, sizeof(req));
    req.hdr_done = true;
    req.has_te = true;
    req.is_chunked = true;
    hm.body = mg_str("x");
    CHECK_INT_EQ(http_ingress_on_msg(&c, &hm, &ws_p, &req), HTTP_INGRESS_HANDLED);
    CHECK(send_contains(&c, "HTTP/1.1 400 "));
    free_mock_conn(&c);

    /* HTTP chunked body exceeding max_body_size -> 413 */
    init_mock_conn(&c);
    memset(&hm, 0, sizeof(hm));
    memset(&req, 0, sizeof(req));
    req.hdr_done = true;
    req.has_te = true;
    req.is_chunked = true;
    hm.body = mg_str("0123456789abcdefX");
    CHECK_INT_EQ(http_ingress_on_msg(&c, &hm, &http_p, &req), HTTP_INGRESS_HANDLED);
    CHECK(send_contains(&c, "HTTP/1.1 413 "));
    free_mock_conn(&c);

    /* Draining at msg stage -> 503 */
    init_mock_conn(&c);
    memset(&hm, 0, sizeof(hm));
    memset(&req, 0, sizeof(req));
    req.hdr_done = true;
    CHECK_INT_EQ(http_ingress_on_msg(&c, &hm, &drain_p, &req), HTTP_INGRESS_HANDLED);
    CHECK(send_contains(&c, "HTTP/1.1 503 "));
    free_mock_conn(&c);

    /* Matching CL within limit -> PASS and resets req */
    init_mock_conn(&c);
    memset(&hm, 0, sizeof(hm));
    memset(&req, 0, sizeof(req));
    req.hdr_done = true;
    req.has_cl = true;
    req.expected_cl = 5u;
    hm.body = mg_str("hello");
    CHECK_INT_EQ(http_ingress_on_msg(&c, &hm, &http_p, &req), HTTP_INGRESS_PASS);
    CHECK(!req.hdr_done);
    CHECK_U64_EQ(c.send.len, 0u);
    free_mock_conn(&c);
}

int main(void) {
    test_l1_service_and_conn_state();
    test_l2_protocol_syntax_and_framing();
    test_l3_ws_only_policy_matrix();
    test_l3_http_mode_policy_matrix();
    test_on_msg_completeness_and_limits();
    OPSLET_TEST_SUMMARY();
}
