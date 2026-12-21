/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/sec.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
    } \
} while (0)

#define CHECK_INT_EQ(a, b) do { \
    long long _a = (long long) (a); \
    long long _b = (long long) (b); \
    g_checks++; \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                __FILE__, __LINE__, #a, _a, #b, _b); \
        g_failures++; \
    } \
} while (0)

#define CHECK_U64_EQ(a, b) do { \
    uint64_t _a = (uint64_t) (a); \
    uint64_t _b = (uint64_t) (b); \
    g_checks++; \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: %s (%llu) != %s (%llu)\n", \
                __FILE__, __LINE__, #a, (unsigned long long) _a, \
                #b, (unsigned long long) _b); \
        g_failures++; \
    } \
} while (0)

static void test_validators(void) {
    char ctrl64[65];
    char ctrl65[66];
    char node127[128];
    char node128[129];
    char prefix127[128];
    char prefix128[129];

    memset(ctrl64, 'a', 64);
    ctrl64[64] = '\0';
    memset(ctrl65, 'a', 65);
    ctrl65[65] = '\0';
    memset(node127, 'n', 127);
    node127[127] = '\0';
    memset(node128, 'n', 128);
    node128[128] = '\0';
    memset(prefix127, 'p', 127);
    prefix127[127] = '\0';
    memset(prefix128, 'p', 128);
    prefix128[128] = '\0';

    /* ctrl_id: 1..64, [A-Za-z0-9._-] */
    CHECK(opslet_sec_valid_ctrl_id("c-4f8a9c01e2b37d6510aa98ef", 26));
    CHECK(opslet_sec_valid_ctrl_id("A_z.0-9", 7));
    CHECK(opslet_sec_valid_ctrl_id(ctrl64, 64));
    CHECK(!opslet_sec_valid_ctrl_id(NULL, 1));
    CHECK(!opslet_sec_valid_ctrl_id("", 0));
    CHECK(!opslet_sec_valid_ctrl_id(ctrl65, 65));
    CHECK(!opslet_sec_valid_ctrl_id("a/b", 3));
    CHECK(!opslet_sec_valid_ctrl_id("a+b", 3));
    CHECK(!opslet_sec_valid_ctrl_id("a#b", 3));
    CHECK(!opslet_sec_valid_ctrl_id("a:b", 3));
    CHECK(!opslet_sec_valid_ctrl_id("a b", 3));
    CHECK(!opslet_sec_valid_ctrl_id("a\x01b", 3));

    /* node_id: 1..127, [A-Za-z0-9._:-] */
    CHECK(opslet_sec_valid_node_id("node-1_a.b:c", 12));
    CHECK(opslet_sec_valid_node_id(node127, 127));
    CHECK(!opslet_sec_valid_node_id(NULL, 1));
    CHECK(!opslet_sec_valid_node_id("", 0));
    CHECK(!opslet_sec_valid_node_id(node128, 128));
    CHECK(!opslet_sec_valid_node_id("a/b", 3));
    CHECK(!opslet_sec_valid_node_id("a+b", 3));
    CHECK(!opslet_sec_valid_node_id("a#b", 3));
    CHECK(!opslet_sec_valid_node_id("a b", 3));
    CHECK(!opslet_sec_valid_node_id("a\x1f" "b", 3));

    /* mqtt_prefix: 1..127 visible ASCII, no leading/trailing '/', "//", '+' '#' */
    CHECK(opslet_sec_valid_mqtt_prefix("opslet", 6));
    CHECK(opslet_sec_valid_mqtt_prefix("a/b.c-1", 7));
    CHECK(opslet_sec_valid_mqtt_prefix(prefix127, 127));
    CHECK(!opslet_sec_valid_mqtt_prefix(NULL, 1));
    CHECK(!opslet_sec_valid_mqtt_prefix("", 0));
    CHECK(!opslet_sec_valid_mqtt_prefix(prefix128, 128));
    CHECK(!opslet_sec_valid_mqtt_prefix("/ops", 4));
    CHECK(!opslet_sec_valid_mqtt_prefix("ops/", 4));
    CHECK(!opslet_sec_valid_mqtt_prefix("a//b", 4));
    CHECK(!opslet_sec_valid_mqtt_prefix("a+b", 3));
    CHECK(!opslet_sec_valid_mqtt_prefix("a#b", 3));
    CHECK(!opslet_sec_valid_mqtt_prefix("a b", 3));
    CHECK(!opslet_sec_valid_mqtt_prefix("a\x1f" "b", 3));
}

static bool is_mqtt_cid_charset_only(const char *s) {
    size_t i;
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    for (i = 0u; s[i] != '\0'; i++) {
        unsigned char ch = (unsigned char) s[i];
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static void test_mqtt_client_id(void) {
    char cid_a[264];
    char cid_b[264];
    char pfx127[128];
    char pfx127_alt[128];
    char node127[128];
    char node127_alt[128];
    char over128[129];
    char exact263[263];
    char short262[262];
    size_t i;
    int n;

    memset(pfx127, 'p', 127);
    pfx127[0] = 'P';
    pfx127[126] = 'X';
    pfx127[127] = '\0';
    memcpy(pfx127_alt, pfx127, sizeof(pfx127));
    pfx127_alt[126] = 'Z';

    memset(node127, 'n', 127);
    node127[0] = 'N';
    node127[126] = 'Y';
    node127[127] = '\0';
    memcpy(node127_alt, node127, sizeof(node127));
    node127_alt[126] = 'W';

    memset(over128, 'x', 128);
    over128[128] = '\0';

    /* Default/empty prefix equivalence and deterministic output */
    n = opslet_sec_format_mqtt_client_id(NULL, "gw-01", cid_a, sizeof(cid_a));
    CHECK_INT_EQ(n, 19);
    CHECK(strcmp(cid_a, "opslet-opslet-gw-01") == 0);
    CHECK(is_mqtt_cid_charset_only(cid_a));

    n = opslet_sec_format_mqtt_client_id("", "gw-01", cid_b, sizeof(cid_b));
    CHECK_INT_EQ(n, 19);
    CHECK(strcmp(cid_a, cid_b) == 0);

    n = opslet_sec_format_mqtt_client_id("opslet", "gw-01", cid_b, sizeof(cid_b));
    CHECK_INT_EQ(n, 19);
    CHECK(strcmp(cid_a, cid_b) == 0);

    /* Cross-prefix isolation with identical node_id */
    n = opslet_sec_format_mqtt_client_id("custom-ns", "gw-01", cid_b, sizeof(cid_b));
    CHECK_INT_EQ(n, 22);
    CHECK(strcmp(cid_b, "opslet-custom-ns-gw-01") == 0);
    CHECK(strcmp(cid_a, cid_b) != 0);

    n = opslet_sec_format_mqtt_client_id("custom-ns", "gw-01", cid_a, sizeof(cid_a));
    CHECK_INT_EQ(n, 22);
    CHECK(strcmp(cid_a, cid_b) == 0);

    /* Minimum 1-char identifiers */
    n = opslet_sec_format_mqtt_client_id("a", "b", cid_a, sizeof(cid_a));
    CHECK_INT_EQ(n, 10);
    CHECK(strcmp(cid_a, "opslet-a-b") == 0);

    /* Character normalization to [A-Za-z0-9_-] */
    n = opslet_sec_format_mqtt_client_id("corp/prod.v1:east@1", "node.01:eth_0-A",
                                         cid_a, sizeof(cid_a));
    CHECK_INT_EQ(n, 42);
    CHECK(strcmp(cid_a, "opslet-corp-prod-v1-east-1-node-01-eth_0-A") == 0);
    CHECK(is_mqtt_cid_charset_only(cid_a));

    /* Max-length prefix (127) + short node_id (5): zero truncation, tail difference preserved */
    n = opslet_sec_format_mqtt_client_id(pfx127, "gw-01", cid_a, sizeof(cid_a));
    CHECK_INT_EQ(n, 140);
    CHECK_INT_EQ(strlen(cid_a), 140);
    CHECK(cid_a[7] == 'P' && cid_a[133] == 'X');
    CHECK(strcmp(cid_a + 134, "-gw-01") == 0);
    n = opslet_sec_format_mqtt_client_id(pfx127_alt, "gw-01", cid_b, sizeof(cid_b));
    CHECK_INT_EQ(n, 140);
    CHECK(strcmp(cid_a, cid_b) != 0);

    /* Short prefix (6) + max-length node_id (127): zero truncation, tail difference preserved */
    n = opslet_sec_format_mqtt_client_id("opslet", node127, cid_a, sizeof(cid_a));
    CHECK_INT_EQ(n, 141);
    CHECK_INT_EQ(strlen(cid_a), 141);
    CHECK(strncmp(cid_a, "opslet-opslet-", 14) == 0);
    CHECK(cid_a[14] == 'N' && cid_a[140] == 'Y');
    n = opslet_sec_format_mqtt_client_id("opslet", node127_alt, cid_b, sizeof(cid_b));
    CHECK_INT_EQ(n, 141);
    CHECK(strcmp(cid_a, cid_b) != 0);

    /* Max-length prefix (127) + max-length node_id (127): full 262 bytes preserved verbatim */
    n = opslet_sec_format_mqtt_client_id(pfx127, node127, cid_a, sizeof(cid_a));
    CHECK_INT_EQ(n, (int) OPSLET_SEC_MAX_MQTT_CLIENT_ID_LEN);
    CHECK_INT_EQ(strlen(cid_a), 262);
    CHECK(strncmp(cid_a, "opslet-", 7) == 0);
    CHECK(cid_a[7] == 'P' && cid_a[133] == 'X');
    CHECK(cid_a[134] == '-');
    CHECK(cid_a[135] == 'N' && cid_a[261] == 'Y');
    for (i = 1u; i < 126u; i++) {
        CHECK(cid_a[7u + i] == 'p');
        CHECK(cid_a[135u + i] == 'n');
    }

    /* Invalid inputs and tight buffer capacities (with zero-write check on failure) */
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("/ops", "gw-01", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("ops/", "gw-01", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("a//b", "gw-01", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("a+b", "gw-01", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("a#b", "gw-01", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("a b", "gw-01", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("a\x1f" "b", "gw-01", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id(over128, "gw-01", cid_a, sizeof(cid_a)), -1);

    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", NULL, cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", "", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", "a/b", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", "a b", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", "a\x1f" "b", cid_a, sizeof(cid_a)), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", over128, cid_a, sizeof(cid_a)), -1);

    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", "gw-01", NULL, 264), -1);
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", "gw-01", cid_a, 0), -1);
    cid_a[0] = '!';
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", "gw-01", cid_a, 19), -1);
    CHECK(cid_a[0] == '!');
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id("opslet", "gw-01", cid_a, 20), 19);
    short262[0] = '!';
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id(pfx127, node127, short262, sizeof(short262)), -1);
    CHECK(short262[0] == '!');
    CHECK_INT_EQ(opslet_sec_format_mqtt_client_id(pfx127, node127, exact263, sizeof(exact263)), 262);
    CHECK_INT_EQ(strlen(exact263), 262);
}

static void test_max_channel_handshake_and_isolation(void) {
    const char *sk = "test-shared-secret-0123456789";
    char prefix[128];
    char node[128];
    char ctrl_a[65];
    char ctrl_b[65];
    char channel_a[352];
    char channel_b[360];
    char ctrl_down_a[400];
    char ctrl_up_a[400];
    char ctrl_down_b[400];
    char ctrl_up_b[400];
    uint8_t init_pkt[256];
    uint8_t resp_pkt[256];
    uint8_t reset_pkt[OPSLET_SEC_RESET_PKT_SIZE];
    uint8_t wrapped[512];
    size_t init_len = 0u;
    size_t resp_len = 0u;
    size_t reset_len = 0u;
    size_t wrapped_len = 0u;
    char out_node[128];
    bool need_rekey = false;
    opslet_sec_session_t initiator;
    opslet_sec_session_t responder;
    opslet_sec_rec_hdr_t hdr;
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    uint8_t rec_type = 0u;
    uint64_t out_sid = 0u;
    int n;

    memset(prefix, 'p', 127);
    prefix[127] = '\0';
    memset(node, 'n', 127);
    node[127] = '\0';
    memset(ctrl_a, 'a', 64);
    ctrl_a[64] = '\0';
    memset(ctrl_b, 'b', 64);
    ctrl_b[64] = '\0';

    n = snprintf(channel_a, sizeof(channel_a), "mqtt:%s/%s/c/%s", prefix, node, ctrl_a);
    CHECK(n > 0 && (size_t) n == 327u);
    n = snprintf(channel_b, sizeof(channel_b), "mqtt:%s/%s/c/%s", prefix, node, ctrl_b);
    CHECK(n > 0 && (size_t) n == 327u);
    n = snprintf(ctrl_down_a, sizeof(ctrl_down_a), "mqtt:c2a:%s/%s/c/%s/ctrl/down",
                 prefix, node, ctrl_a);
    CHECK(n > 0 && (size_t) n < sizeof(ctrl_down_a));
    n = snprintf(ctrl_up_a, sizeof(ctrl_up_a), "mqtt:a2c:%s/%s/c/%s/ctrl/up",
                 prefix, node, ctrl_a);
    CHECK(n > 0 && (size_t) n < sizeof(ctrl_up_a));
    n = snprintf(ctrl_down_b, sizeof(ctrl_down_b), "mqtt:c2a:%s/%s/c/%s/ctrl/down",
                 prefix, node, ctrl_b);
    CHECK(n > 0 && (size_t) n < sizeof(ctrl_down_b));
    n = snprintf(ctrl_up_b, sizeof(ctrl_up_b), "mqtt:a2c:%s/%s/c/%s/ctrl/up",
                 prefix, node, ctrl_b);
    CHECK(n > 0 && (size_t) n < sizeof(ctrl_up_b));

    opslet_sec_session_init(&initiator, false);
    opslet_sec_session_init(&responder, true);

    CHECK_INT_EQ(opslet_sec_session_build_init(&initiator, sk, strlen(sk),
                                               ctrl_down_a, strlen(ctrl_down_a),
                                               node, strlen(node), 1000,
                                               init_pkt, sizeof(init_pkt), &init_len), 0);
    CHECK(init_len > 0u);

    CHECK_INT_EQ(opslet_sec_session_handle_init(&responder, sk, strlen(sk),
                                                ctrl_down_a, strlen(ctrl_down_a),
                                                ctrl_up_a, strlen(ctrl_up_a),
                                                channel_a, strlen(channel_a),
                                                node, false, 1001,
                                                init_pkt, init_len,
                                                out_node, sizeof(out_node),
                                                resp_pkt, sizeof(resp_pkt), &resp_len), 0);
    CHECK(resp_len == OPSLET_SEC_OVERHEAD + 2u * OPSLET_SEC_NONCE_SIZE);
    CHECK(strcmp(out_node, node) == 0);
    CHECK(!responder.active.active);

    CHECK_INT_EQ(opslet_sec_session_handle_resp_at(&initiator, sk, strlen(sk),
                                                   ctrl_up_a, strlen(ctrl_up_a),
                                                   channel_a, strlen(channel_a),
                                                   1002, resp_pkt, resp_len), 0);
    CHECK(initiator.active.active);
    CHECK(!initiator.hs_in_flight);
    CHECK(responder.active.active == false);

    /* Initiator first DATA_CTRL promotes responder pending -> active. */
    CHECK_INT_EQ(opslet_sec_session_wrap_data(&initiator, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                              ctrl_down_a, strlen(ctrl_down_a),
                                              (const uint8_t *) "hello", 5u,
                                              wrapped, sizeof(wrapped), &wrapped_len,
                                              &need_rekey), 0);
    CHECK(!need_rekey);
    CHECK_INT_EQ(opslet_sec_session_unwrap_data(&responder,
                                                ctrl_down_a, strlen(ctrl_down_a),
                                                1003, wrapped, wrapped_len,
                                                &rec_type, &payload, &payload_len,
                                                &out_sid), OPSLET_SEC_UNWRAP_OK);
    CHECK(rec_type == (uint8_t) OPSLET_SEC_REC_DATA_CTRL);
    CHECK(payload_len == 5u && memcmp(payload, "hello", 5u) == 0);
    CHECK(responder.active.active);
    CHECK_U64_EQ(out_sid, initiator.active.sid);

    /* Responder DATA_CTRL back to initiator. */
    CHECK_INT_EQ(opslet_sec_session_wrap_data(&responder, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                              ctrl_up_a, strlen(ctrl_up_a),
                                              (const uint8_t *) "world", 5u,
                                              wrapped, sizeof(wrapped), &wrapped_len,
                                              &need_rekey), 0);
    CHECK_INT_EQ(opslet_sec_session_unwrap_data(&initiator,
                                                ctrl_up_a, strlen(ctrl_up_a),
                                                1004, wrapped, wrapped_len,
                                                &rec_type, &payload, &payload_len,
                                                &out_sid), OPSLET_SEC_UNWRAP_OK);
    CHECK(payload_len == 5u && memcmp(payload, "world", 5u) == 0);

    /* Cross-ctrl_id AAD isolation: a valid packet for A must fail under B's AAD. */
    CHECK_INT_EQ(opslet_sec_session_wrap_data(&initiator, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                              ctrl_down_a, strlen(ctrl_down_a),
                                              (const uint8_t *) "iso", 3u,
                                              wrapped, sizeof(wrapped), &wrapped_len,
                                              &need_rekey), 0);
    CHECK_INT_EQ(opslet_sec_session_unwrap_data(&responder,
                                                ctrl_down_b, strlen(ctrl_down_b),
                                                1005, wrapped, wrapped_len,
                                                &rec_type, &payload, &payload_len,
                                                &out_sid), OPSLET_SEC_UNWRAP_ERR);
    /* The same packet still unwraps under the correct AAD (window not consumed). */
    CHECK_INT_EQ(opslet_sec_session_unwrap_data(&responder,
                                                ctrl_down_a, strlen(ctrl_down_a),
                                                1005, wrapped, wrapped_len,
                                                &rec_type, &payload, &payload_len,
                                                &out_sid), OPSLET_SEC_UNWRAP_OK);

    /* AUTH_RESET build + verify. */
    CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk),
                                        ctrl_up_a, strlen(ctrl_up_a),
                                        initiator.active.sid,
                                        reset_pkt, sizeof(reset_pkt), &reset_len), 0);
    CHECK(reset_len == OPSLET_SEC_RESET_PKT_SIZE);
    CHECK(reset_pkt[3] == (uint8_t) OPSLET_SEC_REC_AUTH_RESET);
    CHECK(opslet_sec_rec_peek(reset_pkt, reset_len, &hdr, NULL, NULL));
    CHECK_INT_EQ(hdr.flags, OPSLET_SEC_REC_AUTH_RESET);
    CHECK_U64_EQ(hdr.sid, initiator.active.sid);
    CHECK_U64_EQ(hdr.seq, 0ULL);
    CHECK(opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                          ctrl_up_a, strlen(ctrl_up_a),
                                          reset_pkt, reset_len));
    CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                           ctrl_up_b, strlen(ctrl_up_b),
                                           reset_pkt, reset_len));
    CHECK(!opslet_sec_session_verify_reset(&initiator, "wrong-sk", 8u,
                                           ctrl_up_a, strlen(ctrl_up_a),
                                           reset_pkt, reset_len));

    CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk),
                                        ctrl_up_a, strlen(ctrl_up_a),
                                        initiator.active.sid + 1u,
                                        reset_pkt, sizeof(reset_pkt), &reset_len), 0);
    CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                           ctrl_up_a, strlen(ctrl_up_a),
                                           reset_pkt, reset_len));

    /* AUTH_RESET boundary cases: sid == 0, bad flags, non-zero seq, wrong length, truncated */
    {
        uint8_t bad_pkt[OPSLET_SEC_OVERHEAD + OPSLET_SEC_NONCE_SIZE + 4u];
        uint8_t nonce_buf[OPSLET_SEC_NONCE_SIZE + 1u];
        size_t bad_len = 0u;
        memset(nonce_buf, 0x5Au, sizeof(nonce_buf));

        /* sid == 0 */
        CHECK_INT_EQ(opslet_sec_rec_seal((uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                         0ULL, 0ULL,
                                         sk, strlen(sk),
                                         ctrl_up_a, strlen(ctrl_up_a),
                                         nonce_buf, OPSLET_SEC_NONCE_SIZE,
                                         bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        /* wrong record flags */
        CHECK_INT_EQ(opslet_sec_rec_seal((uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                         initiator.active.sid, 0ULL,
                                         sk, strlen(sk),
                                         ctrl_up_a, strlen(ctrl_up_a),
                                         nonce_buf, OPSLET_SEC_NONCE_SIZE,
                                         bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        /* non-zero seq */
        CHECK_INT_EQ(opslet_sec_rec_seal((uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                         initiator.active.sid, 1ULL,
                                         sk, strlen(sk),
                                         ctrl_up_a, strlen(ctrl_up_a),
                                         nonce_buf, OPSLET_SEC_NONCE_SIZE,
                                         bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        /* payload too short (15B) and too long (17B) */
        CHECK_INT_EQ(opslet_sec_rec_seal((uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                         initiator.active.sid, 0ULL,
                                         sk, strlen(sk),
                                         ctrl_up_a, strlen(ctrl_up_a),
                                         nonce_buf, OPSLET_SEC_NONCE_SIZE - 1u,
                                         bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        CHECK_INT_EQ(opslet_sec_rec_seal((uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                         initiator.active.sid, 0ULL,
                                         sk, strlen(sk),
                                         ctrl_up_a, strlen(ctrl_up_a),
                                         nonce_buf, OPSLET_SEC_NONCE_SIZE + 1u,
                                         bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        /* malformed high flag bits + truncated packet */
        CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk),
                                            ctrl_up_a, strlen(ctrl_up_a),
                                            initiator.active.sid,
                                            reset_pkt, sizeof(reset_pkt), &reset_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               reset_pkt, reset_len - 1u));
        reset_pkt[3] |= 0x80u;
        CHECK(!opslet_sec_rec_peek(reset_pkt, reset_len, &hdr, NULL, NULL));
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               reset_pkt, reset_len));
    }

    /* build_reset argument validation */
    CHECK_INT_EQ(opslet_sec_build_reset(NULL, 4u, ctrl_up_a, 1u, 1u,
                                        reset_pkt, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset(sk, 0u, ctrl_up_a, 1u, 1u,
                                        reset_pkt, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk), ctrl_up_a, 1u, 0u,
                                        reset_pkt, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk), NULL, 1u, 1u,
                                        reset_pkt, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk), ctrl_up_a, 1u, 1u,
                                        NULL, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk), ctrl_up_a, 1u, 1u,
                                        reset_pkt, sizeof(reset_pkt), NULL), -1);
    CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk), ctrl_up_a, 1u, 1u,
                                        reset_pkt, OPSLET_SEC_RESET_PKT_SIZE - 1u,
                                        &reset_len), -1);

    /* Unwrap boundary cases: unknown sid vs sid==0 / seq==0 */
    {
        uint8_t bad_data[OPSLET_SEC_OVERHEAD + 4u];
        size_t bad_data_len = 0u;
        uint64_t unk_sid = initiator.active.sid ^ 0x8000000000000001ULL;
        if (unk_sid == 0ULL || unk_sid == initiator.active.sid) {
            unk_sid = 0x8000000000000001ULL;
        }
        CHECK_INT_EQ(opslet_sec_rec_seal((uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                         unk_sid, 1ULL,
                                         sk, strlen(sk),
                                         ctrl_down_a, strlen(ctrl_down_a),
                                         (const uint8_t *) "x", 1u,
                                         bad_data, sizeof(bad_data), &bad_data_len), 0);
        out_sid = 0ULL;
        CHECK_INT_EQ(opslet_sec_session_unwrap_data(&responder,
                                                    ctrl_down_a, strlen(ctrl_down_a),
                                                    1006, bad_data, bad_data_len,
                                                    &rec_type, &payload, &payload_len,
                                                    &out_sid), OPSLET_SEC_UNWRAP_UNKNOWN_SID);
        CHECK_U64_EQ(out_sid, unk_sid);

        /* sid == 0 or seq == 0 must return ERR (not UNKNOWN_SID) */
        CHECK_INT_EQ(opslet_sec_rec_seal((uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                         0ULL, 1ULL,
                                         sk, strlen(sk),
                                         ctrl_down_a, strlen(ctrl_down_a),
                                         (const uint8_t *) "x", 1u,
                                         bad_data, sizeof(bad_data), &bad_data_len), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data(&responder,
                                                    ctrl_down_a, strlen(ctrl_down_a),
                                                    1006, bad_data, bad_data_len,
                                                    &rec_type, &payload, &payload_len,
                                                    &out_sid), OPSLET_SEC_UNWRAP_ERR);
        CHECK_INT_EQ(opslet_sec_rec_seal((uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                         unk_sid, 0ULL,
                                         sk, strlen(sk),
                                         ctrl_down_a, strlen(ctrl_down_a),
                                         (const uint8_t *) "x", 1u,
                                         bad_data, sizeof(bad_data), &bad_data_len), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data(&responder,
                                                    ctrl_down_a, strlen(ctrl_down_a),
                                                    1006, bad_data, bad_data_len,
                                                    &rec_type, &payload, &payload_len,
                                                    &out_sid), OPSLET_SEC_UNWRAP_ERR);
    }

    opslet_sec_session_reset(&initiator);
    opslet_sec_session_reset(&responder);
    /* verify_reset on reset/inactive session must fail */
    CHECK_INT_EQ(opslet_sec_build_reset(sk, strlen(sk),
                                        ctrl_up_a, strlen(ctrl_up_a),
                                        1ULL,
                                        reset_pkt, sizeof(reset_pkt), &reset_len), 0);
    CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                           ctrl_up_a, strlen(ctrl_up_a),
                                           reset_pkt, reset_len));
}

int main(void) {
    test_validators();
    test_mqtt_client_id();
    test_max_channel_handshake_and_isolation();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: %d checks\n", g_checks);
    return 0;
}
