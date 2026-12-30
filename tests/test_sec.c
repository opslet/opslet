/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/fmt.h"
#include "opslet/sec.h"
#include "test_util.h"

#include <stdlib.h>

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

    opslet_sec_session_init_ex(&initiator, false, false);
    opslet_sec_session_init_ex(&responder, true, false);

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
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&responder,
                                                   ctrl_down_a, strlen(ctrl_down_a),
                                                   1003, wrapped, wrapped_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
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
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&initiator,
                                                   ctrl_up_a, strlen(ctrl_up_a),
                                                   1004, wrapped, wrapped_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
                                                   &out_sid), OPSLET_SEC_UNWRAP_OK);
    CHECK(payload_len == 5u && memcmp(payload, "world", 5u) == 0);

    /* Cross-ctrl_id AAD isolation: a valid packet for A must fail under B's AAD. */
    CHECK_INT_EQ(opslet_sec_session_wrap_data(&initiator, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                              ctrl_down_a, strlen(ctrl_down_a),
                                              (const uint8_t *) "iso", 3u,
                                              wrapped, sizeof(wrapped), &wrapped_len,
                                              &need_rekey), 0);
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&responder,
                                                   ctrl_down_b, strlen(ctrl_down_b),
                                                   1005, wrapped, wrapped_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
                                                   &out_sid), OPSLET_SEC_UNWRAP_ERR);
    /* The same packet still unwraps under the correct AAD (window not consumed). */
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&responder,
                                                   ctrl_down_a, strlen(ctrl_down_a),
                                                   1005, wrapped, wrapped_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
                                                   &out_sid), OPSLET_SEC_UNWRAP_OK);

    /* AUTH_RESET build + verify. */
    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk),
                                           ctrl_up_a, strlen(ctrl_up_a),
                                           initiator.active.sid, false,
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

    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk),
                                           ctrl_up_a, strlen(ctrl_up_a),
                                           initiator.active.sid + 1u, false,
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
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                            0ULL, 0ULL,
                                            sk, strlen(sk),
                                            ctrl_up_a, strlen(ctrl_up_a),
                                            nonce_buf, OPSLET_SEC_NONCE_SIZE,
                                            bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        /* wrong record flags */
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                            initiator.active.sid, 0ULL,
                                            sk, strlen(sk),
                                            ctrl_up_a, strlen(ctrl_up_a),
                                            nonce_buf, OPSLET_SEC_NONCE_SIZE,
                                            bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        /* non-zero seq */
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                            initiator.active.sid, 1ULL,
                                            sk, strlen(sk),
                                            ctrl_up_a, strlen(ctrl_up_a),
                                            nonce_buf, OPSLET_SEC_NONCE_SIZE,
                                            bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        /* payload too short (15B) and too long (17B) */
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                            initiator.active.sid, 0ULL,
                                            sk, strlen(sk),
                                            ctrl_up_a, strlen(ctrl_up_a),
                                            nonce_buf, OPSLET_SEC_NONCE_SIZE - 1u,
                                            bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                            initiator.active.sid, 0ULL,
                                            sk, strlen(sk),
                                            ctrl_up_a, strlen(ctrl_up_a),
                                            nonce_buf, OPSLET_SEC_NONCE_SIZE + 1u,
                                            bad_pkt, sizeof(bad_pkt), &bad_len), 0);
        CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               bad_pkt, bad_len));

        /* malformed high flag bits + truncated packet */
        CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk),
                                               ctrl_up_a, strlen(ctrl_up_a),
                                               initiator.active.sid, false,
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
    CHECK_INT_EQ(opslet_sec_build_reset_ex(NULL, 4u, ctrl_up_a, 1u, 1u, false,
                                           reset_pkt, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, 0u, ctrl_up_a, 1u, 1u, false,
                                           reset_pkt, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk), ctrl_up_a, 1u, 0u, false,
                                           reset_pkt, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk), NULL, 1u, 1u, false,
                                           reset_pkt, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk), ctrl_up_a, 1u, 1u, false,
                                           NULL, sizeof(reset_pkt), &reset_len), -1);
    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk), ctrl_up_a, 1u, 1u, false,
                                           reset_pkt, sizeof(reset_pkt), NULL), -1);
    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk), ctrl_up_a, 1u, 1u, false,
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
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                            unk_sid, 1ULL,
                                            sk, strlen(sk),
                                            ctrl_down_a, strlen(ctrl_down_a),
                                            (const uint8_t *) "x", 1u,
                                            bad_data, sizeof(bad_data), &bad_data_len), 0);
        out_sid = 0ULL;
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&responder,
                                                       ctrl_down_a, strlen(ctrl_down_a),
                                                       1006, bad_data, bad_data_len,
                                                       &rec_type, NULL, 0u, &payload, &payload_len,
                                                       &out_sid), OPSLET_SEC_UNWRAP_UNKNOWN_SID);
        CHECK_U64_EQ(out_sid, unk_sid);

        /* sid == 0 or seq == 0 must return ERR (not UNKNOWN_SID) */
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                            0ULL, 1ULL,
                                            sk, strlen(sk),
                                            ctrl_down_a, strlen(ctrl_down_a),
                                            (const uint8_t *) "x", 1u,
                                            bad_data, sizeof(bad_data), &bad_data_len), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&responder,
                                                       ctrl_down_a, strlen(ctrl_down_a),
                                                       1006, bad_data, bad_data_len,
                                                       &rec_type, NULL, 0u, &payload, &payload_len,
                                                       &out_sid), OPSLET_SEC_UNWRAP_ERR);
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                            unk_sid, 0ULL,
                                            sk, strlen(sk),
                                            ctrl_down_a, strlen(ctrl_down_a),
                                            (const uint8_t *) "x", 1u,
                                            bad_data, sizeof(bad_data), &bad_data_len), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&responder,
                                                       ctrl_down_a, strlen(ctrl_down_a),
                                                       1006, bad_data, bad_data_len,
                                                       &rec_type, NULL, 0u, &payload, &payload_len,
                                                       &out_sid), OPSLET_SEC_UNWRAP_ERR);
    }

    opslet_sec_session_reset(&initiator);
    opslet_sec_session_reset(&responder);
    /* verify_reset on reset/inactive session must fail */
    CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk),
                                           ctrl_up_a, strlen(ctrl_up_a),
                                           1ULL, false,
                                           reset_pkt, sizeof(reset_pkt), &reset_len), 0);
    CHECK(!opslet_sec_session_verify_reset(&initiator, sk, strlen(sk),
                                           ctrl_up_a, strlen(ctrl_up_a),
                                           reset_pkt, reset_len));
}

static void test_rfc8439_and_hex_decode(void) {
    /* RFC 8439 Section 2.4.2 ChaCha20 test vector */
    const char *key_hex =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const char *nonce_hex = "000000000000004a00000000";
    const char *pt_str =
        "Ladies and Gentlemen of the class of '99: If I could offer you only "
        "one tip for the future, sunscreen would be it.";
    const char *exp_ct_hex =
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d";
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t exp_ct[114];
    uint8_t ct[114];
    uint8_t ct_stream[114];
    uint8_t dec[114];
    size_t pt_len = strlen(pt_str);
    opslet_chacha20_ctx_t cc;

    CHECK(pt_len == 114u);
    CHECK(opslet_sec_hex_decode(key_hex, strlen(key_hex), key, sizeof(key)));
    CHECK(opslet_sec_hex_decode(nonce_hex, strlen(nonce_hex), nonce, sizeof(nonce)));
    CHECK(opslet_sec_hex_decode(exp_ct_hex, strlen(exp_ct_hex), exp_ct, sizeof(exp_ct)));
    /* Reject uppercase or wrong length in strict hex_decode */
    CHECK(!opslet_sec_hex_decode("00AA", 4u, key, 2u));
    CHECK(!opslet_sec_hex_decode("00aa", 4u, key, 3u));

    /* One-shot ChaCha20 */
    opslet_chacha20_init(&cc, key, nonce, 1u);
    CHECK_INT_EQ(opslet_chacha20_update(&cc, (const uint8_t *) pt_str, ct, pt_len), 0);
    opslet_chacha20_wipe(&cc);
    CHECK(memcmp(ct, exp_ct, pt_len) == 0);

    /* Streaming arbitrary odd chunk sizes (1, 7, 63, 1, 42) must match bit-for-bit */
    {
        const size_t chunks[] = {1u, 7u, 63u, 1u, 42u};
        size_t off = 0u;
        size_t i;
        opslet_chacha20_init(&cc, key, nonce, 1u);
        for (i = 0u; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
            CHECK_INT_EQ(opslet_chacha20_update(&cc, (const uint8_t *) pt_str + off,
                                                ct_stream + off, chunks[i]), 0);
            off += chunks[i];
        }
        opslet_chacha20_wipe(&cc);
        CHECK(off == pt_len);
        CHECK(memcmp(ct_stream, exp_ct, pt_len) == 0);
    }

    /* Decrypt in-place */
    memcpy(dec, ct, pt_len);
    opslet_chacha20_init(&cc, key, nonce, 1u);
    CHECK_INT_EQ(opslet_chacha20_update(&cc, dec, dec, pt_len), 0);
    opslet_chacha20_wipe(&cc);
    CHECK(memcmp(dec, pt_str, pt_len) == 0);

    /* Fail-closed counter overflow guard: initial_counter=0xFFFFFFFF allows exactly 64B */
    {
        uint8_t blk[65];
        uint8_t out[65];
        memset(blk, 0x42, sizeof(blk));
        opslet_chacha20_init(&cc, key, nonce, 0xFFFFFFFFu);
        CHECK_INT_EQ(opslet_chacha20_update(&cc, blk, out, 64u), 0);
        CHECK_INT_EQ(opslet_chacha20_update(&cc, blk, out, 1u), -1);
        /* Subsequent update after failure stays failed */
        CHECK_INT_EQ(opslet_chacha20_update(&cc, blk, out, 0u), -1);
        opslet_chacha20_wipe(&cc);
    }

    /* RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD test vector */
    {
        const char *aead_key_hex =
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
        const char *aead_nonce_hex = "070000004041424344454647";
        const char *aead_aad_hex = "50515253c0c1c2c3c4c5c6c7";
        const char *aead_exp_ct_hex =
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116";
        const char *aead_exp_tag_hex = "1ae10b594f09e26a7e902ecbd0600691";
        uint8_t a_key[32];
        uint8_t a_nonce[12];
        uint8_t a_aad[12];
        uint8_t a_exp_ct[114];
        uint8_t a_exp_tag[16];
        uint8_t a_ct[114];
        uint8_t a_tag[16];
        uint8_t a_pt[114];

        CHECK(opslet_sec_hex_decode(aead_key_hex, 64u, a_key, 32u));
        CHECK(opslet_sec_hex_decode(aead_nonce_hex, 24u, a_nonce, 12u));
        CHECK(opslet_sec_hex_decode(aead_aad_hex, 24u, a_aad, 12u));
        CHECK(opslet_sec_hex_decode(aead_exp_ct_hex, 228u, a_exp_ct, 114u));
        CHECK(opslet_sec_hex_decode(aead_exp_tag_hex, 32u, a_exp_tag, 16u));

        CHECK_INT_EQ(opslet_chacha20_poly1305_seal_parts(
                         a_key, a_nonce, a_aad, sizeof(a_aad), NULL, 0u, NULL, 0u,
                         (const uint8_t *) pt_str, pt_len, a_ct, a_tag), 0);
        CHECK(memcmp(a_ct, a_exp_ct, pt_len) == 0);
        CHECK(memcmp(a_tag, a_exp_tag, 16u) == 0);

        CHECK(opslet_chacha20_poly1305_open_parts(
                  a_key, a_nonce, a_aad, sizeof(a_aad), NULL, 0u, NULL, 0u,
                  a_ct, pt_len, a_tag, a_pt));
        CHECK(memcmp(a_pt, pt_str, pt_len) == 0);

        /* Tamper ciphertext, AAD, and tag must fail without touching out_pt */
        memset(a_pt, 0xAA, sizeof(a_pt));
        a_ct[5] ^= 0x01u;
        CHECK(!opslet_chacha20_poly1305_open_parts(
                  a_key, a_nonce, a_aad, sizeof(a_aad), NULL, 0u, NULL, 0u,
                  a_ct, pt_len, a_tag, a_pt));
        CHECK(a_pt[5] == 0xAAu);
        a_ct[5] ^= 0x01u;

        a_tag[0] ^= 0x80u;
        CHECK(!opslet_chacha20_poly1305_open_parts(
                  a_key, a_nonce, a_aad, sizeof(a_aad), NULL, 0u, NULL, 0u,
                  a_ct, pt_len, a_tag, a_pt));
        a_tag[0] ^= 0x80u;

        a_aad[0] ^= 0x01u;
        CHECK(!opslet_chacha20_poly1305_open_parts(
                  a_key, a_nonce, a_aad, sizeof(a_aad), NULL, 0u, NULL, 0u,
                  a_ct, pt_len, a_tag, a_pt));
    }
}

static bool test_mqtt_status_open(const char *sk, size_t sk_len,
                                  const char *status_topic, size_t status_topic_len,
                                  const uint8_t *in_pkt, size_t in_len,
                                  uint8_t *out_pt, size_t out_pt_cap, size_t *out_pt_len) {
    uint8_t prk[OPSLET_SEC_HMAC_SIZE];
    uint8_t info[512];
    uint8_t okm[OPSLET_SEC_KEY_SIZE + OPSLET_SEC_AEAD_NONCE_SIZE];
    uint8_t ctx_aad[512];
    uint8_t aad_len_be[2];
    const char *kdf_pfx = "opslet-mqtt-status-v1-aead|";
    const size_t kdf_pfx_len = 27u;
    const char *aad_pfx = "mqtt:status:";
    const size_t aad_pfx_len = 12u;
    size_t ctx_aad_len;
    size_t pt_len;
    bool ok;

    if (out_pt_len != NULL) {
        *out_pt_len = 0u;
    }
    if (in_len < OPSLET_SEC_OVERHEAD + 1u || in_len > OPSLET_SEC_STATUS_MAX_SIZE ||
        in_pkt[0] != OPSLET_SEC_MAGIC0 || in_pkt[1] != OPSLET_SEC_MAGIC1 ||
        in_pkt[2] != OPSLET_SEC_VER_ALG_AEAD || in_pkt[3] != (uint8_t) OPSLET_SEC_REC_STATUS) {
        return false;
    }
    pt_len = in_len - OPSLET_SEC_OVERHEAD;
    if (out_pt_cap < pt_len ||
        kdf_pfx_len + status_topic_len > sizeof(info) ||
        aad_pfx_len + status_topic_len > sizeof(ctx_aad)) {
        return false;
    }

    opslet_sec_hkdf_extract(in_pkt + 4u, OPSLET_SEC_NONCE_SIZE,
                            (const uint8_t *) sk, sk_len, prk);
    memcpy(info, kdf_pfx, kdf_pfx_len);
    memcpy(info + kdf_pfx_len, status_topic, status_topic_len);
    if (opslet_sec_hkdf_expand(prk, info, kdf_pfx_len + status_topic_len,
                               okm, sizeof(okm)) != 0) {
        return false;
    }

    ctx_aad_len = aad_pfx_len + status_topic_len;
    memcpy(ctx_aad, aad_pfx, aad_pfx_len);
    memcpy(ctx_aad + aad_pfx_len, status_topic, status_topic_len);
    aad_len_be[0] = (uint8_t) ((ctx_aad_len >> 8) & 0xFFu);
    aad_len_be[1] = (uint8_t) (ctx_aad_len & 0xFFu);

    ok = opslet_chacha20_poly1305_open_parts(
        okm, okm + OPSLET_SEC_KEY_SIZE,
        aad_len_be, 2u,
        ctx_aad, ctx_aad_len,
        in_pkt, OPSLET_SEC_HDR_SIZE,
        in_pkt + OPSLET_SEC_HDR_SIZE, pt_len,
        in_pkt + OPSLET_SEC_HDR_SIZE + pt_len,
        out_pt);
    if (ok && out_pt_len != NULL) {
        *out_pt_len = pt_len;
    }
    return ok;
}

static void test_aead_session_and_status_and_http_enc(void) {
    const char *sk = "test-secret-key-028";
    const char *ch_id = "ws-dir";
    const char *aad_c2a = "ws-dir:c2a";
    const char *aad_a2c = "ws-dir:a2c";
    opslet_sec_session_t cli;
    opslet_sec_session_t agt;
    opslet_sec_session_t plain_agt;
    uint8_t init_pkt[256];
    uint8_t resp_pkt[256];
    uint8_t data_pkt[256];
    uint8_t pt_buf[256];
    size_t init_len = 0u, resp_len = 0u, data_len = 0u;
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    uint8_t rec_type = 0u;
    uint64_t out_sid = 0u;
    bool need_rekey = false;

    opslet_sec_session_init_ex(&cli, false, true);
    opslet_sec_session_init_ex(&agt, true, true);
    opslet_sec_session_init_ex(&plain_agt, true, false);

    /* Encrypted handshake */
    CHECK_INT_EQ(opslet_sec_session_build_init(&cli, sk, strlen(sk),
                                               aad_c2a, strlen(aad_c2a),
                                               "", 0u, 1000ULL,
                                               init_pkt, sizeof(init_pkt), &init_len), 0);
    CHECK(init_pkt[2] == OPSLET_SEC_VER_ALG_AEAD);

    /* Plaintext responder must reject encrypted AUTH_INIT */
    CHECK(opslet_sec_session_handle_init(&plain_agt, sk, strlen(sk),
                                         aad_c2a, strlen(aad_c2a),
                                         aad_a2c, strlen(aad_a2c),
                                         ch_id, strlen(ch_id),
                                         NULL, true, 1001ULL,
                                         init_pkt, init_len,
                                         NULL, 0u, resp_pkt, sizeof(resp_pkt), &resp_len) != 0);

    CHECK_INT_EQ(opslet_sec_session_handle_init(&agt, sk, strlen(sk),
                                                aad_c2a, strlen(aad_c2a),
                                                aad_a2c, strlen(aad_a2c),
                                                ch_id, strlen(ch_id),
                                                NULL, true, 1001ULL,
                                                init_pkt, init_len,
                                                NULL, 0u, resp_pkt, sizeof(resp_pkt), &resp_len), 0);
    CHECK(resp_pkt[2] == OPSLET_SEC_VER_ALG_AEAD);
    CHECK_INT_EQ(opslet_sec_session_handle_resp_at(&cli, sk, strlen(sk),
                                                   aad_a2c, strlen(aad_a2c),
                                                   ch_id, strlen(ch_id),
                                                   1002ULL, resp_pkt, resp_len), 0);

    /* Encrypted DATA_CTRL round-trip */
    {
        const char *msg = "{\"v\":1,\"id\":\"r1\",\"type\":\"req\",\"op\":\"sys.ping\",\"data\":{}}";
        size_t mlen = strlen(msg);
        CHECK_INT_EQ(opslet_sec_session_wrap_data(&cli, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                                  aad_c2a, strlen(aad_c2a),
                                                  (const uint8_t *) msg, mlen,
                                                  data_pkt, sizeof(data_pkt), &data_len,
                                                  &need_rekey), 0);
        CHECK(data_pkt[2] == OPSLET_SEC_VER_ALG_AEAD);
        CHECK(data_len == OPSLET_SEC_OVERHEAD + mlen);
        /* Ciphertext must not contain plaintext */
        CHECK(memcmp(data_pkt + OPSLET_SEC_HDR_SIZE, msg, mlen) != 0);

        /* Plaintext receiver must return VER_MISMATCH */
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &plain_agt, aad_c2a, strlen(aad_c2a), 1003ULL,
                         data_pkt, data_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_VER_MISMATCH);

        /* Encrypted receiver unwraps and decrypts */
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &agt, aad_c2a, strlen(aad_c2a), 1003ULL,
                         data_pkt, data_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_OK);
        CHECK(rec_type == (uint8_t) OPSLET_SEC_REC_DATA_CTRL);
        CHECK(payload == pt_buf);
        CHECK(payload_len == mlen);
        CHECK(memcmp(payload, msg, mlen) == 0);

        /* Replay rejected */
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &agt, aad_c2a, strlen(aad_c2a), 1004ULL,
                         data_pkt, data_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_ERR);

        /* Unknown ver_alg (0x13) must return VER_MISMATCH */
        data_pkt[2] = 0x13u;
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &agt, aad_c2a, strlen(aad_c2a), 1005ULL,
                         data_pkt, data_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_VER_MISMATCH);
    }

    /* Encrypted DATA_FRAME (0x05) and 0-byte AEAD payload round-trip */
    {
        const uint8_t frame_bytes[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02};
        CHECK_INT_EQ(opslet_sec_session_wrap_data(&cli, (uint8_t) OPSLET_SEC_REC_DATA_FRAME,
                                                  aad_c2a, strlen(aad_c2a),
                                                  frame_bytes, sizeof(frame_bytes),
                                                  data_pkt, sizeof(data_pkt), &data_len,
                                                  &need_rekey), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &agt, aad_c2a, strlen(aad_c2a), 1006ULL,
                         data_pkt, data_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_OK);
        CHECK(rec_type == (uint8_t) OPSLET_SEC_REC_DATA_FRAME);
        CHECK(payload_len == sizeof(frame_bytes));
        CHECK(memcmp(payload, frame_bytes, sizeof(frame_bytes)) == 0);

        /* 0-byte AEAD payload */
        CHECK_INT_EQ(opslet_sec_session_wrap_data(&cli, (uint8_t) OPSLET_SEC_REC_DATA_FRAME,
                                                  aad_c2a, strlen(aad_c2a),
                                                  NULL, 0u,
                                                  data_pkt, sizeof(data_pkt), &data_len,
                                                  &need_rekey), 0);
        CHECK(data_len == OPSLET_SEC_OVERHEAD);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &agt, aad_c2a, strlen(aad_c2a), 1007ULL,
                         data_pkt, data_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_OK);
        CHECK(rec_type == (uint8_t) OPSLET_SEC_REC_DATA_FRAME);
        CHECK(payload_len == 0u);
    }

    /* Encrypted AUTH_RESET ver_alg verification and mismatch rejection */
    {
        uint8_t enc_reset[OPSLET_SEC_RESET_PKT_SIZE];
        uint8_t plain_reset[OPSLET_SEC_RESET_PKT_SIZE];
        size_t enc_reset_len = 0u, plain_reset_len = 0u;
        CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk),
                                               aad_a2c, strlen(aad_a2c),
                                               cli.active.sid, true,
                                               enc_reset, sizeof(enc_reset), &enc_reset_len), 0);
        CHECK(enc_reset[2] == OPSLET_SEC_VER_ALG_AEAD);
        CHECK(opslet_sec_session_verify_reset(&cli, sk, strlen(sk),
                                              aad_a2c, strlen(aad_a2c),
                                              enc_reset, enc_reset_len));
        /* Plaintext AUTH_RESET (0x11) must be rejected by encrypted session */
        CHECK_INT_EQ(opslet_sec_build_reset_ex(sk, strlen(sk),
                                               aad_a2c, strlen(aad_a2c),
                                               cli.active.sid, false,
                                               plain_reset, sizeof(plain_reset), &plain_reset_len), 0);
        CHECK(plain_reset[2] == OPSLET_SEC_VER_ALG);
        CHECK(!opslet_sec_session_verify_reset(&cli, sk, strlen(sk),
                                               aad_a2c, strlen(aad_a2c),
                                               plain_reset, plain_reset_len));
    }

    /* Reset preserves encrypt=true */
    opslet_sec_session_reset(&cli);
    CHECK(cli.encrypt == true);
    CHECK(opslet_sec_session_expected_ver_alg(&cli) == OPSLET_SEC_VER_ALG_AEAD);

    /* MQTT encrypted status / LWT (flags=0x06) */
    {
        const char *topic = "opslet/n1/status";
        const char *st_json = "{\"node_id\":\"n1\",\"online\":true,\"ts\":1700000000000}";
        uint8_t salt[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        uint8_t pkt[320];
        uint8_t out[320];
        size_t pkt_len = 0u, out_len = 0u;

        CHECK_INT_EQ(opslet_sec_mqtt_status_seal_with_salt(
                         sk, strlen(sk), topic, strlen(topic), salt,
                         (const uint8_t *) st_json, strlen(st_json),
                         pkt, sizeof(pkt), &pkt_len), 0);
        CHECK(pkt[0] == OPSLET_SEC_MAGIC0 && pkt[1] == OPSLET_SEC_MAGIC1);
        CHECK(pkt[2] == OPSLET_SEC_VER_ALG_AEAD && pkt[3] == (uint8_t) OPSLET_SEC_REC_STATUS);
        CHECK(pkt_len == OPSLET_SEC_OVERHEAD + strlen(st_json));
        CHECK(memcmp(pkt + OPSLET_SEC_HDR_SIZE, st_json, strlen(st_json)) != 0);

        CHECK(test_mqtt_status_open(sk, strlen(sk), topic, strlen(topic),
                                    pkt, pkt_len, out, sizeof(out), &out_len));
        CHECK(out_len == strlen(st_json));
        CHECK(memcmp(out, st_json, out_len) == 0);

        /* Wrong topic or tampered tag fails */
        CHECK(!test_mqtt_status_open(sk, strlen(sk), "opslet/n2/status", 16u,
                                     pkt, pkt_len, out, sizeof(out), &out_len));
        pkt[pkt_len - 1u] ^= 0x01u;
        CHECK(!test_mqtt_status_open(sk, strlen(sk), topic, strlen(topic),
                                     pkt, pkt_len, out, sizeof(out), &out_len));
        /* Oversized plaintext fails seal */
        {
            uint8_t big_pt[OPSLET_SEC_STATUS_MAX_SIZE - OPSLET_SEC_OVERHEAD + 1u];
            uint8_t big_pkt[OPSLET_SEC_STATUS_MAX_SIZE + 16u];
            size_t big_len = 0u;
            memset(big_pt, 'a', sizeof(big_pt));
            CHECK_INT_EQ(opslet_sec_mqtt_status_seal_with_salt(
                             sk, strlen(sk), topic, strlen(topic), salt,
                             big_pt, sizeof(big_pt),
                             big_pkt, sizeof(big_pkt), &big_len), -1);
        }
    }

    /* HTTP OPSLET-HMAC-SHA256-ENC sign/verify + preset nonce + ChaCha20 body */
    {
        const char *preset_req = "0123456789abcdef0123456789abcdef";
        const char *preset_resp = "fedcba9876543210fedcba9876543210";
        const char *plain_body = "{\"hello\":\"world\"}";
        size_t blen = strlen(plain_body);
        uint8_t key[32], nonce[12], wire_body[64], dec_body[64];
        char wire_sha[65], out_nonce[33], hdr_buf[512], resp_hdrs[512], out_rnonce[33];
        char sig[65];
        bool is_enc = false;
        opslet_chacha20_ctx_t cc;
        opslet_sec_http_req_ctx_t rctx;

        CHECK_INT_EQ(opslet_sec_http_derive_req_key(sk, strlen(sk), "", 0u,
                                                    preset_req, key, nonce), 0);
        /* Reverse HTTP (non-empty node_id) must derive distinct req/resp keys */
        {
            uint8_t rkey[32], rnonce[12], resp_k1[32], resp_n1[12], resp_k2[32], resp_n2[12];
            CHECK_INT_EQ(opslet_sec_http_derive_req_key(sk, strlen(sk), "node-rev-1", 10u,
                                                        preset_req, rkey, rnonce), 0);
            CHECK(memcmp(rkey, key, 32u) != 0);
            CHECK_INT_EQ(opslet_sec_http_derive_resp_key(sk, strlen(sk), "", 0u,
                                                         preset_req, preset_resp,
                                                         resp_k1, resp_n1), 0);
            CHECK_INT_EQ(opslet_sec_http_derive_resp_key(sk, strlen(sk), "node-rev-1", 10u,
                                                         preset_req, preset_resp,
                                                         resp_k2, resp_n2), 0);
            CHECK(memcmp(resp_k1, resp_k2, 32u) != 0);
        }
        opslet_chacha20_init(&cc, key, nonce, 0u);
        CHECK_INT_EQ(opslet_chacha20_update(&cc, (const uint8_t *) plain_body, wire_body, blen), 0);
        opslet_chacha20_wipe(&cc);
        opslet_sec_sha256_hex(wire_body, blen, wire_sha);

        CHECK(opslet_sec_http_format_req_headers_ex(
                  sk, strlen(sk), true, "POST", 4u, "/v1/rpc", 7u, "", 0u, "", 0u,
                  wire_sha, 1700000000000ULL, preset_req, out_nonce,
                  hdr_buf, sizeof(hdr_buf)) > 0);
        CHECK(strcmp(out_nonce, preset_req) == 0);
        CHECK(strstr(hdr_buf, "Authorization: OPSLET-HMAC-SHA256-ENC ") != NULL);

        /* Verify parse_auth_sig_ex distinguishes plain vs enc */
        {
            const char *auth_line = strstr(hdr_buf, "OPSLET-HMAC-SHA256-ENC ");
            const char *eol = strstr(auth_line, "\r\n");
            size_t alen = (size_t) (eol - auth_line);
            CHECK(opslet_sec_parse_auth_sig_ex(auth_line, alen, &is_enc, sig));
            CHECK(is_enc == true);

            /* Plaintext server must reject encrypted request */
            CHECK_INT_EQ(opslet_sec_http_verify_req_ex(
                             sk, strlen(sk), false, "POST", 4u, "/v1/rpc", 7u, "", 0u, "", 0u,
                             auth_line, alen, "1700000000000", 13u, preset_req, 32u,
                             wire_sha, 64u, wire_sha, 1700000000000ULL, 1000ULL,
                             NULL, "direct", &rctx),
                         OPSLET_SEC_HTTP_ERR_MODE);

            /* Encrypted server accepts and marks rctx.encrypted=true */
            CHECK_INT_EQ(opslet_sec_http_verify_req_ex(
                             sk, strlen(sk), true, "POST", 4u, "/v1/rpc", 7u, "", 0u, "", 0u,
                             auth_line, alen, "1700000000000", 13u, preset_req, 32u,
                             wire_sha, 64u, wire_sha, 1700000000000ULL, 1000ULL,
                             NULL, "direct", &rctx),
                         OPSLET_SEC_HTTP_OK);
            CHECK(rctx.encrypted == true);
        }

        /* Decrypt request body */
        opslet_chacha20_init(&cc, key, nonce, 0u);
        CHECK_INT_EQ(opslet_chacha20_update(&cc, wire_body, dec_body, blen), 0);
        opslet_chacha20_wipe(&cc);
        CHECK(memcmp(dec_body, plain_body, blen) == 0);

        /* Format encrypted response with preset resp_nonce and verify */
        CHECK(opslet_sec_http_format_resp_headers_ex(
                  sk, strlen(sk), 200, &rctx, wire_sha, 1700000000100ULL,
                  false, preset_resp, out_rnonce, resp_hdrs, sizeof(resp_hdrs)) > 0);
        CHECK(strcmp(out_rnonce, preset_resp) == 0);
        CHECK(strstr(resp_hdrs, "X-Opslet-Sig: OPSLET-HMAC-SHA256-ENC ") != NULL);
        {
            const char *sig_line = strstr(resp_hdrs, "OPSLET-HMAC-SHA256-ENC ");
            const char *eol = strstr(sig_line, "\r\n");
            size_t slen = (size_t) (eol - sig_line);
            char got_sha[65], got_rnonce[33];
            uint64_t got_ts = 0u;
            CHECK(opslet_sec_http_verify_resp_ex(
                      sk, strlen(sk), true, 200, "POST", 4u, "/v1/rpc", 7u, "", 0u, "", 0u,
                      preset_req, sig_line, slen, "1700000000100", 13u,
                      preset_resp, 32u, wire_sha, 64u, wire_sha,
                      &got_ts, got_sha, got_rnonce));
            CHECK_U64_EQ(got_ts, 1700000000100ULL);
            CHECK(strcmp(got_sha, wire_sha) == 0);
            CHECK(strcmp(got_rnonce, preset_resp) == 0);
            /* Plaintext client must reject encrypted response */
            CHECK(!opslet_sec_http_verify_resp_ex(
                       sk, strlen(sk), false, 200, "POST", 4u, "/v1/rpc", 7u, "", 0u, "", 0u,
                       preset_req, sig_line, slen, "1700000000100", 13u,
                       preset_resp, 32u, wire_sha, 64u, wire_sha,
                       &got_ts, got_sha, got_rnonce));
        }
    }
}

static void fmt_test_nonce32(uint64_t id, char out[33]) {
    opslet_snprintf(out, 33u, "%016llx%016llx", 0ULL, (unsigned long long) id);
}

static void test_nonce_cache(void) {
    opslet_sec_nonce_cache_t *cache =
        (opslet_sec_nonce_cache_t *) calloc(1u, sizeof(*cache));
    char nonce[33];
    size_t i;

    CHECK(cache != NULL);
    if (cache == NULL) {
        return;
    }

    opslet_sec_nonce_cache_init(cache);

    /* Invalid arguments */
    fmt_test_nonce32(1ULL, nonce);
    CHECK(!opslet_sec_nonce_cache_check_and_add_at(NULL, "scope-a", nonce,
                                                   1000ULL, 2000ULL, 100ULL));
    CHECK(!opslet_sec_nonce_cache_check_and_add_at(cache, "scope-a", NULL,
                                                   1000ULL, 2000ULL, 100ULL));

    /* Basic insert, same-scope replay rejection, cross-scope isolation, TTL expiry */
    CHECK(opslet_sec_nonce_cache_check_and_add_at(cache, "scope-a:tok1", nonce,
                                                  1000ULL, 5000ULL, 100ULL));
    CHECK(!opslet_sec_nonce_cache_check_and_add_at(cache, "scope-a:tok1", nonce,
                                                   1000ULL, 5000ULL, 200ULL));
    CHECK(opslet_sec_nonce_cache_check_and_add_at(cache, "scope-a:tok2", nonce,
                                                  1000ULL, 5000ULL, 200ULL));
    /* Expired entry is compacted and can be reused */
    CHECK(opslet_sec_nonce_cache_check_and_add_at(cache, "scope-a:tok1", nonce,
                                                  1000ULL, 5000ULL,
                                                  100ULL + OPSLET_SEC_NONCE_TTL_MS));

    /* Capacity exhaustion, per-scope monotonic floor, and cross-scope floor isolation */
    opslet_sec_nonce_cache_init(cache);
    for (i = 0u; i < OPSLET_SEC_NONCE_CACHE_CAP; i++) {
        fmt_test_nonce32((uint64_t) (i + 1u), nonce);
        CHECK(opslet_sec_nonce_cache_check_and_add_at(
                  cache, "scope-a", nonce,
                  1000ULL + (uint64_t) i, 50000ULL, 1000ULL));
    }
    CHECK_U64_EQ(cache->count, (uint64_t) OPSLET_SEC_NONCE_CACHE_CAP);

    /* Same-scope insertion with req_ts <= oldest victim_ts (1000) must fail closed */
    fmt_test_nonce32(90001ULL, nonce);
    CHECK(!opslet_sec_nonce_cache_check_and_add_at(
               cache, "scope-a", nonce, 1000ULL, 50000ULL, 1000ULL));

    /* Same-scope insertion with fresher req_ts evicts oldest (ts=1000) -> floor=1001 */
    fmt_test_nonce32(90002ULL, nonce);
    CHECK(opslet_sec_nonce_cache_check_and_add_at(
              cache, "scope-a", nonce, 5000ULL, 50000ULL, 1000ULL));

    /* Floor rejects req_ts < 1001 in scope-a, including fresh nonces */
    fmt_test_nonce32(90003ULL, nonce);
    CHECK(!opslet_sec_nonce_cache_check_and_add_at(
               cache, "scope-a", nonce, 1000ULL, 50000ULL, 1001ULL));
    CHECK(!opslet_sec_nonce_cache_check_and_add_at(
               cache, "scope-a", nonce, 999ULL, 50000ULL, 1001ULL));

    /* Cross-scope isolation: scope-b is unaffected by scope-a's floor */
    fmt_test_nonce32(90004ULL, nonce);
    CHECK(opslet_sec_nonce_cache_check_and_add_at(
              cache, "scope-b", nonce, 999ULL, 50000ULL, 1001ULL));

    /* Once monotonic clock passes floor_expires_ms, scope-a floor expires */
    fmt_test_nonce32(90005ULL, nonce);
    CHECK(opslet_sec_nonce_cache_check_and_add_at(
              cache, "scope-a", nonce, 999ULL, 50000ULL,
              1000ULL + OPSLET_SEC_NONCE_TTL_MS));

    /* Fail-closed when all live entries have req_ts_ms >= now_wall_ms */
    opslet_sec_nonce_cache_init(cache);
    for (i = 0u; i < OPSLET_SEC_NONCE_CACHE_CAP; i++) {
        fmt_test_nonce32(100000ULL + (uint64_t) i, nonce);
        CHECK(opslet_sec_nonce_cache_check_and_add_at(
                  cache, "scope-wall", nonce, 60000ULL, 50000ULL, 2000ULL));
    }
    fmt_test_nonce32(200000ULL, nonce);
    CHECK(!opslet_sec_nonce_cache_check_and_add_at(
               cache, "scope-wall", nonce, 65000ULL, 50000ULL, 2001ULL));
    /* Once wall clock advances past victim req_ts_ms, eviction succeeds */
    CHECK(opslet_sec_nonce_cache_check_and_add_at(
              cache, "scope-wall", nonce, 65000ULL, 70000ULL, 2001ULL));

    free(cache);
}

static void test_sliding_replay_window(void) {
    opslet_sec_replay_win_t win;
    uint64_t s;

    memset(&win, 0, sizeof(win));

    /* NULL and seq == 0 rejection / no-op */
    CHECK(!opslet_sec_win_check(NULL, 1ULL));
    CHECK(!opslet_sec_win_check(&win, 0ULL));
    opslet_sec_win_accept(NULL, 1ULL);
    opslet_sec_win_accept(&win, 0ULL);
    CHECK_U64_EQ(win.max_seq, 0ULL);
    CHECK_U64_EQ(win.bitmap, 0ULL);

    /* First packet seq=1 */
    CHECK(opslet_sec_win_check(&win, 1ULL));
    opslet_sec_win_accept(&win, 1ULL);
    CHECK(!opslet_sec_win_check(&win, 1ULL));
    CHECK_U64_EQ(win.max_seq, 1ULL);

    /* Out-of-order within window */
    CHECK(opslet_sec_win_check(&win, 10ULL));
    opslet_sec_win_accept(&win, 10ULL);
    CHECK(!opslet_sec_win_check(&win, 10ULL));
    CHECK(!opslet_sec_win_check(&win, 1ULL));
    for (s = 2ULL; s <= 9ULL; s++) {
        CHECK(opslet_sec_win_check(&win, s));
    }
    opslet_sec_win_accept(&win, 5ULL);
    CHECK(!opslet_sec_win_check(&win, 5ULL));
    CHECK(opslet_sec_win_check(&win, 4ULL));
    CHECK(opslet_sec_win_check(&win, 6ULL));

    /* Exact 64-slot boundary: max_seq=65 -> seq=2 (diff=63) allowed, seq=1 (diff=64) rejected */
    CHECK(opslet_sec_win_check(&win, 65ULL));
    opslet_sec_win_accept(&win, 65ULL);
    CHECK(!opslet_sec_win_check(&win, 1ULL));
    CHECK(opslet_sec_win_check(&win, 2ULL));
    opslet_sec_win_accept(&win, 2ULL);
    CHECK(!opslet_sec_win_check(&win, 2ULL));
    CHECK(!opslet_sec_win_check(&win, 5ULL));
    CHECK(opslet_sec_win_check(&win, 64ULL));

    /* Large forward jump >= 64 resets bitmap to only new max_seq */
    CHECK(opslet_sec_win_check(&win, 200ULL));
    opslet_sec_win_accept(&win, 200ULL);
    CHECK_U64_EQ(win.max_seq, 200ULL);
    CHECK_U64_EQ(win.bitmap, 1ULL);
    CHECK(!opslet_sec_win_check(&win, 200ULL));
    CHECK(!opslet_sec_win_check(&win, 136ULL)); /* diff == 64 */
    CHECK(opslet_sec_win_check(&win, 137ULL));  /* diff == 63 */
    opslet_sec_win_accept(&win, 137ULL);
    CHECK(!opslet_sec_win_check(&win, 137ULL));
}

static void test_session_pending_prev_and_seen_init(void) {
    const char *sk = "test-secret-state-machine-024";
    const char *ch_id = "ws-sm";
    const char *aad_c2a = "ws-sm:c2a";
    const char *aad_a2c = "ws-sm:a2c";
    opslet_sec_session_t cli;
    opslet_sec_session_t agt;
    uint8_t init1[256], init2[256], resp1[256], resp2[256];
    uint8_t pkt_s1_a[256], pkt_s1_b[256], pkt_agt_s1[256], pkt_s2[256];
    size_t init1_len = 0u, init2_len = 0u, resp1_len = 0u, resp2_len = 0u;
    size_t pkt_s1_a_len = 0u, pkt_s1_b_len = 0u, pkt_agt_s1_len = 0u, pkt_s2_len = 0u;
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    uint8_t rec_type = 0u;
    uint64_t out_sid = 0u;
    uint64_t s1_sid = 0u;
    bool need_rekey = false;
    size_t i;

    opslet_sec_session_init_ex(&cli, false, false);
    opslet_sec_session_init_ex(&agt, true, false);

    /* Establish initial session S1 at t=10000 */
    CHECK_INT_EQ(opslet_sec_session_build_init(&cli, sk, strlen(sk),
                                               aad_c2a, strlen(aad_c2a),
                                               "n1", 2u, 10000ULL,
                                               init1, sizeof(init1), &init1_len), 0);
    CHECK_INT_EQ(opslet_sec_session_handle_init(&agt, sk, strlen(sk),
                                                aad_c2a, strlen(aad_c2a),
                                                aad_a2c, strlen(aad_a2c),
                                                ch_id, strlen(ch_id),
                                                "n1", true, 10000ULL,
                                                init1, init1_len,
                                                NULL, 0u,
                                                resp1, sizeof(resp1), &resp1_len), 0);
    CHECK_INT_EQ(opslet_sec_session_handle_resp_at(&cli, sk, strlen(sk),
                                                   aad_a2c, strlen(aad_a2c),
                                                   ch_id, strlen(ch_id),
                                                   10001ULL, resp1, resp1_len), 0);
    s1_sid = cli.active.sid;
    CHECK(s1_sid != 0ULL && agt.active.sid == s1_sid);

    /* Immediate replay of init1 must be rejected */
    CHECK(opslet_sec_session_handle_init(&agt, sk, strlen(sk),
                                         aad_c2a, strlen(aad_c2a),
                                         aad_a2c, strlen(aad_a2c),
                                         ch_id, strlen(ch_id),
                                         "n1", false, 10002ULL,
                                         init1, init1_len,
                                         NULL, 0u,
                                         resp2, sizeof(resp2), &resp2_len) != 0);

    /* pending[] flood protection: fill all OPSLET_SEC_PENDING_CAP (4) slots */
    for (i = 0u; i < OPSLET_SEC_PENDING_CAP; i++) {
        opslet_sec_session_t flood_cli;
        uint8_t finit[256], fresp[256];
        size_t finit_len = 0u, fresp_len = 0u;
        opslet_sec_session_init_ex(&flood_cli, false, false);
        CHECK_INT_EQ(opslet_sec_session_build_init(&flood_cli, sk, strlen(sk),
                                                   aad_c2a, strlen(aad_c2a),
                                                   "n1", 2u, 10000ULL + (uint64_t) (i * 100u),
                                                   finit, sizeof(finit), &finit_len), 0);
        CHECK_INT_EQ(opslet_sec_session_handle_init(&agt, sk, strlen(sk),
                                                    aad_c2a, strlen(aad_c2a),
                                                    aad_a2c, strlen(aad_a2c),
                                                    ch_id, strlen(ch_id),
                                                    "n1", false, 10000ULL + (uint64_t) (i * 100u),
                                                    finit, finit_len,
                                                    NULL, 0u,
                                                    fresp, sizeof(fresp), &fresp_len), 0);
    }

    /* 5th AUTH_INIT within 1000ms min-hold period must be rejected */
    {
        opslet_sec_session_t extra_cli;
        uint8_t einit[256], eresp[256];
        size_t einit_len = 0u, eresp_len = 0u;
        opslet_sec_session_init_ex(&extra_cli, false, false);
        CHECK_INT_EQ(opslet_sec_session_build_init(&extra_cli, sk, strlen(sk),
                                                   aad_c2a, strlen(aad_c2a),
                                                   "n1", 2u, 10500ULL,
                                                   einit, sizeof(einit), &einit_len), 0);
        CHECK(opslet_sec_session_handle_init(&agt, sk, strlen(sk),
                                             aad_c2a, strlen(aad_c2a),
                                             aad_a2c, strlen(aad_a2c),
                                             ch_id, strlen(ch_id),
                                             "n1", false, 10500ULL,
                                             einit, einit_len,
                                             NULL, 0u,
                                             eresp, sizeof(eresp), &eresp_len) != 0);

        /* Once oldest pending slot has been held >= 1000ms (t=11000), eviction succeeds */
        CHECK_INT_EQ(opslet_sec_session_handle_init(&agt, sk, strlen(sk),
                                                    aad_c2a, strlen(aad_c2a),
                                                    aad_a2c, strlen(aad_a2c),
                                                    ch_id, strlen(ch_id),
                                                    "n1", false, 11000ULL,
                                                    einit, einit_len,
                                                    NULL, 0u,
                                                    eresp, sizeof(eresp), &eresp_len), 0);
    }

    /* Pre-wrap in-flight S1 packets before rekeying to S2 */
    CHECK_INT_EQ(opslet_sec_session_wrap_data(&cli, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                              aad_c2a, strlen(aad_c2a),
                                              (const uint8_t *) "s1-grace", 8u,
                                              pkt_s1_a, sizeof(pkt_s1_a), &pkt_s1_a_len,
                                              &need_rekey), 0);
    CHECK_INT_EQ(opslet_sec_session_wrap_data(&cli, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                              aad_c2a, strlen(aad_c2a),
                                              (const uint8_t *) "s1-late", 7u,
                                              pkt_s1_b, sizeof(pkt_s1_b), &pkt_s1_b_len,
                                              &need_rekey), 0);
    CHECK_INT_EQ(opslet_sec_session_wrap_data(&agt, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                              aad_a2c, strlen(aad_a2c),
                                              (const uint8_t *) "agt-s1", 6u,
                                              pkt_agt_s1, sizeof(pkt_agt_s1), &pkt_agt_s1_len,
                                              &need_rekey), 0);

    /* Rekey to S2 after previous pending slots age past min-hold (t=12000) */
    CHECK_INT_EQ(opslet_sec_session_build_init(&cli, sk, strlen(sk),
                                               aad_c2a, strlen(aad_c2a),
                                               "n1", 2u, 12000ULL,
                                               init2, sizeof(init2), &init2_len), 0);
    CHECK_INT_EQ(opslet_sec_session_handle_init(&agt, sk, strlen(sk),
                                                aad_c2a, strlen(aad_c2a),
                                                aad_a2c, strlen(aad_a2c),
                                                ch_id, strlen(ch_id),
                                                "n1", false, 12000ULL,
                                                init2, init2_len,
                                                NULL, 0u,
                                                resp2, sizeof(resp2), &resp2_len), 0);
    CHECK_INT_EQ(opslet_sec_session_handle_resp_at(&cli, sk, strlen(sk),
                                                   aad_a2c, strlen(aad_a2c),
                                                   ch_id, strlen(ch_id),
                                                   12001ULL, resp2, resp2_len), 0);
    CHECK(cli.active.sid != s1_sid);
    CHECK(cli.prev.active && cli.prev.sid == s1_sid);

    /* Initiator accepts in-flight S1 packet from responder via prev grace slot, rejects replay */
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&cli, aad_a2c, strlen(aad_a2c),
                                                   12002ULL, pkt_agt_s1, pkt_agt_s1_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
                                                   &out_sid), OPSLET_SEC_UNWRAP_OK);
    CHECK_U64_EQ(out_sid, s1_sid);
    CHECK(payload_len == 6u && memcmp(payload, "agt-s1", 6u) == 0);
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&cli, aad_a2c, strlen(aad_a2c),
                                                   12003ULL, pkt_agt_s1, pkt_agt_s1_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
                                                   &out_sid), OPSLET_SEC_UNWRAP_ERR);

    /* First S2 data packet promotes responder pending -> active and shifts S1 -> prev */
    CHECK_INT_EQ(opslet_sec_session_wrap_data(&cli, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                              aad_c2a, strlen(aad_c2a),
                                              (const uint8_t *) "s2-go", 5u,
                                              pkt_s2, sizeof(pkt_s2), &pkt_s2_len,
                                              &need_rekey), 0);
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&agt, aad_c2a, strlen(aad_c2a),
                                                   12005ULL, pkt_s2, pkt_s2_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
                                                   &out_sid), OPSLET_SEC_UNWRAP_OK);
    CHECK_U64_EQ(out_sid, cli.active.sid);
    CHECK(agt.active.sid == cli.active.sid);
    CHECK(agt.prev.active && agt.prev.sid == s1_sid);

    /* Responder still accepts S1 packet inside prev grace window */
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&agt, aad_c2a, strlen(aad_c2a),
                                                   12005ULL + OPSLET_SEC_PENDING_TTL_MS - 1ULL,
                                                   pkt_s1_a, pkt_s1_a_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
                                                   &out_sid), OPSLET_SEC_UNWRAP_OK);
    CHECK_U64_EQ(out_sid, s1_sid);
    CHECK(payload_len == 8u && memcmp(payload, "s1-grace", 8u) == 0);

    /* After prev grace window expires, S1 packet returns UNKNOWN_SID */
    CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(&agt, aad_c2a, strlen(aad_c2a),
                                                   12005ULL + OPSLET_SEC_PENDING_TTL_MS,
                                                   pkt_s1_b, pkt_s1_b_len,
                                                   &rec_type, NULL, 0u, &payload, &payload_len,
                                                   &out_sid), OPSLET_SEC_UNWRAP_UNKNOWN_SID);
    CHECK_U64_EQ(out_sid, s1_sid);
    CHECK(!agt.prev.active);

    /* Even after S1 is completely gone, init1 replay is still rejected via seen_init_nonces */
    CHECK(opslet_sec_session_handle_init(&agt, sk, strlen(sk),
                                         aad_c2a, strlen(aad_c2a),
                                         aad_a2c, strlen(aad_a2c),
                                         ch_id, strlen(ch_id),
                                         "n1", false,
                                         12005ULL + OPSLET_SEC_PENDING_TTL_MS + 1000ULL,
                                         init1, init1_len,
                                         NULL, 0u,
                                         resp2, sizeof(resp2), &resp2_len) != 0);
}

static void test_sec_023_hardening(void) {
    const char *sk = "test-secret-023-hardening";
    const char *aad_c2a = "ws-023:c2a";
    const char *aad_a2c = "ws-023:a2c";
    uint8_t buf[128];
    uint8_t pt_buf[128];
    size_t out_len = 0u;
    const uint8_t sample[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

    /* 1. opslet_sec_rec_seal_ex must reject AEAD ver_alg (0x12) for DATA records */
    CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG_AEAD,
                                        (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                        1ULL, 1ULL, sk, strlen(sk),
                                        aad_c2a, strlen(aad_c2a),
                                        sample, 4u, buf, sizeof(buf), &out_len), -1);
    CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG_AEAD,
                                        (uint8_t) OPSLET_SEC_REC_DATA_FRAME,
                                        1ULL, 1ULL, sk, strlen(sk),
                                        aad_c2a, strlen(aad_c2a),
                                        sample, 4u, buf, sizeof(buf), &out_len), -1);
    /* Control/handshake records (e.g. AUTH_RESET) with ver_alg=0x12 remain valid */
    CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG_AEAD,
                                        (uint8_t) OPSLET_SEC_REC_AUTH_RESET,
                                        1ULL, 0ULL, sk, strlen(sk),
                                        aad_a2c, strlen(aad_a2c),
                                        sample, OPSLET_SEC_NONCE_SIZE,
                                        buf, sizeof(buf), &out_len), 0);

    /* 2. unwrap_data_ex returns ERR before VER_MISMATCH for malformed flags/sid/seq */
    {
        opslet_sec_session_t enc_sess;
        const uint8_t *payload = NULL;
        size_t payload_len = 0u;
        uint8_t rec_type = 0u;
        uint64_t out_sid = 0u;

        opslet_sec_session_init_ex(&enc_sess, true, true);

        /* Mismatched ver_alg (0x11) + non-data flag (AUTH_INIT) -> ERR */
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_AUTH_INIT,
                                            1ULL, 1ULL, sk, strlen(sk),
                                            aad_c2a, strlen(aad_c2a),
                                            sample, 4u, buf, sizeof(buf), &out_len), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &enc_sess, aad_c2a, strlen(aad_c2a), 2000ULL,
                         buf, out_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_ERR);

        /* Mismatched ver_alg (0x11) + sid==0 -> ERR */
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                            0ULL, 1ULL, sk, strlen(sk),
                                            aad_c2a, strlen(aad_c2a),
                                            sample, 4u, buf, sizeof(buf), &out_len), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &enc_sess, aad_c2a, strlen(aad_c2a), 2000ULL,
                         buf, out_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_ERR);

        /* Mismatched ver_alg (0x11) + seq==0 -> ERR */
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                            1ULL, 0ULL, sk, strlen(sk),
                                            aad_c2a, strlen(aad_c2a),
                                            sample, 4u, buf, sizeof(buf), &out_len), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &enc_sess, aad_c2a, strlen(aad_c2a), 2000ULL,
                         buf, out_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_ERR);

        /* Valid DATA_CTRL + non-zero sid + non-zero seq + mismatched ver_alg -> VER_MISMATCH */
        CHECK_INT_EQ(opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG,
                                            (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                            1ULL, 1ULL, sk, strlen(sk),
                                            aad_c2a, strlen(aad_c2a),
                                            sample, 4u, buf, sizeof(buf), &out_len), 0);
        CHECK_INT_EQ(opslet_sec_session_unwrap_data_ex(
                         &enc_sess, aad_c2a, strlen(aad_c2a), 2000ULL,
                         buf, out_len, &rec_type, pt_buf, sizeof(pt_buf),
                         &payload, &payload_len, &out_sid),
                     OPSLET_SEC_UNWRAP_VER_MISMATCH);
    }
}

int main(void) {
    test_validators();
    test_mqtt_client_id();
    test_max_channel_handshake_and_isolation();
    test_rfc8439_and_hex_decode();
    test_aead_session_and_status_and_http_enc();
    test_nonce_cache();
    test_sliding_replay_window();
    test_session_pending_prev_and_seen_init();
    test_sec_023_hardening();

    OPSLET_TEST_SUMMARY();
}
