/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/conf.h"
#include "opslet/pal.h"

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

typedef struct {
    char token[64];
    char host[128];
    bool tls_insecure;
    int  kv_calls;
    int  json_calls;
} test_conf_ctx_t;

static int test_kv_cb(const char *key, const char *val, void *user_data,
                      char *err_buf, size_t err_cap) {
    test_conf_ctx_t *ctx = (test_conf_ctx_t *) user_data;
    ctx->kv_calls++;
    if (strcmp(key, "token") == 0) {
        snprintf(ctx->token, sizeof(ctx->token), "%s", val);
    } else if (strcmp(key, "host") == 0) {
        snprintf(ctx->host, sizeof(ctx->host), "%s", val);
    } else if (strcmp(key, "tls_insecure") == 0) {
        if (!opslet_parse_bool_strict(val, &ctx->tls_insecure)) {
            snprintf(err_buf, err_cap, "invalid tls_insecure '%s'", val);
            return -1;
        }
    } else {
        snprintf(err_buf, err_cap, "unknown config key '%s'", key);
        return -1;
    }
    return 0;
}

static int test_json_cb(const char *buf, size_t len, void *user_data,
                        char *err_buf, size_t err_cap) {
    test_conf_ctx_t *ctx = (test_conf_ctx_t *) user_data;
    bool found = false;
    ctx->json_calls++;
    if (opslet_conf_json_str(buf, len, "token", ctx->token, sizeof(ctx->token),
                             &found, err_buf, err_cap) != 0) {
        return -1;
    }
    if (opslet_conf_json_bool(buf, len, "tls_insecure", &ctx->tls_insecure,
                              &found, err_buf, err_cap) != 0) {
        return -1;
    }
    return 0;
}

static void write_tmp_file(const char *path, const void *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL);
    if (fp != NULL) {
        CHECK(fwrite(data, 1, len, fp) == len);
        fclose(fp);
    }
}

static void test_strict_bool(void) {
    bool b = false;
    CHECK(opslet_parse_bool_strict("1", &b) && b == true);
    CHECK(opslet_parse_bool_strict("true", &b) && b == true);
    CHECK(opslet_parse_bool_strict("TRUE", &b) && b == true);
    CHECK(opslet_parse_bool_strict("Yes", &b) && b == true);
    CHECK(opslet_parse_bool_strict("on", &b) && b == true);
    CHECK(opslet_parse_bool_strict("0", &b) && b == false);
    CHECK(opslet_parse_bool_strict("false", &b) && b == false);
    CHECK(opslet_parse_bool_strict("FALSE", &b) && b == false);
    CHECK(opslet_parse_bool_strict("No", &b) && b == false);
    CHECK(opslet_parse_bool_strict("OFF", &b) && b == false);

    CHECK(!opslet_parse_bool_strict(NULL, &b));
    CHECK(!opslet_parse_bool_strict("", &b));
    CHECK(!opslet_parse_bool_strict("2", &b));
    CHECK(!opslet_parse_bool_strict("flase", &b));
    CHECK(!opslet_parse_bool_strict("true ", &b));
    CHECK(!opslet_parse_bool_strict("invalid", &b));
}

static void test_conf_files(void) {
    char tmp_dir[256];
    char kv_path[320];
    char json_path[320];
    char bad_path[320];
    char err[256];
    test_conf_ctx_t ctx;

    CHECK_INT_EQ(pal_temp_dir(tmp_dir, sizeof(tmp_dir)), 0);
    snprintf(kv_path, sizeof(kv_path), "%s/opslet_test_kv.conf", tmp_dir);
    snprintf(json_path, sizeof(json_path), "%s/opslet_test_json.conf", tmp_dir);
    snprintf(bad_path, sizeof(bad_path), "%s/opslet_test_bad.conf", tmp_dir);

    /* key=value with UTF-8 BOM, comments, CRLF, and quotes */
    {
        const char *kv =
            "\xEF\xBB\xBF"
            "# comment line\r\n"
            "\r\n"
            "  token = \"sec-123\"  \r\n"
            "host = 'http://127.0.0.1:9000'\n"
            "tls_insecure = TRUE\n";
        write_tmp_file(kv_path, kv, strlen(kv));
        memset(&ctx, 0, sizeof(ctx));
        CHECK_INT_EQ(opslet_conf_load_file(kv_path, test_json_cb, test_kv_cb,
                                           &ctx, err, sizeof(err)), 0);
        CHECK_INT_EQ(ctx.kv_calls, 3);
        CHECK_INT_EQ(ctx.json_calls, 0);
        CHECK(strcmp(ctx.token, "sec-123") == 0);
        CHECK(strcmp(ctx.host, "http://127.0.0.1:9000") == 0);
        CHECK(ctx.tls_insecure == true);
        pal_file_remove(kv_path);
    }

    /* JSON with UTF-8 BOM and whitespace */
    {
        const char *js = "\xEF\xBB\xBF  {\"token\":\"j-tok\",\"tls_insecure\":false}\n";
        write_tmp_file(json_path, js, strlen(js));
        memset(&ctx, 0, sizeof(ctx));
        ctx.tls_insecure = true;
        CHECK_INT_EQ(opslet_conf_load_file(json_path, test_json_cb, test_kv_cb,
                                           &ctx, err, sizeof(err)), 0);
        CHECK_INT_EQ(ctx.json_calls, 1);
        CHECK_INT_EQ(ctx.kv_calls, 0);
        CHECK(strcmp(ctx.token, "j-tok") == 0);
        CHECK(ctx.tls_insecure == false);
        pal_file_remove(json_path);
    }

    /* Invalid boolean & unknown key must fail */
    {
        const char *bad_bool = "tls_insecure=flase\n";
        write_tmp_file(bad_path, bad_bool, strlen(bad_bool));
        memset(&ctx, 0, sizeof(ctx));
        CHECK_INT_EQ(opslet_conf_load_file(bad_path, test_json_cb, test_kv_cb,
                                           &ctx, err, sizeof(err)), -1);
        CHECK(err[0] != '\0');
        pal_file_remove(bad_path);
    }
    {
        const char *bad_key = "listen_addr=http://127.0.0.1:8380\n";
        write_tmp_file(bad_path, bad_key, strlen(bad_key));
        memset(&ctx, 0, sizeof(ctx));
        CHECK_INT_EQ(opslet_conf_load_file(bad_path, test_json_cb, test_kv_cb,
                                           &ctx, err, sizeof(err)), -1);
        CHECK(strstr(err, "unknown config key") != NULL);
        pal_file_remove(bad_path);
    }
    {
        const char *bad_json_bool = "{\"tls_insecure\":\"true\"}";
        write_tmp_file(bad_path, bad_json_bool, strlen(bad_json_bool));
        memset(&ctx, 0, sizeof(ctx));
        CHECK_INT_EQ(opslet_conf_load_file(bad_path, test_json_cb, test_kv_cb,
                                           &ctx, err, sizeof(err)), -1);
        CHECK(err[0] != '\0');
        pal_file_remove(bad_path);
    }
    {
        const char bad_nul[] = "token=abc\0host=http://127.0.0.1:8380\n";
        write_tmp_file(bad_path, bad_nul, sizeof(bad_nul) - 1u);
        memset(&ctx, 0, sizeof(ctx));
        CHECK_INT_EQ(opslet_conf_load_file(bad_path, test_json_cb, test_kv_cb,
                                           &ctx, err, sizeof(err)), -1);
        CHECK(strstr(err, "NUL") != NULL);
        pal_file_remove(bad_path);
    }
}

static void test_json_helpers(void) {
    char err[256];
    char sbuf[16];
    uint32_t u32 = 0u;
    uint64_t u64 = 0ULL;
    bool bval = false;
    bool found = false;

    /* found == NULL null-safety across all opslet_conf_json_* helpers */
    {
        const char *js =
            "{\"s\":\"ok\",\"u32\":4294967295,\"u64\":18446744073709551615,"
            "\"b\":true,\"n\":null}";
        size_t jlen = strlen(js);

        sbuf[0] = '\0';
        CHECK_INT_EQ(opslet_conf_json_str(js, jlen, "s", sbuf, sizeof(sbuf),
                                          NULL, err, sizeof(err)), 0);
        CHECK(strcmp(sbuf, "ok") == 0);

        CHECK_INT_EQ(opslet_conf_json_u32(js, jlen, "u32", &u32,
                                          NULL, err, sizeof(err)), 0);
        CHECK(u32 == 4294967295u);

        CHECK_INT_EQ(opslet_conf_json_u64(js, jlen, "u64", &u64,
                                          NULL, err, sizeof(err)), 0);
        CHECK(u64 == 18446744073709551615ULL);

        CHECK_INT_EQ(opslet_conf_json_bool(js, jlen, "b", &bval,
                                           NULL, err, sizeof(err)), 0);
        CHECK(bval == true);

        /* Missing and null keys with found == NULL succeed and preserve output */
        u32 = 77u;
        u64 = 88ULL;
        bval = true;
        snprintf(sbuf, sizeof(sbuf), "%s", "keep");
        CHECK_INT_EQ(opslet_conf_json_str(js, jlen, "missing", sbuf, sizeof(sbuf),
                                          NULL, err, sizeof(err)), 0);
        CHECK(strcmp(sbuf, "keep") == 0);
        CHECK_INT_EQ(opslet_conf_json_str(js, jlen, "n", sbuf, sizeof(sbuf),
                                          NULL, err, sizeof(err)), 0);
        CHECK(strcmp(sbuf, "keep") == 0);
        CHECK_INT_EQ(opslet_conf_json_u32(js, jlen, "missing", &u32,
                                          NULL, err, sizeof(err)), 0);
        CHECK(u32 == 77u);
        CHECK_INT_EQ(opslet_conf_json_u32(js, jlen, "n", &u32,
                                          NULL, err, sizeof(err)), 0);
        CHECK(u32 == 77u);
        CHECK_INT_EQ(opslet_conf_json_u64(js, jlen, "missing", &u64,
                                          NULL, err, sizeof(err)), 0);
        CHECK(u64 == 88ULL);
        CHECK_INT_EQ(opslet_conf_json_u64(js, jlen, "n", &u64,
                                          NULL, err, sizeof(err)), 0);
        CHECK(u64 == 88ULL);
        CHECK_INT_EQ(opslet_conf_json_bool(js, jlen, "missing", &bval,
                                           NULL, err, sizeof(err)), 0);
        CHECK(bval == true);
        CHECK_INT_EQ(opslet_conf_json_bool(js, jlen, "n", &bval,
                                           NULL, err, sizeof(err)), 0);
        CHECK(bval == true);

        /* found != NULL tracks present vs missing/null accurately */
        found = false;
        CHECK_INT_EQ(opslet_conf_json_u32(js, jlen, "u32", &u32,
                                          &found, err, sizeof(err)), 0);
        CHECK(found == true);
        CHECK_INT_EQ(opslet_conf_json_u32(js, jlen, "n", &u32,
                                          &found, err, sizeof(err)), 0);
        CHECK(found == false);
        found = true;
        CHECK_INT_EQ(opslet_conf_json_u64(js, jlen, "missing", &u64,
                                          &found, err, sizeof(err)), 0);
        CHECK(found == false);
    }

    /* opslet_conf_json_u32 / u64 edge cases and error reporting */
    {
        const char *js_zero = "{\"a\":0,\"b\":-0,\"c\":42.0}";
        size_t zlen = strlen(js_zero);
        u32 = 1u;
        u64 = 1ULL;
        CHECK_INT_EQ(opslet_conf_json_u32(js_zero, zlen, "a", &u32,
                                          &found, err, sizeof(err)), 0);
        CHECK(found == true && u32 == 0u);
        CHECK_INT_EQ(opslet_conf_json_u32(js_zero, zlen, "b", &u32,
                                          &found, err, sizeof(err)), 0);
        CHECK(found == true && u32 == 0u);
        CHECK_INT_EQ(opslet_conf_json_u64(js_zero, zlen, "c", &u64,
                                          &found, err, sizeof(err)), 0);
        CHECK(found == true && u64 == 42ULL);
    }
    {
        const char *js_bad =
            "{\"u32_ovf\":4294967296,\"u64_ovf\":18446744073709551616,"
            "\"neg\":-1,\"frac\":1.5,\"str\":\"123\"}";
        size_t blen = strlen(js_bad);

        err[0] = '\0';
        CHECK_INT_EQ(opslet_conf_json_u32(js_bad, blen, "u32_ovf", &u32,
                                          NULL, err, sizeof(err)), -1);
        CHECK(err[0] != '\0');
        CHECK_INT_EQ(opslet_conf_json_u32(js_bad, blen, "neg", &u32,
                                          NULL, NULL, 0u), -1);
        CHECK_INT_EQ(opslet_conf_json_u32(js_bad, blen, "str", &u32,
                                          NULL, err, sizeof(err)), -1);
        CHECK_INT_EQ(opslet_conf_json_u64(js_bad, blen, "u64_ovf", &u64,
                                          NULL, err, sizeof(err)), -1);
        CHECK_INT_EQ(opslet_conf_json_u64(js_bad, blen, "neg", &u64,
                                          NULL, err, sizeof(err)), -1);
        CHECK_INT_EQ(opslet_conf_json_u64(js_bad, blen, "frac", &u64,
                                          NULL, err, sizeof(err)), -1);
        CHECK_INT_EQ(opslet_conf_json_str("{bad json", 9u, "k", sbuf, sizeof(sbuf),
                                          NULL, err, sizeof(err)), -1);
        CHECK(strstr(err, "invalid JSON") != NULL);
    }
}

int main(void) {
    test_strict_bool();
    test_conf_files();
    test_json_helpers();
    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: %d checks\n", g_checks);
    return 0;
}
