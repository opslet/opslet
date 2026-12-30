/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "session.h"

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

#define CHECK_STR_EQ(actual, expected) do { \
    const char *_act = (actual); \
    const char *_exp = (expected); \
    g_checks++; \
    if (_act == NULL || _exp == NULL || strcmp(_act, _exp) != 0) { \
        fprintf(stderr, "FAIL %s:%d: \"%s\" != \"%s\"\n", \
                __FILE__, __LINE__, _act ? _act : "(null)", _exp ? _exp : "(null)"); \
        g_failures++; \
    } \
} while (0)

static const char *find_env(const cli_session_t *s, const char *key) {
    size_t i;
    for (i = 0; i < s->env_count; i++) {
        if (strcmp(s->envs[i].key, key) == 0) {
            return s->envs[i].val;
        }
    }
    return NULL;
}

static void test_unquoted_shell_ops_and_export(void) {
    cli_session_t sess;
    int ec = 99;

    /* Unquoted tilde expansion positions must defer to remote shell */
    CHECK(cli_session_has_unquoted_shell_ops("~/work"));
    CHECK(cli_session_has_unquoted_shell_ops("FOO=1 ~/work"));
    CHECK(cli_session_has_unquoted_shell_ops("DIR=~/work"));
    CHECK(cli_session_has_unquoted_shell_ops("DIR=~"));
    CHECK(cli_session_has_unquoted_shell_ops("DIR=~root/work"));
    CHECK(cli_session_has_unquoted_shell_ops("PATH=/usr/bin:~/bin"));
    CHECK(cli_session_has_unquoted_shell_ops("PATH=~/bin:/usr/bin"));
    CHECK(cli_session_has_unquoted_shell_ops("PATH=/a\\\\:~/bin"));

    /* Trailing unescaped backslash must defer to remote shell */
    CHECK(cli_session_has_unquoted_shell_ops("A=1\\"));
    CHECK(cli_session_has_unquoted_shell_ops("A=1\\\\\\"));
    CHECK(cli_session_has_unquoted_shell_ops("A=\"\"\\"));

    /* Quoted/escaped tilde, mid-word tilde, and escaped backslash remain local */
    CHECK(!cli_session_has_unquoted_shell_ops("DIR='~/work'"));
    CHECK(!cli_session_has_unquoted_shell_ops("DIR=\"~/work\""));
    CHECK(!cli_session_has_unquoted_shell_ops("DIR=\\~/work"));
    CHECK(!cli_session_has_unquoted_shell_ops("PATH=/usr/bin:\\~/bin"));
    CHECK(!cli_session_has_unquoted_shell_ops("A=foo~bar"));
    CHECK(!cli_session_has_unquoted_shell_ops("A=bar~"));
    CHECK(!cli_session_has_unquoted_shell_ops("A=1\\\\"));
    CHECK(!cli_session_has_unquoted_shell_ops("A=foo\\:~/bin"));
    CHECK(!cli_session_has_unquoted_shell_ops("A='foo:'~/bin"));
    CHECK(!cli_session_has_unquoted_shell_ops("A=1 # ~/comment \\"));

    memset(&sess, 0, sizeof(sess));

    /* Remote-deferred export / unset cases */
    CHECK(!cli_session_try_handle_export(&sess, "export DIR=~/work", &ec));
    CHECK(!cli_session_try_handle_export(&sess, "export PATH=/usr/bin:~/bin", &ec));
    CHECK(!cli_session_try_handle_export(&sess, "export A=1\\", &ec));
    CHECK(!cli_session_try_handle_unset(&sess, "unset FOO\\", &ec));
    CHECK_INT_EQ(sess.env_count, 0);

    /* Locally handled export cases */
    ec = 99;
    CHECK(cli_session_try_handle_export(&sess, "export D1='~/work' D2=\"~/work\" D3=\\~/work", &ec));
    CHECK_INT_EQ(ec, 0);
    CHECK_STR_EQ(find_env(&sess, "D1"), "~/work");
    CHECK_STR_EQ(find_env(&sess, "D2"), "~/work");
    CHECK_STR_EQ(find_env(&sess, "D3"), "~/work");

    ec = 99;
    CHECK(cli_session_try_handle_export(&sess, "export MID=foo~bar BS=1\\\\", &ec));
    CHECK_INT_EQ(ec, 0);
    CHECK_STR_EQ(find_env(&sess, "MID"), "foo~bar");
    CHECK_STR_EQ(find_env(&sess, "BS"), "1\\");

    ec = 99;
    CHECK(cli_session_try_handle_unset(&sess, "unset MID BS", &ec));
    CHECK_INT_EQ(ec, 0);
    CHECK(find_env(&sess, "MID") == NULL);
    CHECK(find_env(&sess, "BS") == NULL);

    cli_session_free(&sess);
}

static void test_normalize_remote_path(void) {
    char out[256];

    /* POSIX paths preserve backslashes, colons, and spaces */
    CHECK_INT_EQ(cli_session_normalize_remote_path("/home/alice", "../etc/hosts", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "/home/etc/hosts");
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "a\\b.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "/tmp/a\\b.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "a\\..\\b", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "/tmp/a\\..\\b");
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "a:b.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "/tmp/a:b.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", " spaced ", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "/tmp/ spaced ");

    /* Windows drive absolute and drive-rooted paths */
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "c:/Users/alice/../bob", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\Users\\bob");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "/Windows/System32", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\Windows\\System32");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "\\Windows", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\Windows");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "/", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\");

    /* Windows same-drive relative paths */
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "C:foo.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\Users\\alice\\foo.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "c:../bob/a.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\Users\\bob\\a.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "C:../../../x", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\x");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "C:", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\Users\\alice");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\", "C:", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\");

    /* Windows different-drive relative paths preserve drive-relative semantics */
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "D:foo.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "D:foo.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "d:sub/./a/../b.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "D:sub\\b.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "D:../foo.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "D:..\\foo.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "D:a/../../foo.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "D:..\\foo.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "D:", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "D:");

    /* Windows UNC paths & clamping at share root */
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\server\\share\\dir", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share\\dir");
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\server\\share\\", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share");
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\server\\share\\a\\..\\..\\b", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share\\b");
    CHECK_INT_EQ(cli_session_normalize_remote_path("\\\\server\\share\\dir", "/sub", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share\\sub");
    CHECK_INT_EQ(cli_session_normalize_remote_path("\\\\server\\share\\dir", "\\sub\\f.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share\\sub\\f.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("\\\\server\\share\\dir", "/", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share");
    CHECK_INT_EQ(cli_session_normalize_remote_path("\\\\server\\share\\dir", "sub/a.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share\\dir\\sub\\a.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("\\\\server\\share\\dir", "../../outside", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share\\outside");
    CHECK_INT_EQ(cli_session_normalize_remote_path("\\\\server\\share\\dir", "../../..", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "\\\\server\\share");
    CHECK_INT_EQ(cli_session_normalize_remote_path("\\\\server\\share\\dir", "D:foo.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "D:foo.txt");
    CHECK_INT_EQ(cli_session_normalize_remote_path("\\\\server\\share\\dir", "C:\\Temp\\a.txt", out, sizeof(out)), 0);
    CHECK_STR_EQ(out, "C:\\Temp\\a.txt");

    /* Malformed UNC paths & buffer boundary guards */
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "\\\\server", out, sizeof(out)), -1);
    CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "\\\\", out, sizeof(out)), -1);
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\server\\..\\dir", out, sizeof(out)), -1);
    CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\\\server\\share", out, sizeof(out)), -1);

    {
        char tiny[8];
        CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\a\\b", tiny, 5u), -1);
        CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\a\\b", tiny, 6u), 0);
        CHECK_STR_EQ(tiny, "\\\\a\\b");
        CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\a\\b\\c", tiny, 7u), -1);
        CHECK_INT_EQ(cli_session_normalize_remote_path("/tmp", "\\\\a\\b\\c", tiny, 8u), 0);
        CHECK_STR_EQ(tiny, "\\\\a\\b\\c");
        CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "D:ab", tiny, 4u), -1);
        CHECK_INT_EQ(cli_session_normalize_remote_path("C:\\Users\\alice", "D:ab", tiny, 5u), 0);
        CHECK_STR_EQ(tiny, "D:ab");
    }
}

int main(void) {
    test_unquoted_shell_ops_and_export();
    test_normalize_remote_path();
    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: %d checks\n", g_checks);
    return 0;
}
