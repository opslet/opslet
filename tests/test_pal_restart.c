/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/pal.h"
#include "test_util.h"

#include <stdlib.h>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

static void test_self_exe_path(const char *argv0) {
    char exe_path[1024];
    int rc = pal_self_exe_path(argv0, exe_path, sizeof(exe_path));
    CHECK_MSG(rc == 0, "pal_self_exe_path should succeed");
    CHECK_MSG(exe_path[0] != '\0', "pal_self_exe_path should be non-empty");
    CHECK_MSG(pal_path_is_executable(exe_path) == 0, "resolved self exe should be executable");
}

#ifndef _WIN32
static void test_symlink_logical_exe_path(const char *real_self) {
    char tmp_base[256];
    char tmp_dir[320];
    char link_path[384];
    char resolved[1024];

    CHECK_INT_EQ(pal_temp_dir(tmp_base, sizeof(tmp_base)), 0);
    snprintf(tmp_dir, sizeof(tmp_dir), "%s/opslet-pal-test-%lu", tmp_base, pal_getpid());
    (void) mkdir(tmp_dir, 0700);
    snprintf(link_path, sizeof(link_path), "%s/opslet-link", tmp_dir);
    (void) unlink(link_path);
    if (symlink(real_self, link_path) == 0) {
        int rc = pal_self_exe_path(link_path, resolved, sizeof(resolved));
        CHECK_MSG(rc == 0, "pal_self_exe_path with symlink argv0 should succeed");
        CHECK_MSG(strcmp(resolved, link_path) == 0,
                  "pal_self_exe_path should preserve validated final symlink path");
        (void) unlink(link_path);
    }
    (void) rmdir(tmp_dir);
}

static void test_probe_posix(void) {
    char out_buf[256];
    char err_buf[256];
    char probe_err[256];
    int exit_code = -1;
    pal_atomic_flag_t cancel_flag = 0;
    int rc;

    /* 1. Normal exit 0 with stdout & stderr capture */
    {
        const char *argv_ok[] = { "/bin/sh", "-c", "printf hello-out; printf hello-err >&2; exit 0", NULL };
        rc = pal_run_probe("/bin/sh", argv_ok, 5000u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        CHECK_MSG(rc == PAL_PROBE_OK, "probe ok rc");
        CHECK_MSG(exit_code == 0, "probe ok exit_code == 0");
        CHECK_MSG(strcmp(out_buf, "hello-out") == 0, "probe captured stdout");
        CHECK_MSG(strcmp(err_buf, "hello-err") == 0, "probe captured stderr");
    }

    /* 2. Non-zero exit code */
    {
        const char *argv_fail[] = { "/bin/sh", "-c", "printf 'bad config\\n' >&2; exit 2", NULL };
        rc = pal_run_probe("/bin/sh", argv_fail, 5000u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        CHECK_MSG(rc == PAL_PROBE_OK, "probe non-zero exit returns PAL_PROBE_OK");
        CHECK_MSG(exit_code == 2, "probe non-zero exit_code == 2");
        CHECK_MSG(strstr(err_buf, "bad config") != NULL, "probe captured stderr message");
    }

    /* 3. Timeout kills slow child process group */
    {
        const char *argv_slow[] = { "/bin/sh", "-c", "sleep 5", NULL };
        uint64_t t0 = pal_time_ms();
        rc = pal_run_probe("/bin/sh", argv_slow, 200u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        uint64_t elapsed = pal_time_ms() - t0;
        CHECK_MSG(rc == PAL_PROBE_TIMEOUT, "probe slow command times out");
        CHECK_MSG(elapsed < 2000u, "probe timeout returns promptly");
    }

    /* 4. Continuous high-throughput output must NOT starve timeout deadline */
    {
        const char *argv_flood[] = {
            "/bin/sh", "-c",
            "while true; do printf '0123456789abcdef0123456789abcdef\\n'; done",
            NULL
        };
        uint64_t t0 = pal_time_ms();
        rc = pal_run_probe("/bin/sh", argv_flood, 250u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        uint64_t elapsed = pal_time_ms() - t0;
        CHECK_MSG(rc == PAL_PROBE_TIMEOUT, "probe flood writer still hits timeout");
        CHECK_MSG(elapsed < 2000u, "probe flood writer returns promptly");
    }

    /* 5. Escaped grandchild holding pipe open after direct child exits is cleaned on timeout */
    {
        const char *argv_gc[] = { "/bin/sh", "-c", "sleep 5 & exit 0", NULL };
        uint64_t t0 = pal_time_ms();
        rc = pal_run_probe("/bin/sh", argv_gc, 250u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        uint64_t elapsed = pal_time_ms() - t0;
        CHECK_MSG(rc == PAL_PROBE_TIMEOUT, "probe with pipe-holding grandchild times out cleanly");
        CHECK_MSG(elapsed < 2000u, "probe grandchild timeout returns promptly");
    }

    /* 6. Immediate pre-fork cancel via atomic cancel_flag */
    {
        const char *argv_cancel[] = { "/bin/sh", "-c", "sleep 5", NULL };
        pal_flag_set(&cancel_flag);
        CHECK_MSG(pal_flag_get(&cancel_flag), "pal_flag_get sees set flag");
        rc = pal_run_probe("/bin/sh", argv_cancel, 5000u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        CHECK_MSG(rc == PAL_PROBE_CANCELED, "probe respects cancel_flag");
        cancel_flag = 0;
    }

    /* 7. Missing binary returns PAL_PROBE_ERR */
    {
        const char *argv_missing[] = { "/nonexistent/opslet-probe-missing", NULL };
        rc = pal_run_probe("/nonexistent/opslet-probe-missing", argv_missing, 2000u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        CHECK_MSG(rc == PAL_PROBE_ERR, "probe missing binary returns PAL_PROBE_ERR");
    }
}
#else
static void test_probe_win32(const char *self_path) {
    char out_buf[512];
    char err_buf[512];
    char probe_err[256];
    int exit_code = -1;
    pal_atomic_flag_t cancel_flag = 0;
    int rc;

    /* 1. Self-invoke with tricky Windows quoting args (spaces, quotes, trailing backslashes, empty) */
    {
        const char *argv_echo[] = {
            self_path,
            "--probe-echo",
            "hello world",
            "a\"b\\c\\",
            "",
            "-V",
            NULL
        };
        rc = pal_run_probe(self_path, argv_echo, 5000u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        CHECK_MSG(rc == PAL_PROBE_OK, "win32 probe echo rc");
        CHECK_MSG(exit_code == 0, "win32 probe echo exit 0");
        CHECK_MSG(strcmp(out_buf, "[hello world][a\"b\\c\\][][-V]") == 0,
              "win32 probe preserves spaces, quotes, backslashes, and empty arg");
    }

    /* 2. Pre-spawn cancel_flag */
    {
        const char *argv_cancel[] = { self_path, "--probe-echo", NULL };
        pal_flag_set(&cancel_flag);
        rc = pal_run_probe(self_path, argv_cancel, 5000u, &cancel_flag,
                           out_buf, sizeof(out_buf), err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        CHECK_MSG(rc == PAL_PROBE_CANCELED, "win32 probe respects cancel_flag");
        cancel_flag = 0;
    }
}
#endif

static void test_probe_large_output(const char *self_path) {
    char *large_buf = (char *) malloc(16384u);
    char err_buf[256];
    char probe_err[256];
    int exit_code = -1;
    pal_atomic_flag_t cancel_flag = 0;
#ifndef _WIN32
    const char *probe_exe = "/bin/sh";
    const char *argv_large[] = {
        "/bin/sh",
        "-c",
        "i=0; while [ \"$i\" -lt 80 ]; do "
        "printf '  line-%02d: 0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdef\\n' \"$i\"; "
        "i=$((i + 1)); "
        "done; "
        "printf 'OPSLET_PROBE_TAIL_MARKER\\n'",
        NULL
    };
    (void) self_path;
#else
    const char *probe_exe = self_path;
    const char *argv_large[] = { self_path, "--probe-large-output", NULL };
#endif
    int rc;

    CHECK_MSG(large_buf != NULL, "allocate 16 KiB probe capture buffer");
    if (large_buf == NULL) {
        return;
    }
    rc = pal_run_probe(probe_exe, argv_large, 5000u, &cancel_flag,
                       large_buf, 16384u, err_buf, sizeof(err_buf),
                       &exit_code, probe_err, sizeof(probe_err));
    CHECK_MSG(rc == PAL_PROBE_OK, "large output probe rc == PAL_PROBE_OK");
    CHECK_MSG(exit_code == 0, "large output probe exit_code == 0");
    CHECK_MSG(strlen(large_buf) > 4096u, "large output probe captures >4 KiB stdout");
    CHECK_MSG(strstr(large_buf, "OPSLET_PROBE_TAIL_MARKER") != NULL,
              "large output probe preserves trailing marker without truncation");
    free(large_buf);
}

int main(int argc, char **argv) {
    char self_path[1024];

    if (argc >= 2 && strcmp(argv[1], "--probe-echo") == 0) {
        int i;
        for (i = 2; i < argc; i++) {
            printf("[%s]", argv[i]);
        }
        return 0;
    }
#ifdef _WIN32
    if (argc >= 2 && strcmp(argv[1], "--probe-large-output") == 0) {
        int i;
        for (i = 0; i < 80; i++) {
            printf("  line-%02d: 0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdef\n", i);
        }
        printf("OPSLET_PROBE_TAIL_MARKER\n");
        return 0;
    }
#endif

    test_self_exe_path(argv != NULL ? argv[0] : NULL);

#ifndef _WIN32
    if (pal_self_exe_path(argv != NULL ? argv[0] : NULL, self_path, sizeof(self_path)) == 0) {
        test_symlink_logical_exe_path(self_path);
    }
    test_probe_posix();
    test_probe_large_output(NULL);
#else
    if (pal_self_exe_path(argv != NULL ? argv[0] : NULL, self_path, sizeof(self_path)) == 0) {
        test_probe_large_output(self_path);
        test_probe_win32(self_path);
    }
#endif

    OPSLET_TEST_SUMMARY();
}
