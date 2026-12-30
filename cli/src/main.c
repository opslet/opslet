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

#include "args.h"
#include "client.h"
#include "opslet/fmt.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "session.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLI_MAX_SCRIPT_SIZE   (4u * 1024u * 1024u)
#define CLI_MAX_CAPTURE_BYTES (64u * 1024u * 1024u)

static void print_error(bool json_mode, int code, const char *msg) {
    const char *m = (msg != NULL && msg[0] != '\0') ? msg : "unknown error";
    if (json_mode) {
        opslet_jbuf_t jb;
        char *s;
        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"error\":{\"code\":");
        (void) opslet_jbuf_append_i64(&jb, code);
        (void) opslet_jbuf_append_cstr(&jb, ",\"msg\":");
        (void) opslet_jbuf_append_json_cstr(&jb, m);
        (void) opslet_jbuf_append_cstr(&jb, "}}\n");
        s = opslet_jbuf_detach(&jb, NULL);
        if (s != NULL) {
            cli_fputs_stderr(s);
            free(s);
        } else {
            cli_printf_stderr("{\"error\":{\"code\":%d,\"msg\":\"error\"}}\n", code);
        }
    } else {
        if (code != 0) {
            cli_printf_stderr("error (%d): %s\n", code, m);
        } else {
            cli_printf_stderr("error: %s\n", m);
        }
    }
}

/* =========================================================================
 * Dynamic byte buffer helper (for --json capture & script loading)
 * ========================================================================= */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   oom;
} dyn_buf_t;

static void dyn_buf_append(dyn_buf_t *b, const uint8_t *src, size_t len) {
    if (b->oom || len == 0u) {
        return;
    }
    if (len > CLI_MAX_CAPTURE_BYTES || b->len > CLI_MAX_CAPTURE_BYTES - len) {
        b->oom = true;
        return;
    }
    if (b->len + len + 1u > b->cap) {
        size_t ncap = (b->cap == 0u) ? 4096u : b->cap;
        char *nb;
        while (ncap < b->len + len + 1u) {
            if (ncap >= (CLI_MAX_CAPTURE_BYTES + 1u) / 2u) {
                ncap = CLI_MAX_CAPTURE_BYTES + 1u;
                break;
            }
            ncap *= 2u;
        }
        nb = (char *) realloc(b->data, ncap);
        if (nb == NULL) {
            b->oom = true;
            return;
        }
        b->data = nb;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, src, len);
    b->len += len;
    b->data[b->len] = '\0';
}

static void dyn_buf_free(dyn_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = false;
}

/* Load script source from a regular file or '-' (stdin), capped at 4 MiB. */
static char *load_script_source(const char *path, size_t *out_len, cli_err_t *err) {
    FILE *fp;
    bool is_stdin = (strcmp(path, "-") == 0);
    dyn_buf_t b;
    uint8_t chunk[8192];

    memset(&b, 0, sizeof(b));
    *out_len = 0u;

    if (is_stdin) {
        for (;;) {
            int n;
            if (cli_sigint_pending()) {
                dyn_buf_free(&b);
                err->code = OPSLET_ERR_TIMEOUT;
                opslet_snprintf(err->msg, sizeof(err->msg), "interrupted");
                return NULL;
            }
            n = cli_read_stdin(chunk, sizeof(chunk));
            if (n < 0) {
                if (errno == EINTR) {
                    if (cli_sigint_pending()) {
                        dyn_buf_free(&b);
                        err->code = OPSLET_ERR_TIMEOUT;
                        opslet_snprintf(err->msg, sizeof(err->msg), "interrupted");
                        return NULL;
                    }
                    continue;
                }
                dyn_buf_free(&b);
                err->code = OPSLET_ERR_INTERNAL_ERROR;
                opslet_snprintf(err->msg, sizeof(err->msg), "failed to read script from stdin: %s",
                         strerror(errno));
                return NULL;
            }
            if (n == 0) {
                break;
            }
            if (b.len + (size_t) n > CLI_MAX_SCRIPT_SIZE) {
                dyn_buf_free(&b);
                err->code = OPSLET_ERR_BAD_REQUEST;
                opslet_snprintf(err->msg, sizeof(err->msg), "script exceeds maximum size (4 MiB)");
                return NULL;
            }
            dyn_buf_append(&b, chunk, (size_t) n);
            if (b.oom) {
                dyn_buf_free(&b);
                err->code = OPSLET_ERR_INTERNAL_ERROR;
                opslet_snprintf(err->msg, sizeof(err->msg), "out of memory");
                return NULL;
            }
        }
    } else {
        fp = pal_file_open_read_reg(path, true, NULL, NULL);
        if (fp == NULL) {
            if (errno == EISDIR || errno == EINVAL) {
                err->code = OPSLET_ERR_BAD_REQUEST;
                opslet_snprintf(err->msg, sizeof(err->msg), "script path '%s' is not a regular file", path);
            } else if (errno == ENOENT || errno == ENOTDIR) {
                err->code = OPSLET_ERR_NOT_FOUND;
                opslet_snprintf(err->msg, sizeof(err->msg), "cannot open script file '%s': %s",
                         path, strerror(errno));
            } else {
                err->code = OPSLET_ERR_INTERNAL_ERROR;
                opslet_snprintf(err->msg, sizeof(err->msg), "cannot open script file '%s': %s",
                         path, strerror(errno));
            }
            return NULL;
        }
        for (;;) {
            size_t n = fread(chunk, 1, sizeof(chunk), fp);
            if (n > 0u) {
                if (b.len + n > CLI_MAX_SCRIPT_SIZE) {
                    fclose(fp);
                    dyn_buf_free(&b);
                    err->code = OPSLET_ERR_BAD_REQUEST;
                    opslet_snprintf(err->msg, sizeof(err->msg), "script exceeds maximum size (4 MiB)");
                    return NULL;
                }
                dyn_buf_append(&b, chunk, n);
                if (b.oom) {
                    fclose(fp);
                    dyn_buf_free(&b);
                    err->code = OPSLET_ERR_INTERNAL_ERROR;
                    opslet_snprintf(err->msg, sizeof(err->msg), "out of memory");
                    return NULL;
                }
            }
            if (n < sizeof(chunk)) {
                if (ferror(fp)) {
                    fclose(fp);
                    dyn_buf_free(&b);
                    err->code = OPSLET_ERR_INTERNAL_ERROR;
                    opslet_snprintf(err->msg, sizeof(err->msg), "failed to read script file '%s'", path);
                    return NULL;
                }
                break;
            }
        }
        fclose(fp);
    }

    if (b.len == 0u || b.data == NULL) {
        dyn_buf_free(&b);
        err->code = OPSLET_ERR_BAD_REQUEST;
        opslet_snprintf(err->msg, sizeof(err->msg), "script file is empty");
        return NULL;
    }

    *out_len = b.len;
    return b.data;
}

/* =========================================================================
 * Subcommand handlers
 * ========================================================================= */

typedef struct {
    char   buf[256];
    size_t len;
    bool   first;
} caps_join_t;

static int caps_elem_cb(const char *elem_json, size_t elem_len, size_t idx, void *user_data) {
    caps_join_t *cj = (caps_join_t *) user_data;
    const char *s = elem_json;
    size_t slen = elem_len;
    (void) idx;

    if (slen >= 2u && s[0] == '"' && s[slen - 1u] == '"') {
        s++;
        slen -= 2u;
    }
    if (!cj->first && cj->len + 2u < sizeof(cj->buf)) {
        cj->buf[cj->len++] = ',';
        cj->buf[cj->len++] = ' ';
    }
    cj->first = false;
    if (cj->len + slen < sizeof(cj->buf)) {
        memcpy(cj->buf + cj->len, s, slen);
        cj->len += slen;
        cj->buf[cj->len] = '\0';
    }
    return 0;
}

static int cmd_info(cli_client_t *cli, const cli_args_t *args) {
    opslet_envelope_t env;
    cli_err_t err;
    int rc;

    memset(&err, 0, sizeof(err));
    rc = cli_rpc_call(cli, "sys.info", "{}", cli->timeout_ms, &env, &err);
    if (rc != CLI_OK) {
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }

    if (args->json_output) {
        cli_printf_stdout("%s\n", env.raw_data_json != NULL ? env.raw_data_json : "{}");
    } else if (env.raw_data_json != NULL) {
        const char *dj = env.raw_data_json;
        size_t dl = env.raw_data_len;
        char node_id[128] = "";
        char hostname[128] = "";
        char os_s[32] = "";
        char arch_s[32] = "";
        char ver[32] = "";
        char cwd[512] = "";
        uint64_t uptime = 0u;
        uint64_t tasks = 0u;
        uint64_t xfers = 0u;
        uint64_t reload_count = 0u;
        char last_reload_status[32] = "";
        bool reload_pending = false;
        uint32_t rollback_in_sec = 0u;
        caps_join_t caps;

        memset(&caps, 0, sizeof(caps));
        caps.first = true;

        (void) opslet_json_get_str(dj, dl, "node_id", node_id, sizeof(node_id));
        (void) opslet_json_get_str(dj, dl, "hostname", hostname, sizeof(hostname));
        (void) opslet_json_get_str(dj, dl, "os", os_s, sizeof(os_s));
        (void) opslet_json_get_str(dj, dl, "arch", arch_s, sizeof(arch_s));
        (void) opslet_json_get_str(dj, dl, "version", ver, sizeof(ver));
        (void) opslet_json_get_str(dj, dl, "cwd", cwd, sizeof(cwd));
        (void) opslet_json_get_u64(dj, dl, "uptime_sec", &uptime);
        (void) opslet_json_get_u64(dj, dl, "active_tasks", &tasks);
        (void) opslet_json_get_u64(dj, dl, "active_xfers", &xfers);
        (void) opslet_json_get_u64(dj, dl, "reload_count", &reload_count);
        (void) opslet_json_get_str(dj, dl, "last_reload_status",
                                   last_reload_status, sizeof(last_reload_status));
        (void) opslet_json_get_bool(dj, dl, "reload_pending_confirm", &reload_pending);
        (void) opslet_json_get_u32(dj, dl, "reload_rollback_in_sec", &rollback_in_sec);
        (void) opslet_json_iter_array(dj, dl, "caps", caps_elem_cb, &caps);

        cli_printf_stdout("Node ID      : %s\n", node_id);
        cli_printf_stdout("Hostname     : %s\n", hostname);
        cli_printf_stdout("Platform     : %s/%s\n", os_s, arch_s);
        cli_printf_stdout("Version      : %s\n", ver);
        cli_printf_stdout("Capabilities : %s\n", caps.buf);
        cli_printf_stdout("Uptime       : %llu s\n", (unsigned long long) uptime);
        cli_printf_stdout("Active Tasks : %llu\n", (unsigned long long) tasks);
        cli_printf_stdout("Active Xfers : %llu\n", (unsigned long long) xfers);
        if (cwd[0] != '\0') {
            cli_printf_stdout("Working Dir  : %s\n", cwd);
        }
        if (reload_pending) {
            cli_printf_stdout("Reload State : pending_confirm (rollback in %u s, count=%llu)\n",
                              (unsigned) rollback_in_sec, (unsigned long long) reload_count);
        } else if (reload_count > 0u ||
                   (last_reload_status[0] != '\0' && strcmp(last_reload_status, "none") != 0)) {
            cli_printf_stdout("Reload State : %s (count=%llu)\n",
                              last_reload_status[0] != '\0' ? last_reload_status : "ok",
                              (unsigned long long) reload_count);
        }
    }

    opslet_envelope_free(&env);
    return 0;
}

static int cmd_ping(cli_client_t *cli, const cli_args_t *args) {
    opslet_envelope_t env;
    cli_err_t err;
    uint64_t t0;
    uint64_t rtt_ms;
    uint64_t uptime = 0u;
    uint64_t tasks = 0u;
    uint64_t xfers = 0u;
    int rc;

    memset(&err, 0, sizeof(err));
    t0 = pal_time_ms();
    rc = cli_rpc_call(cli, "sys.ping", "{}", cli->timeout_ms, &env, &err);
    rtt_ms = pal_time_ms() - t0;
    if (rc != CLI_OK) {
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }

    if (env.raw_data_json != NULL) {
        (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "uptime_sec", &uptime);
        (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "active_tasks", &tasks);
        (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "active_xfers", &xfers);
    }

    if (args->json_output) {
        cli_printf_stdout("{\"uptime_sec\":%llu,\"active_tasks\":%llu,\"active_xfers\":%llu,\"rtt_ms\":%llu}\n",
                          (unsigned long long) uptime,
                          (unsigned long long) tasks,
                          (unsigned long long) xfers,
                          (unsigned long long) rtt_ms);
    } else {
        cli_printf_stdout("pong (rtt=%llums, uptime=%llus, active_tasks=%llu, active_xfers=%llu)\n",
                          (unsigned long long) rtt_ms,
                          (unsigned long long) uptime,
                          (unsigned long long) tasks,
                          (unsigned long long) xfers);
    }

    opslet_envelope_free(&env);
    return 0;
}

typedef struct {
    bool      capture;
    dyn_buf_t out_buf;
    dyn_buf_t err_buf;
} exec_io_ctx_t;

static void exec_on_stdout(const uint8_t *data, size_t len, void *ctx) {
    exec_io_ctx_t *io = (exec_io_ctx_t *) ctx;
    if (io->capture) {
        dyn_buf_append(&io->out_buf, data, len);
    } else {
        cli_write_stdout(data, len);
    }
}

static void exec_on_stderr(const uint8_t *data, size_t len, void *ctx) {
    exec_io_ctx_t *io = (exec_io_ctx_t *) ctx;
    if (io->capture) {
        dyn_buf_append(&io->err_buf, data, len);
    } else {
        cli_write_stderr(data, len);
    }
}

static int cmd_exec(cli_client_t *cli, const cli_args_t *args) {
    cli_exec_req_t req;
    cli_exec_result_t res;
    cli_err_t err;
    exec_io_ctx_t io;
    char *script_buf = NULL;
    size_t script_len = 0u;
    int rc;

    memset(&req, 0, sizeof(req));
    memset(&res, 0, sizeof(res));
    memset(&err, 0, sizeof(err));
    memset(&io, 0, sizeof(io));

    if (args->script_file[0] != '\0') {
        script_buf = load_script_source(args->script_file, &script_len, &err);
        if (script_buf == NULL) {
            print_error(args->json_output, err.code, err.msg);
            return 255;
        }
        req.script = script_buf;
        req.script_len = script_len;
    } else {
        req.cmd = args->exec_cmd;
    }

    req.cwd = (args->cwd[0] != '\0') ? args->cwd : NULL;
    req.shell_path = (args->shell_path[0] != '\0') ? args->shell_path : NULL;
    req.envs = (args->env_count > 0u) ? args->envs : NULL;
    req.env_count = args->env_count;
    req.use_stdin = args->use_stdin;
    req.no_stream = args->no_stream;
    req.timeout_ms = cli->timeout_ms;

    io.capture = args->json_output;
    req.on_stdout = exec_on_stdout;
    req.on_stderr = exec_on_stderr;
    req.cb_ctx = &io;

    rc = cli_exec_run(cli, &req, &res, &err);
    free(script_buf);

    if (rc != CLI_OK) {
        dyn_buf_free(&io.out_buf);
        dyn_buf_free(&io.err_buf);
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }

    if (args->json_output) {
        opslet_jbuf_t jb;
        char *jstr;
        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
        (void) opslet_jbuf_append_json_cstr(&jb, res.task_id);
        (void) opslet_jbuf_append_cstr(&jb, ",\"exit_code\":");
        (void) opslet_jbuf_append_i64(&jb, res.exit_code);
        (void) opslet_jbuf_append_cstr(&jb, ",\"reason\":");
        (void) opslet_jbuf_append_json_cstr(&jb, res.reason[0] != '\0' ? res.reason : "ok");
        (void) opslet_jbuf_append_cstr(&jb, ",\"duration_ms\":");
        (void) opslet_jbuf_append_u64(&jb, res.duration_ms);
        (void) opslet_jbuf_append_cstr(&jb, ",\"truncated\":");
        (void) opslet_jbuf_append_bool(&jb, res.truncated);
        (void) opslet_jbuf_append_cstr(&jb, ",\"stdout\":");
        (void) opslet_jbuf_append_json_sanitized_bytes(&jb, io.out_buf.data != NULL ? io.out_buf.data : "",
                                                       io.out_buf.len);
        (void) opslet_jbuf_append_cstr(&jb, ",\"stderr\":");
        (void) opslet_jbuf_append_json_sanitized_bytes(&jb, io.err_buf.data != NULL ? io.err_buf.data : "",
                                                       io.err_buf.len);
        (void) opslet_jbuf_append_cstr(&jb, "}\n");
        jstr = opslet_jbuf_detach(&jb, NULL);
        if (jstr != NULL && !io.out_buf.oom && !io.err_buf.oom) {
            cli_fputs_stdout(jstr);
            free(jstr);
        } else {
            free(jstr);
            dyn_buf_free(&io.out_buf);
            dyn_buf_free(&io.err_buf);
            print_error(true, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return 255;
        }
    }

    dyn_buf_free(&io.out_buf);
    dyn_buf_free(&io.err_buf);
    return cli_normalize_remote_exit_code(res.exit_code);
}

static int cmd_put(cli_client_t *cli, const cli_args_t *args) {
    cli_file_result_t res;
    cli_err_t err;
    bool show_prog = (!args->json_output) && cli_stderr_is_tty();
    int rc;

    memset(&res, 0, sizeof(res));
    memset(&err, 0, sizeof(err));

    rc = cli_file_put(cli, args->local_path, args->remote_path,
                      args->has_mode, args->mode, args->overwrite, args->resume,
                      show_prog, &res, &err);
    if (rc != CLI_OK) {
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }

    if (args->json_output) {
        opslet_jbuf_t jb;
        char *jstr;
        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"local_path\":");
        (void) opslet_jbuf_append_json_cstr(&jb, args->local_path);
        (void) opslet_jbuf_append_cstr(&jb, ",\"remote_path\":");
        (void) opslet_jbuf_append_json_cstr(&jb, args->remote_path);
        (void) opslet_jbuf_append_cstr(&jb, ",\"size\":");
        (void) opslet_jbuf_append_u64(&jb, res.size);
        (void) opslet_jbuf_append_cstr(&jb, ",\"proto\":");
        (void) opslet_jbuf_append_json_cstr(&jb, res.proto_used);
        (void) opslet_jbuf_append_cstr(&jb, "}\n");
        jstr = opslet_jbuf_detach(&jb, NULL);
        if (jstr == NULL) {
            print_error(true, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return 255;
        }
        cli_fputs_stdout(jstr);
        free(jstr);
    } else {
        cli_printf_stdout("uploaded %llu bytes: %s -> %s (proto=%s)\n",
                          (unsigned long long) res.size, args->local_path, args->remote_path,
                          res.proto_used);
    }
    OPSLET_LOGI("cli", "put completed size=%llu proto=%s",
                (unsigned long long) res.size, res.proto_used);
    return 0;
}

static int cmd_get(cli_client_t *cli, const cli_args_t *args) {
    cli_file_result_t res;
    cli_err_t err;
    bool show_prog = (!args->json_output) && cli_stderr_is_tty();
    int rc;

    memset(&res, 0, sizeof(res));
    memset(&err, 0, sizeof(err));

    rc = cli_file_get(cli, args->remote_path, args->local_path, args->resume, show_prog, &res, &err);
    if (rc != CLI_OK) {
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }

    if (args->json_output) {
        opslet_jbuf_t jb;
        char *jstr;
        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"remote_path\":");
        (void) opslet_jbuf_append_json_cstr(&jb, args->remote_path);
        (void) opslet_jbuf_append_cstr(&jb, ",\"local_path\":");
        (void) opslet_jbuf_append_json_cstr(&jb, args->local_path);
        (void) opslet_jbuf_append_cstr(&jb, ",\"size\":");
        (void) opslet_jbuf_append_u64(&jb, res.size);
        (void) opslet_jbuf_append_cstr(&jb, ",\"proto\":");
        (void) opslet_jbuf_append_json_cstr(&jb, res.proto_used);
        (void) opslet_jbuf_append_cstr(&jb, "}\n");
        jstr = opslet_jbuf_detach(&jb, NULL);
        if (jstr == NULL) {
            print_error(true, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return 255;
        }
        cli_fputs_stdout(jstr);
        free(jstr);
    } else {
        cli_printf_stdout("downloaded %llu bytes: %s -> %s (proto=%s)\n",
                          (unsigned long long) res.size, args->remote_path, args->local_path,
                          res.proto_used);
    }
    OPSLET_LOGI("cli", "get completed size=%llu proto=%s",
                (unsigned long long) res.size, res.proto_used);
    return 0;
}

static int cmd_status(cli_client_t *cli, const cli_args_t *args) {
    opslet_jbuf_t jb;
    char *req_data;
    opslet_envelope_t env;
    cli_err_t err;
    int rc;

    memset(&err, 0, sizeof(err));
    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, args->task_id);
    (void) opslet_jbuf_append_char(&jb, '}');
    req_data = opslet_jbuf_detach(&jb, NULL);
    if (req_data == NULL) {
        print_error(args->json_output, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return 255;
    }

    rc = cli_rpc_call(cli, "exec.status", req_data, cli->timeout_ms, &env, &err);
    free(req_data);
    if (rc != CLI_OK) {
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }

    if (args->json_output) {
        cli_printf_stdout("%s\n", env.raw_data_json != NULL ? env.raw_data_json : "{}");
    } else if (env.raw_data_json != NULL) {
        char status_s[32] = "";
        char reason_s[32] = "";
        int exit_code = 0;
        bool has_exit;
        uint64_t log_size = 0u;

        (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len, "status",
                                   status_s, sizeof(status_s));
        (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len, "reason",
                                   reason_s, sizeof(reason_s));
        has_exit = (opslet_json_get_int(env.raw_data_json, env.raw_data_len, "exit_code",
                                        &exit_code) == OPSLET_OK);
        (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "log_size", &log_size);

        cli_printf_stdout("Task ID  : %s\n", args->task_id);
        cli_printf_stdout("Status   : %s\n", status_s);
        if (has_exit) {
            cli_printf_stdout("Exit Code: %d\n", exit_code);
        }
        if (reason_s[0] != '\0') {
            cli_printf_stdout("Reason   : %s\n", reason_s);
        }
        cli_printf_stdout("Log Size : %llu bytes\n", (unsigned long long) log_size);
    }

    opslet_envelope_free(&env);
    return 0;
}

/* Fetch task logs: single snapshot by default, or incremental offset polling
 * loop under --follow until remote eof or SIGINT. */
static int cmd_log(cli_client_t *cli, const cli_args_t *args) {
    uint64_t offset = 0u;
    uint64_t start_offset = 0u;
    bool has_start_offset = false;
    bool got_any = false;
    dyn_buf_t accum;
    bool eof = false;
    char last_status[32] = "running";
    int last_exit_code = 0;
    bool has_exit_code = false;
    cli_err_t err;

    memset(&accum, 0, sizeof(accum));
    memset(&err, 0, sizeof(err));

    if (!args->follow) {
        opslet_envelope_t env;
        int rc = cli_task_log_fetch(cli, args->task_id, 0u, 32768u, &env, &err);
        if (rc != CLI_OK) {
            print_error(args->json_output, err.code, err.msg);
            return 255;
        }
        if (args->json_output) {
            cli_printf_stdout("%s\n", env.raw_data_json != NULL ? env.raw_data_json : "{}");
        } else if (env.raw_data_json != NULL) {
            char *chunk = NULL;
            size_t clen = 0u;
            if (opslet_json_get_str_alloc(env.raw_data_json, env.raw_data_len, "data",
                                          &chunk, &clen) == OPSLET_OK &&
                chunk != NULL && clen > 0u) {
                cli_write_stdout((const uint8_t *) chunk, clen);
            }
            free(chunk);
        }
        opslet_envelope_free(&env);
        return 0;
    }

    /* --follow loop */
    while (!eof && !cli_sigint_pending()) {
        opslet_envelope_t env;
        uint64_t resp_off = offset;
        uint64_t next_off = offset;
        char *chunk = NULL;
        size_t clen = 0u;
        int rc;

        rc = cli_task_log_fetch(cli, args->task_id, offset, 32768u, &env, &err);
        if (rc != CLI_OK) {
            if (rc == CLI_E_INTERRUPTED && got_any) {
                break;
            }
            dyn_buf_free(&accum);
            print_error(args->json_output, err.code, err.msg);
            return 255;
        }
        got_any = true;

        if (env.raw_data_json != NULL) {
            (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "offset", &resp_off);
            (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "next_offset", &next_off);
            (void) opslet_json_get_bool(env.raw_data_json, env.raw_data_len, "eof", &eof);
            (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len, "status",
                                       last_status, sizeof(last_status));
            if (opslet_json_get_int(env.raw_data_json, env.raw_data_len, "exit_code",
                                    &last_exit_code) == OPSLET_OK) {
                has_exit_code = true;
            }
            (void) opslet_json_get_str_alloc(env.raw_data_json, env.raw_data_len, "data",
                                             &chunk, &clen);
        }
        opslet_envelope_free(&env);

        if (!has_start_offset) {
            start_offset = resp_off;
            if ((chunk != NULL && clen > 0u) || next_off > resp_off) {
                has_start_offset = true;
            }
        }

        if (chunk != NULL && clen > 0u) {
            if (args->json_output) {
                dyn_buf_append(&accum, (const uint8_t *) chunk, clen);
            } else {
                cli_write_stdout((const uint8_t *) chunk, clen);
            }
        }
        free(chunk);

        if (next_off > offset) {
            offset = next_off;
        } else if (!eof && !cli_sigint_pending()) {
            mg_mgr_poll(&cli->mgr, 100);
            cli_client_tick(cli);
        }
    }

    if (!got_any && cli_sigint_pending()) {
        dyn_buf_free(&accum);
        print_error(args->json_output, OPSLET_ERR_TIMEOUT, "interrupted");
        return 255;
    }

    if (args->json_output) {
        opslet_jbuf_t jb;
        char *jstr;
        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
        (void) opslet_jbuf_append_json_cstr(&jb, args->task_id);
        (void) opslet_jbuf_append_cstr(&jb, ",\"offset\":");
        (void) opslet_jbuf_append_u64(&jb, start_offset);
        (void) opslet_jbuf_append_cstr(&jb, ",\"next_offset\":");
        (void) opslet_jbuf_append_u64(&jb, offset);
        (void) opslet_jbuf_append_cstr(&jb, ",\"eof\":");
        (void) opslet_jbuf_append_bool(&jb, eof);
        (void) opslet_jbuf_append_cstr(&jb, ",\"status\":");
        (void) opslet_jbuf_append_json_cstr(&jb, last_status);
        (void) opslet_jbuf_append_cstr(&jb, ",\"exit_code\":");
        if (has_exit_code) {
            (void) opslet_jbuf_append_i64(&jb, last_exit_code);
        } else {
            (void) opslet_jbuf_append_cstr(&jb, "null");
        }
        (void) opslet_jbuf_append_cstr(&jb, ",\"data\":");
        (void) opslet_jbuf_append_json_sanitized_bytes(&jb, accum.data != NULL ? accum.data : "", accum.len);
        (void) opslet_jbuf_append_cstr(&jb, "}\n");
        jstr = opslet_jbuf_detach(&jb, NULL);
        if (jstr != NULL && !accum.oom) {
            cli_fputs_stdout(jstr);
            free(jstr);
        } else {
            free(jstr);
            dyn_buf_free(&accum);
            print_error(true, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return 255;
        }
    }

    dyn_buf_free(&accum);
    return 0;
}

static int cmd_kill(cli_client_t *cli, const cli_args_t *args) {
    opslet_jbuf_t jb;
    char *req_data;
    opslet_envelope_t env;
    cli_err_t err;
    int rc;

    memset(&err, 0, sizeof(err));
    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, args->task_id);
    (void) opslet_jbuf_append_char(&jb, '}');
    req_data = opslet_jbuf_detach(&jb, NULL);
    if (req_data == NULL) {
        print_error(args->json_output, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return 255;
    }

    rc = cli_rpc_call(cli, "exec.kill", req_data, cli->timeout_ms, &env, &err);
    free(req_data);
    if (rc != CLI_OK) {
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }

    if (args->json_output) {
        cli_printf_stdout("%s\n", env.raw_data_json != NULL ? env.raw_data_json : "{\"ok\":true}");
    } else {
        cli_printf_stdout("killed task %s\n", args->task_id);
    }

    opslet_envelope_free(&env);
    return 0;
}

static int cmd_reload(cli_client_t *cli, const cli_args_t *args) {
    opslet_envelope_t env;
    cli_err_t err;
    int rc;

    memset(&err, 0, sizeof(err));
    if (args->reload_confirm) {
        rc = cli_rpc_call(cli, "sys.reload.confirm", "{}", cli->timeout_ms, &env, &err);
        if (rc != CLI_OK) {
            print_error(args->json_output, err.code, err.msg);
            return 255;
        }
        if (args->json_output) {
            cli_printf_stdout("%s\n", env.raw_data_json != NULL ? env.raw_data_json : "{}");
        } else {
            bool confirmed = false;
            uint64_t reload_count = 0u;
            if (env.raw_data_json != NULL) {
                (void) opslet_json_get_bool(env.raw_data_json, env.raw_data_len,
                                            "confirmed", &confirmed);
                (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len,
                                           "reload_count", &reload_count);
            }
            if (confirmed) {
                cli_printf_stdout("reload confirmed (reload_count=%llu)\n",
                                  (unsigned long long) reload_count);
            } else {
                cli_printf_stdout("no pending reload to confirm (reload_count=%llu)\n",
                                  (unsigned long long) reload_count);
            }
        }
        opslet_envelope_free(&env);
        return 0;
    }

    {
        char req_data[128];
        opslet_snprintf(req_data, sizeof(req_data),
                 "{\"force\":%s,\"confirm_timeout_sec\":%u}",
                 args->reload_force ? "true" : "false",
                 (unsigned) args->reload_confirm_timeout_sec);
        rc = cli_rpc_call(cli, "sys.reload", req_data, cli->timeout_ms, &env, &err);
        if (rc != CLI_OK) {
            print_error(args->json_output, err.code, err.msg);
            return 255;
        }
        if (args->json_output) {
            cli_printf_stdout("%s\n", env.raw_data_json != NULL ? env.raw_data_json : "{}");
        } else {
            char cfg_path[512] = "";
            uint32_t confirm_sec = args->reload_confirm_timeout_sec;
            if (env.raw_data_json != NULL) {
                (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len,
                                           "config_path", cfg_path, sizeof(cfg_path));
                (void) opslet_json_get_u32(env.raw_data_json, env.raw_data_len,
                                           "confirm_timeout_sec", &confirm_sec);
            }
            cli_printf_stdout("reload accepted (config=%s, confirm_timeout=%us)\n",
                              cfg_path[0] != '\0' ? cfg_path : "<none>",
                              (unsigned) confirm_sec);
            if (confirm_sec > 0u) {
                cli_printf_stdout("verify with new config and run 'opsctl reload --confirm' within %us to cancel rollback\n",
                                  (unsigned) confirm_sec);
            }
        }
        opslet_envelope_free(&env);
        return 0;
    }
}

static int cmd_restart(cli_client_t *cli, const cli_args_t *args) {
    opslet_envelope_t env;
    cli_err_t err;
    char req_data[64];
    int rc;

    memset(&err, 0, sizeof(err));
    opslet_snprintf(req_data, sizeof(req_data), "{\"force\":%s}",
             args->restart_force ? "true" : "false");

    rc = cli_rpc_call(cli, "sys.restart", req_data, cli->timeout_ms, &env, &err);
    if (rc != CLI_OK) {
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }

    if (args->json_output) {
        cli_printf_stdout("%s\n", env.raw_data_json != NULL ? env.raw_data_json : "{}");
    } else {
        char mode[32] = "";
        char exe_path[1024] = "";
        if (env.raw_data_json != NULL) {
            (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len,
                                       "mode", mode, sizeof(mode));
            (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len,
                                       "executable", exe_path, sizeof(exe_path));
        }
        cli_printf_stdout("restart accepted (mode=%s, executable=%s)\n",
                          mode[0] != '\0' ? mode : "unknown",
                          exe_path[0] != '\0' ? exe_path : "<unknown>");
        cli_printf_stdout("wait a few seconds and run 'opsctl info' to verify the restarted agent\n");
    }
    opslet_envelope_free(&env);
    return 0;
}

static int cmd_shell(cli_client_t *cli, const cli_args_t *args) {
    cli_err_t err;
    int exit_code = 0;
    int rc;
    memset(&err, 0, sizeof(err));
    rc = cli_session_run(cli, args, &exit_code, &err);
    if (rc != CLI_OK) {
        print_error(args->json_output, err.code, err.msg);
        return 255;
    }
    return exit_code & 0xFF;
}

/* =========================================================================
 * Entry point
 * ========================================================================= */

/* CLI entry point: install signal handlers, parse args, initialize client
 * transport/TLS/DNS state, dispatch subcommand, and release resources. */
int main(int argc, char **argv) {
    cli_args_t args;
    cli_client_t cli;
    cli_err_t err;
    char parse_err[256];
    char prog_name[256];
    int parse_rc;
    int exit_code = 0;
    int u8_argc = 0;
    char **u8_argv = NULL;

    cli_stdio_init();
    cli_install_signal_handlers();

    if (pal_args_utf8_init(argc, argv, &u8_argc, &u8_argv) != 0) {
        print_error(false, OPSLET_ERR_INTERNAL_ERROR,
                    "out of memory while decoding command-line arguments");
        cli_stdio_flush();
        return 255;
    }

    opslet_snprintf(prog_name, sizeof(prog_name), "%s",
             (u8_argc > 0 && u8_argv[0] != NULL && u8_argv[0][0] != '\0')
                 ? u8_argv[0]
                 : "opsctl");

    cli_args_init(&args);
    memset(&err, 0, sizeof(err));

    parse_rc = cli_args_parse(&args, u8_argc, u8_argv, parse_err, sizeof(parse_err));
    cli_args_scrub_argv(u8_argc, u8_argv);
    if (u8_argv != argv) {
        cli_args_scrub_argv(argc, argv);
    }
    pal_args_utf8_free(u8_argc, u8_argv);
    u8_argv = NULL;
    u8_argc = 0;

    if (parse_rc != 0) {
        print_error(args.json_output, OPSLET_ERR_BAD_REQUEST, parse_err);
        cli_args_free(&args);
        cli_stdio_flush();
        return 255;
    }

    if (args.show_version) {
        cli_print_version(stdout);
        cli_args_free(&args);
        cli_stdio_flush();
        return 0;
    }
    if (args.show_help) {
        cli_print_usage(stdout, prog_name);
        cli_args_free(&args);
        cli_stdio_flush();
        return 0;
    }

    {
        /* Runtime level is clamped by the compile-time ceiling. --json makes the
         * CLI machine-readable, so it forces a fully silent stderr. */
        opslet_log_level_t eff = args.log_level;

        if ((int) eff > (int) OPSLET_LOG_MAX_LEVEL) {
            if (args.log_level_explicit && !args.json_output) {
                if (OPSLET_LOG_MAX_LEVEL == 0) {
                    cli_printf_stderr(
                        "warning: logging disabled at compile time (OPSLET_LOG_MAX_LEVEL=OFF); "
                        "requested log level '%s' ignored\n",
                        opslet_log_level_name(eff));
                } else {
                    cli_printf_stderr(
                        "warning: requested log level '%s' exceeds compiled max level '%s'; "
                        "clamping to '%s'\n",
                        opslet_log_level_name(eff),
                        OPSLET_LOG_MAX_LEVEL_NAME,
                        opslet_log_level_name((opslet_log_level_t) OPSLET_LOG_MAX_LEVEL));
                }
            }
            eff = (opslet_log_level_t) OPSLET_LOG_MAX_LEVEL;
        }
        if (args.json_output) {
            eff = OPSLET_LOG_OFF;
        }
        opslet_log_init(eff);
    }

#ifndef _WIN32
    if (args.has_config_mode && (args.config_mode & 0077u) != 0u) {
        unsigned m = (unsigned) (args.config_mode & 07777u);
        char mode_s[5];
        mode_s[0] = (char) ('0' + ((m >> 9) & 7u));
        mode_s[1] = (char) ('0' + ((m >> 6) & 7u));
        mode_s[2] = (char) ('0' + ((m >> 3) & 7u));
        mode_s[3] = (char) ('0' + (m & 7u));
        mode_s[4] = '\0';
        OPSLET_LOGW("cli",
                    "config file '%s' has permissive permissions (%s); recommend chmod 0600",
                    args.config_path, mode_s);
    }
#endif

    if (cli_client_init(&cli, &args, &err) != CLI_OK) {
        print_error(args.json_output, err.code, err.msg);
        cli_args_free(&args);
        opslet_log_shutdown();
        cli_stdio_flush();
        return 255;
    }

    switch (args.cmd) {
        case CLI_CMD_INFO:
            exit_code = cmd_info(&cli, &args);
            break;
        case CLI_CMD_PING:
            exit_code = cmd_ping(&cli, &args);
            break;
        case CLI_CMD_EXEC:
            exit_code = cmd_exec(&cli, &args);
            break;
        case CLI_CMD_PUT:
            exit_code = cmd_put(&cli, &args);
            break;
        case CLI_CMD_GET:
            exit_code = cmd_get(&cli, &args);
            break;
        case CLI_CMD_STATUS:
            exit_code = cmd_status(&cli, &args);
            break;
        case CLI_CMD_LOG:
            exit_code = cmd_log(&cli, &args);
            break;
        case CLI_CMD_KILL:
            exit_code = cmd_kill(&cli, &args);
            break;
        case CLI_CMD_RELOAD:
            exit_code = cmd_reload(&cli, &args);
            break;
        case CLI_CMD_RESTART:
            exit_code = cmd_restart(&cli, &args);
            break;
        case CLI_CMD_SHELL:
            exit_code = cmd_shell(&cli, &args);
            break;
        default:
            cli_print_usage(stderr, prog_name);
            exit_code = 255;
            break;
    }

    cli_client_free(&cli);
    cli_args_free(&args);
    opslet_log_shutdown();
    cli_stdio_flush();
    return exit_code;
}
