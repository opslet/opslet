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

#include "session.h"

#include "opslet/fmt.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/sec.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#include <windows.h>
#else
#include <poll.h>
#include <unistd.h>
#endif

#define PWD_MARKER_MAX 40u

/* =========================================================================
 * Streaming per-command randomized __OPSLET_PWD__ marker stripper
 * ========================================================================= */

typedef struct {
    char   marker[PWD_MARKER_MAX];
    size_t marker_len;
    bool   collecting_path;
    char   hold[PWD_MARKER_MAX];
    size_t hold_len;
    char   path_buf[1024];
    size_t path_len;
    bool   path_overflow;
    char   new_cwd[1024];
    bool   has_cwd;
} pwd_filter_t;

static void pwd_filter_init(pwd_filter_t *pf, const char *nonce_hex) {
    int n;
    memset(pf, 0, sizeof(*pf));
    n = opslet_snprintf(pf->marker, sizeof(pf->marker), "\n__OPSLET_PWD_%s__:", nonce_hex);
    if (n > 0 && (size_t) n < sizeof(pf->marker)) {
        pf->marker_len = (size_t) n;
    } else {
        memcpy(pf->marker, "\n__OPSLET_PWD__:", 16u);
        pf->marker[16] = '\0';
        pf->marker_len = 16u;
    }
}

/* Byte-by-byte stream filter that strips "\n__OPSLET_PWD_<nonce>__:<path>\n"
 * emitted by the remote EXIT trap without corrupting partial marker chunks
 * split across stdout frames. */
static void pwd_filter_feed_byte(pwd_filter_t *pf, uint8_t ch) {
    if (pf->collecting_path) {
        if (ch == '\n') {
            if (!pf->path_overflow && pf->path_len > 0u) {
                /* Strip optional trailing CR */
                if (pf->path_buf[pf->path_len - 1u] == '\r') {
                    pf->path_len--;
                }
                pf->path_buf[pf->path_len] = '\0';
                if (pf->path_len > 0u) {
                    opslet_snprintf(pf->new_cwd, sizeof(pf->new_cwd), "%s", pf->path_buf);
                    pf->has_cwd = true;
                }
            }
            pf->collecting_path = false;
            pf->path_len = 0u;
            pf->path_overflow = false;
        } else {
            if (pf->path_len + 1u < sizeof(pf->path_buf)) {
                pf->path_buf[pf->path_len++] = (char) ch;
            } else {
                pf->path_overflow = true;
            }
        }
        return;
    }

    if (ch == (uint8_t) pf->marker[pf->hold_len]) {
        pf->hold[pf->hold_len++] = (char) ch;
        if (pf->hold_len == pf->marker_len) {
            pf->hold_len = 0u;
            pf->collecting_path = true;
            pf->path_len = 0u;
            pf->path_overflow = false;
        }
        return;
    }

    if (pf->hold_len > 0u) {
        /* Try shifting held prefix to find longest suffix+ch matching prefix of marker */
        size_t shift;
        for (shift = 1u; shift <= pf->hold_len; shift++) {
            size_t rem = pf->hold_len - shift;
            if (memcmp(pf->hold + shift, pf->marker, rem) == 0 &&
                ch == (uint8_t) pf->marker[rem]) {
                cli_write_stdout((const uint8_t *) pf->hold, shift);
                if (rem > 0u) {
                    memmove(pf->hold, pf->hold + shift, rem);
                }
                pf->hold[rem] = (char) ch;
                pf->hold_len = rem + 1u;
                return;
            }
        }
        cli_write_stdout((const uint8_t *) pf->hold, pf->hold_len);
        pf->hold_len = 0u;
    }

    if (ch == (uint8_t) pf->marker[0]) {
        pf->hold[0] = (char) ch;
        pf->hold_len = 1u;
    } else {
        cli_write_stdout(&ch, 1u);
    }
}

static void pwd_filter_on_stdout(const uint8_t *data, size_t len, void *ctx) {
    pwd_filter_t *pf = (pwd_filter_t *) ctx;
    size_t i = 0u;

    /* Fast path: bulk-flush spans containing no '\n' when not holding or collecting */
    while (i < len) {
        if (!pf->collecting_path && pf->hold_len == 0u) {
            const uint8_t *nl = (const uint8_t *) memchr(data + i, '\n', len - i);
            size_t span = (nl != NULL) ? (size_t) (nl - (data + i)) : (len - i);
            if (span > 0u) {
                cli_write_stdout(data + i, span);
                i += span;
            }
            if (i < len) {
                pwd_filter_feed_byte(pf, data[i++]);
            }
        } else {
            pwd_filter_feed_byte(pf, data[i++]);
        }
    }
}

static void pwd_filter_on_stderr(const uint8_t *data, size_t len, void *ctx) {
    (void) ctx;
    cli_write_stderr(data, len);
}

static void pwd_filter_flush(pwd_filter_t *pf) {
    if (pf->collecting_path) {
        /* If stream ended right after path without trailing newline, still capture it */
        if (!pf->path_overflow && pf->path_len > 0u) {
            if (pf->path_buf[pf->path_len - 1u] == '\r') {
                pf->path_len--;
            }
            pf->path_buf[pf->path_len] = '\0';
            if (pf->path_len > 0u && pf->path_buf[0] == '/') {
                opslet_snprintf(pf->new_cwd, sizeof(pf->new_cwd), "%s", pf->path_buf);
                pf->has_cwd = true;
            }
        }
        pf->collecting_path = false;
        pf->path_len = 0u;
    } else if (pf->hold_len > 0u) {
        cli_write_stdout((const uint8_t *) pf->hold, pf->hold_len);
        pf->hold_len = 0u;
    }
}

/* =========================================================================
 * Session env & path helpers
 * ========================================================================= */

void cli_session_free(cli_session_t *s) {
    size_t i;
    for (i = 0; i < s->env_count; i++) {
        free(s->envs[i].key);
        free(s->envs[i].val);
        s->envs[i].key = NULL;
        s->envs[i].val = NULL;
    }
    s->env_count = 0u;
}

static int session_set_env(cli_session_t *s, const char *key, const char *val) {
    size_t i;
    size_t klen = strlen(key);
    size_t vlen = strlen(val);
    char *kcopy;
    char *vcopy;

    for (i = 0; i < s->env_count; i++) {
        if (strcmp(s->envs[i].key, key) == 0) {
            vcopy = (char *) malloc(vlen + 1u);
            if (vcopy == NULL) {
                return -1;
            }
            memcpy(vcopy, val, vlen + 1u);
            free(s->envs[i].val);
            s->envs[i].val = vcopy;
            return 0;
        }
    }

    if (s->env_count >= CLI_SESSION_MAX_ENVS) {
        return -2;
    }
    kcopy = (char *) malloc(klen + 1u);
    vcopy = (char *) malloc(vlen + 1u);
    if (kcopy == NULL || vcopy == NULL) {
        free(kcopy);
        free(vcopy);
        return -1;
    }
    memcpy(kcopy, key, klen + 1u);
    memcpy(vcopy, val, vlen + 1u);
    s->envs[s->env_count].key = kcopy;
    s->envs[s->env_count].val = vcopy;
    s->env_count++;
    return 0;
}

static void session_unset_env(cli_session_t *s, const char *key) {
    size_t i;
    for (i = 0; i < s->env_count; i++) {
        if (strcmp(s->envs[i].key, key) == 0) {
            free(s->envs[i].key);
            free(s->envs[i].val);
            if (i + 1u < s->env_count) {
                memmove(&s->envs[i], &s->envs[i + 1u],
                        (s->env_count - i - 1u) * sizeof(cli_env_pair_t));
            }
            s->env_count--;
            s->envs[s->env_count].key = NULL;
            s->envs[s->env_count].val = NULL;
            return;
        }
    }
}

static bool is_win_drive_abs(const char *p) {
    return p != NULL && isalpha((unsigned char) p[0]) && p[1] == ':' &&
           (p[2] == '\\' || p[2] == '/');
}

static bool is_win_drive_rel(const char *p) {
    return p != NULL && isalpha((unsigned char) p[0]) && p[1] == ':' &&
           p[2] != '\\' && p[2] != '/';
}

static bool is_dot_or_dotdot(const char *s, size_t len) {
    return (len == 1u && s[0] == '.') || (len == 2u && s[0] == '.' && s[1] == '.');
}

/* Parses a Windows UNC prefix "\\server\share" and outputs server, share, and remainder. */
static bool parse_unc_prefix(const char *p,
                             const char **out_srv, size_t *out_srv_len,
                             const char **out_shr, size_t *out_shr_len,
                             const char **out_rest) {
    const char *s1;
    const char *e1;
    const char *s2;
    const char *e2;
    size_t l1;
    size_t l2;

    if (p == NULL || p[0] != '\\' || p[1] != '\\') {
        return false;
    }
    s1 = p + 2;
    if (*s1 == '\\' || *s1 == '/' || *s1 == '\0') {
        return false;
    }
    e1 = s1;
    while (*e1 != '\0' && *e1 != '\\' && *e1 != '/') {
        e1++;
    }
    if (*e1 == '\0') {
        return false;
    }
    s2 = e1;
    while (*s2 == '\\' || *s2 == '/') {
        s2++;
    }
    if (*s2 == '\0') {
        return false;
    }
    e2 = s2;
    while (*e2 != '\0' && *e2 != '\\' && *e2 != '/') {
        e2++;
    }
    l1 = (size_t) (e1 - s1);
    l2 = (size_t) (e2 - s2);
    if (l1 == 0u || l2 == 0u || is_dot_or_dotdot(s1, l1) || is_dot_or_dotdot(s2, l2)) {
        return false;
    }
    if (out_srv != NULL) *out_srv = s1;
    if (out_srv_len != NULL) *out_srv_len = l1;
    if (out_shr != NULL) *out_shr = s2;
    if (out_shr_len != NULL) *out_shr_len = l2;
    if (out_rest != NULL) *out_rest = e2;
    return true;
}

int cli_session_normalize_remote_path(const char *base_cwd, const char *rel_or_abs,
                                      char *out, size_t out_cap) {
    typedef enum {
        PATH_MODE_POSIX = 0,
        PATH_MODE_WIN_DRIVE_ABS,
        PATH_MODE_WIN_DRIVE_REL,
        PATH_MODE_WIN_UNC,
    } path_mode_t;
    typedef struct {
        const char *ptr;
        size_t      len;
    } seg_t;
    seg_t stack[256];
    size_t depth = 0u;
    const char *parts[2];
    size_t num_parts = 0u;
    size_t p_idx;
    size_t pos = 0u;
    size_t i;
    path_mode_t mode = PATH_MODE_POSIX;
    char drive_letter = '\0';
    const char *unc_srv = NULL;
    size_t unc_srv_len = 0u;
    const char *unc_shr = NULL;
    size_t unc_shr_len = 0u;
    const char *unc_rest = NULL;
    const char *base_unc_srv = NULL;
    size_t base_unc_srv_len = 0u;
    const char *base_unc_shr = NULL;
    size_t base_unc_shr_len = 0u;
    const char *base_unc_rest = NULL;
    bool base_is_drive;
    bool base_is_unc;
    bool is_win;
    char sep;

    if (rel_or_abs == NULL || rel_or_abs[0] == '\0' || out == NULL || out_cap < 4u) {
        return -1;
    }

    base_is_drive = is_win_drive_abs(base_cwd);
    base_is_unc = parse_unc_prefix(base_cwd, &base_unc_srv, &base_unc_srv_len,
                                   &base_unc_shr, &base_unc_shr_len, &base_unc_rest);

    if (is_win_drive_abs(rel_or_abs)) {
        mode = PATH_MODE_WIN_DRIVE_ABS;
        drive_letter = (char) toupper((unsigned char) rel_or_abs[0]);
        parts[0] = rel_or_abs + 2;
        num_parts = 1u;
    } else if (rel_or_abs[0] == '\\' && rel_or_abs[1] == '\\') {
        if (!parse_unc_prefix(rel_or_abs, &unc_srv, &unc_srv_len,
                              &unc_shr, &unc_shr_len, &unc_rest)) {
            return -1;
        }
        mode = PATH_MODE_WIN_UNC;
        parts[0] = unc_rest;
        num_parts = 1u;
    } else if (base_is_drive) {
        char base_drive = (char) toupper((unsigned char) base_cwd[0]);
        if (is_win_drive_rel(rel_or_abs)) {
            char target_drive = (char) toupper((unsigned char) rel_or_abs[0]);
            drive_letter = target_drive;
            if (target_drive == base_drive) {
                /* Same-drive relative path resolves against base_cwd */
                mode = PATH_MODE_WIN_DRIVE_ABS;
                parts[0] = base_cwd + 2;
                parts[1] = rel_or_abs + 2;
                num_parts = 2u;
            } else {
                /* Different-drive relative path preserves drive-relative semantics */
                mode = PATH_MODE_WIN_DRIVE_REL;
                parts[0] = rel_or_abs + 2;
                num_parts = 1u;
            }
        } else if (rel_or_abs[0] == '/' || rel_or_abs[0] == '\\') {
            mode = PATH_MODE_WIN_DRIVE_ABS;
            drive_letter = base_drive;
            parts[0] = rel_or_abs;
            num_parts = 1u;
        } else {
            mode = PATH_MODE_WIN_DRIVE_ABS;
            drive_letter = base_drive;
            parts[0] = base_cwd + 2;
            parts[1] = rel_or_abs;
            num_parts = 2u;
        }
    } else if (base_is_unc) {
        if (is_win_drive_rel(rel_or_abs)) {
            mode = PATH_MODE_WIN_DRIVE_REL;
            drive_letter = (char) toupper((unsigned char) rel_or_abs[0]);
            parts[0] = rel_or_abs + 2;
            num_parts = 1u;
        } else if (rel_or_abs[0] == '/' || rel_or_abs[0] == '\\') {
            mode = PATH_MODE_WIN_UNC;
            unc_srv = base_unc_srv;
            unc_srv_len = base_unc_srv_len;
            unc_shr = base_unc_shr;
            unc_shr_len = base_unc_shr_len;
            parts[0] = rel_or_abs;
            num_parts = 1u;
        } else {
            mode = PATH_MODE_WIN_UNC;
            unc_srv = base_unc_srv;
            unc_srv_len = base_unc_srv_len;
            unc_shr = base_unc_shr;
            unc_shr_len = base_unc_shr_len;
            parts[0] = base_unc_rest;
            parts[1] = rel_or_abs;
            num_parts = 2u;
        }
    } else if (rel_or_abs[0] == '/') {
        mode = PATH_MODE_POSIX;
        parts[0] = rel_or_abs;
        num_parts = 1u;
    } else {
        mode = PATH_MODE_POSIX;
        parts[0] = (base_cwd != NULL && base_cwd[0] != '\0') ? base_cwd : "/";
        parts[1] = rel_or_abs;
        num_parts = 2u;
    }

    is_win = (mode != PATH_MODE_POSIX);
    sep = is_win ? '\\' : '/';

    for (p_idx = 0; p_idx < num_parts; p_idx++) {
        const char *p = parts[p_idx];
        while (*p != '\0') {
            const char *end;
            size_t slen;
            while (*p == '/' || (is_win && *p == '\\')) {
                p++;
            }
            if (*p == '\0') {
                break;
            }
            end = p;
            while (*end != '\0' && *end != '/' && (!is_win || *end != '\\')) {
                end++;
            }
            slen = (size_t) (end - p);
            if (slen == 1u && p[0] == '.') {
                /* skip */
            } else if (slen == 2u && p[0] == '.' && p[1] == '.') {
                if (depth > 0u &&
                    !(mode == PATH_MODE_WIN_DRIVE_REL &&
                      stack[depth - 1u].len == 2u &&
                      stack[depth - 1u].ptr[0] == '.' &&
                      stack[depth - 1u].ptr[1] == '.')) {
                    depth--;
                } else if (mode == PATH_MODE_WIN_DRIVE_REL) {
                    if (depth >= 256u) {
                        return -1;
                    }
                    stack[depth].ptr = p;
                    stack[depth].len = slen;
                    depth++;
                }
            } else {
                if (depth >= 256u) {
                    return -1;
                }
                stack[depth].ptr = p;
                stack[depth].len = slen;
                depth++;
            }
            p = end;
        }
    }

    if (mode == PATH_MODE_WIN_DRIVE_ABS || mode == PATH_MODE_WIN_DRIVE_REL) {
        out[pos++] = drive_letter;
        out[pos++] = ':';
    } else if (mode == PATH_MODE_WIN_UNC) {
        if (out_cap - 3u <= unc_srv_len || out_cap - 3u - unc_srv_len <= unc_shr_len) {
            return -1;
        }
        out[pos++] = '\\';
        out[pos++] = '\\';
        memcpy(out + pos, unc_srv, unc_srv_len);
        pos += unc_srv_len;
        out[pos++] = '\\';
        memcpy(out + pos, unc_shr, unc_shr_len);
        pos += unc_shr_len;
    }

    if (depth == 0u) {
        if (mode == PATH_MODE_POSIX || mode == PATH_MODE_WIN_DRIVE_ABS) {
            out[pos++] = sep;
        }
        out[pos] = '\0';
        return 0;
    }
    for (i = 0; i < depth; i++) {
        bool need_sep = !(mode == PATH_MODE_WIN_DRIVE_REL && i == 0u);
        size_t sep_len = need_sep ? 1u : 0u;
        if (sep_len >= out_cap - pos || stack[i].len >= out_cap - pos - sep_len) {
            return -1;
        }
        if (need_sep) {
            out[pos++] = sep;
        }
        memcpy(out + pos, stack[i].ptr, stack[i].len);
        pos += stack[i].len;
    }
    out[pos] = '\0';
    return 0;
}

/* =========================================================================
 * Built-in command parsers
 * ========================================================================= */

bool cli_session_has_unquoted_shell_ops(const char *s) {
    char quote = '\0';
    bool at_tilde_pos = true;
    size_t i;

    if (s == NULL) {
        return false;
    }
    for (i = 0; s[i] != '\0'; i++) {
        char c = s[i];
        if (quote != '\0') {
            if (c == '\\' && quote == '"' && s[i + 1u] != '\0') {
                i++;
            } else if (c == quote) {
                quote = '\0';
            } else if (quote == '"' && (c == '$' || c == '`')) {
                return true;
            }
        } else {
            if (c == '#') {
                /* Comment starts only at beginning or after whitespace */
                if (i == 0u || isspace((unsigned char) s[i - 1u])) {
                    break;
                }
                at_tilde_pos = false;
            } else if (c == '\'' || c == '"') {
                quote = c;
                at_tilde_pos = false;
            } else if (c == '\\') {
                /* Trailing unescaped backslash requires remote shell handling */
                if (s[i + 1u] == '\0') {
                    return true;
                }
                i++;
                at_tilde_pos = false;
            } else if (c == '~' && at_tilde_pos) {
                /* Unquoted tilde at word start or after '=' / ':' expands remotely */
                return true;
            } else if (c == ';' || c == '|' || c == '&' || c == '`' || c == '$' ||
                       c == '<' || c == '>' || c == '(' || c == ')') {
                return true;
            } else {
                at_tilde_pos = (isspace((unsigned char) c) || c == '=' || c == ':');
            }
        }
    }
    return false;
}

static bool is_valid_env_key(const char *k, size_t len) {
    size_t i;
    if (len == 0u) {
        return false;
    }
    if (!(isalpha((unsigned char) k[0]) || k[0] == '_')) {
        return false;
    }
    for (i = 1u; i < len; i++) {
        if (!(isalnum((unsigned char) k[i]) || k[i] == '_')) {
            return false;
        }
    }
    return true;
}

/* Returns >= 0 token count, -1 on overflow/too many args, -2 on unterminated quote */
static int tokenize_args(const char *s, bool stop_at_comment,
                         char *buf, size_t buf_cap, char **argv, int max_args) {
    int argc = 0;
    size_t bi = 0u;
    const char *p = s;

    while (*p != '\0') {
        char quote = '\0';
        while (*p != '\0' && isspace((unsigned char) *p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (stop_at_comment && *p == '#') {
            break;
        }
        if (argc >= max_args) {
            return -1;
        }
        argv[argc++] = buf + bi;
        while (*p != '\0') {
            if (quote != '\0') {
                if (*p == '\\' && quote == '"' && p[1] != '\0') {
                    char next = p[1];
                    if (next == '"' || next == '\\' || next == '$' || next == '`') {
                        p++;
                        if (bi + 1u >= buf_cap) return -1;
                        buf[bi++] = *p++;
                    } else {
                        if (bi + 1u >= buf_cap) return -1;
                        buf[bi++] = *p++;
                    }
                } else if (*p == quote) {
                    quote = '\0';
                    p++;
                } else {
                    if (bi + 1u >= buf_cap) return -1;
                    buf[bi++] = *p++;
                }
            } else {
                if (isspace((unsigned char) *p)) {
                    break;
                }
                if (*p == '\'' || *p == '"') {
                    quote = *p++;
                } else if (*p == '\\' && p[1] != '\0') {
                    p++;
                    if (bi + 1u >= buf_cap) return -1;
                    buf[bi++] = *p++;
                } else {
                    if (bi + 1u >= buf_cap) return -1;
                    buf[bi++] = *p++;
                }
            }
        }
        if (quote != '\0') {
            return -2; /* Unterminated quote */
        }
        if (bi + 1u >= buf_cap) {
            return -1;
        }
        buf[bi++] = '\0';
    }
    return argc;
}

bool cli_session_try_handle_export(cli_session_t *s, const char *line, int *out_ec) {
    const char *rest;
    char tok_buf[4096];
    char *toks[32];
    int ntoks;
    int i;

    if (strncmp(line, "export", 6) != 0 ||
        (line[6] != ' ' && line[6] != '\t')) {
        return false;
    }
    rest = line + 6;
    while (*rest == ' ' || *rest == '\t') {
        rest++;
    }
    if (*rest == '\0' || *rest == '#' || cli_session_has_unquoted_shell_ops(rest)) {
        return false;
    }

    ntoks = tokenize_args(rest, true, tok_buf, sizeof(tok_buf), toks, 32);
    if (ntoks == -2) {
        cli_fputs_stderr("error: unterminated quote in export\n");
        *out_ec = 2;
        return true;
    }
    if (ntoks <= 0) {
        cli_fputs_stderr("error: export arguments too long or too many\n");
        *out_ec = 1;
        return true;
    }

    /* Pre-validate all tokens look like KEY=VAL; otherwise let remote shell handle it */
    for (i = 0; i < ntoks; i++) {
        const char *eq = strchr(toks[i], '=');
        size_t klen;
        if (eq == NULL || eq == toks[i]) {
            return false;
        }
        klen = (size_t) (eq - toks[i]);
        if (klen >= 128u || !is_valid_env_key(toks[i], klen)) {
            return false;
        }
    }

    *out_ec = 0;
    for (i = 0; i < ntoks; i++) {
        const char *eq = strchr(toks[i], '=');
        size_t klen = (size_t) (eq - toks[i]);
        char key[128];
        int set_rc;
        memcpy(key, toks[i], klen);
        key[klen] = '\0';
        set_rc = session_set_env(s, key, eq + 1);
        if (set_rc != 0) {
            if (set_rc == -2) {
                cli_printf_stderr("error: environment table full (max %u variables)\n",
                                  (unsigned) CLI_SESSION_MAX_ENVS);
            } else {
                cli_printf_stderr("error: out of memory setting '%s'\n", key);
            }
            *out_ec = 1;
            return true;
        }
    }
    return true;
}

bool cli_session_try_handle_unset(cli_session_t *s, const char *line, int *out_ec) {
    const char *rest;
    char tok_buf[2048];
    char *toks[32];
    int ntoks;
    int i;

    if (strncmp(line, "unset", 5) != 0 ||
        (line[5] != ' ' && line[5] != '\t')) {
        return false;
    }
    rest = line + 5;
    while (*rest == ' ' || *rest == '\t') {
        rest++;
    }
    if (*rest == '\0' || *rest == '#' || cli_session_has_unquoted_shell_ops(rest)) {
        return false;
    }

    ntoks = tokenize_args(rest, true, tok_buf, sizeof(tok_buf), toks, 32);
    if (ntoks <= 0) {
        return false;
    }
    for (i = 0; i < ntoks; i++) {
        if (!is_valid_env_key(toks[i], strlen(toks[i]))) {
            return false;
        }
    }
    for (i = 0; i < ntoks; i++) {
        session_unset_env(s, toks[i]);
    }
    *out_ec = 0;
    return true;
}

static bool try_handle_file_builtin(cli_client_t *cli, cli_session_t *s,
                                    const char *line, int *out_ec) {
    char tok_buf[2048];
    char *toks[16];
    int ntoks;
    bool show_prog = cli_stderr_is_tty();

    if (strncmp(line, ":put", 4) == 0 && (line[4] == '\0' || isspace((unsigned char) line[4]))) {
        char resolved_remote[1024];
        bool has_mode = false;
        uint32_t mode = 0u;
        bool overwrite = true;
        bool resume = false;
        const char *local_p = NULL;
        const char *remote_p = NULL;
        cli_file_result_t fres;
        cli_err_t ferr;
        int i;

        ntoks = tokenize_args(line + 4, false, tok_buf, sizeof(tok_buf), toks, 16);
        if (ntoks == -2) {
            cli_fputs_stderr("error: unterminated quote in :put\n");
            *out_ec = 2;
            return true;
        }
        if (ntoks < 2) {
            cli_fputs_stderr("usage: :put <local_path> <remote_path> [--mode 0755] [--no-overwrite] [--resume]\n");
            *out_ec = 2;
            return true;
        }
        for (i = 0; i < ntoks; i++) {
            if (strcmp(toks[i], "--no-overwrite") == 0) {
                overwrite = false;
            } else if (strcmp(toks[i], "--resume") == 0) {
                resume = true;
            } else if (strcmp(toks[i], "--mode") == 0) {
                if (i + 1 >= ntoks || cli_parse_octal_mode(toks[++i], &mode) != 0) {
                    cli_fputs_stderr("error: invalid --mode value (expected octal, e.g. 0755)\n");
                    *out_ec = 2;
                    return true;
                }
                has_mode = true;
            } else if (strncmp(toks[i], "--mode=", 7) == 0) {
                if (cli_parse_octal_mode(toks[i] + 7, &mode) != 0) {
                    cli_fputs_stderr("error: invalid --mode value (expected octal, e.g. 0755)\n");
                    *out_ec = 2;
                    return true;
                }
                has_mode = true;
            } else if (toks[i][0] == '-' && toks[i][1] == '-') {
                cli_printf_stderr("error: unknown option '%s' for :put\n", toks[i]);
                *out_ec = 2;
                return true;
            } else if (local_p == NULL) {
                local_p = toks[i];
            } else if (remote_p == NULL) {
                remote_p = toks[i];
            } else {
                cli_printf_stderr("error: unexpected argument '%s'\n", toks[i]);
                *out_ec = 2;
                return true;
            }
        }
        if (local_p == NULL || remote_p == NULL) {
            cli_fputs_stderr("usage: :put <local_path> <remote_path> [--mode 0755] [--no-overwrite] [--resume]\n");
            *out_ec = 2;
            return true;
        }
        if (cli_session_normalize_remote_path(s->cwd, remote_p, resolved_remote, sizeof(resolved_remote)) != 0) {
            cli_printf_stderr("error: invalid remote path '%s'\n", remote_p);
            *out_ec = 1;
            return true;
        }

        memset(&ferr, 0, sizeof(ferr));
        if (cli_file_put(cli, local_p, resolved_remote, has_mode, mode, overwrite, resume,
                         show_prog, &fres, &ferr) != CLI_OK) {
            cli_printf_stderr("error: %s\n", ferr.msg);
            cli_sigint_clear();
            *out_ec = 1;
        } else {
            cli_printf_stdout("uploaded %llu bytes -> %s (proto=%s)\n",
                              (unsigned long long) fres.size, resolved_remote, fres.proto_used);
            *out_ec = 0;
        }
        return true;
    }

    if (strncmp(line, ":get", 4) == 0 && (line[4] == '\0' || isspace((unsigned char) line[4]))) {
        char resolved_remote[1024];
        bool resume = false;
        const char *remote_p = NULL;
        const char *local_p = NULL;
        cli_file_result_t fres;
        cli_err_t ferr;
        int i;

        ntoks = tokenize_args(line + 4, false, tok_buf, sizeof(tok_buf), toks, 16);
        if (ntoks == -2) {
            cli_fputs_stderr("error: unterminated quote in :get\n");
            *out_ec = 2;
            return true;
        }
        for (i = 0; i < ntoks; i++) {
            if (strcmp(toks[i], "--resume") == 0) {
                resume = true;
            } else if (toks[i][0] == '-' && toks[i][1] == '-') {
                cli_printf_stderr("error: unknown option '%s' for :get\n", toks[i]);
                *out_ec = 2;
                return true;
            } else if (remote_p == NULL) {
                remote_p = toks[i];
            } else if (local_p == NULL) {
                local_p = toks[i];
            } else {
                cli_printf_stderr("error: unexpected argument '%s'\n", toks[i]);
                *out_ec = 2;
                return true;
            }
        }
        if (remote_p == NULL || local_p == NULL) {
            cli_fputs_stderr("usage: :get <remote_path> <local_path> [--resume]\n");
            *out_ec = 2;
            return true;
        }
        if (cli_session_normalize_remote_path(s->cwd, remote_p, resolved_remote, sizeof(resolved_remote)) != 0) {
            cli_printf_stderr("error: invalid remote path '%s'\n", remote_p);
            *out_ec = 1;
            return true;
        }
        memset(&ferr, 0, sizeof(ferr));
        if (cli_file_get(cli, resolved_remote, local_p, resume, show_prog, &fres, &ferr) != CLI_OK) {
            cli_printf_stderr("error: %s\n", ferr.msg);
            cli_sigint_clear();
            *out_ec = 1;
        } else {
            cli_printf_stdout("downloaded %llu bytes -> %s (proto=%s)\n",
                              (unsigned long long) fres.size, local_p, fres.proto_used);
            *out_ec = 0;
        }
        return true;
    }

    return false;
}

/* =========================================================================
 * Buffered stdin line reader (EINTR-safe for SIGINT)
 * ========================================================================= */

typedef enum {
    READ_LINE_OK          = 0,
    READ_LINE_EOF         = 1,
    READ_LINE_INTERRUPTED = 2,
    READ_LINE_ERROR       = -1,
} read_line_rc_t;

#ifdef _WIN32
typedef struct {
    pal_mutex_t     *mu;
    HANDLE           req_ev;
    HANDLE           done_ev;
    cli_win_con_in_t con_in;
    char             buf[4096];
    int              read_n;
    int              read_errno;
    bool             in_flight;
    bool             stopping;
    bool             worker_done;
    bool             caller_gone;
} win_line_worker_t;
#endif

typedef struct {
    char   buf[4096];
    size_t pos;
    size_t len;
    bool   eof;
#ifdef _WIN32
    win_line_worker_t *win_wk;
    HANDLE             win_thread;
#endif
} line_reader_t;

#ifdef _WIN32
static void win_line_worker_free(win_line_worker_t *wk) {
    if (wk == NULL) {
        return;
    }
    if (wk->req_ev != NULL) {
        CloseHandle(wk->req_ev);
    }
    if (wk->done_ev != NULL) {
        CloseHandle(wk->done_ev);
    }
    pal_mutex_destroy(wk->mu);
    free(wk);
}

static unsigned __stdcall win_line_worker_entry(void *arg) {
    win_line_worker_t *wk = (win_line_worker_t *) arg;
    bool should_free = false;

    for (;;) {
        DWORD wr = WaitForSingleObject(wk->req_ev, INFINITE);
        bool stopping;
        int rn;
        int rerr = 0;

        if (wr != WAIT_OBJECT_0) {
            break;
        }
        pal_mutex_lock(wk->mu);
        stopping = wk->stopping;
        pal_mutex_unlock(wk->mu);
        if (stopping) {
            break;
        }

        errno = 0;
        rn = cli_win_read_stdin_state(&wk->con_in, wk->buf, sizeof(wk->buf));
        if (rn < 0) {
            rerr = (errno != 0) ? errno : EIO;
        }

        pal_mutex_lock(wk->mu);
        wk->read_n = rn;
        wk->read_errno = rerr;
        wk->in_flight = false;
        (void) SetEvent(wk->done_ev);
        stopping = wk->stopping;
        pal_mutex_unlock(wk->mu);
        if (stopping) {
            break;
        }
    }

    pal_mutex_lock(wk->mu);
    wk->worker_done = true;
    should_free = wk->caller_gone;
    (void) SetEvent(wk->done_ev);
    pal_mutex_unlock(wk->mu);

    if (should_free) {
        win_line_worker_free(wk);
    }
    return 0u;
}

static bool line_reader_ensure_win_worker(line_reader_t *lr) {
    win_line_worker_t *wk;
    uintptr_t th;

    if (lr->win_wk != NULL) {
        return true;
    }
    wk = (win_line_worker_t *) calloc(1u, sizeof(*wk));
    if (wk == NULL) {
        return false;
    }
    if (pal_mutex_init(&wk->mu) != 0) {
        free(wk);
        return false;
    }
    wk->req_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    wk->done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (wk->req_ev == NULL || wk->done_ev == NULL) {
        win_line_worker_free(wk);
        return false;
    }
    th = _beginthreadex(NULL, 0u, win_line_worker_entry, wk, 0u, NULL);
    if (th == 0u) {
        win_line_worker_free(wk);
        return false;
    }
    lr->win_wk = wk;
    lr->win_thread = (HANDLE) th;
    return true;
}

static void line_reader_free(line_reader_t *lr) {
    win_line_worker_t *wk;
    bool done;

    if (lr == NULL || lr->win_wk == NULL) {
        return;
    }
    wk = lr->win_wk;
    lr->win_wk = NULL;

    pal_mutex_lock(wk->mu);
    wk->stopping = true;
    (void) SetEvent(wk->req_ev);
    pal_mutex_unlock(wk->mu);

    if (lr->win_thread != NULL) {
        int attempt;
        for (attempt = 0; attempt < 20; attempt++) {
            (void) CancelSynchronousIo(lr->win_thread);
            if (WaitForSingleObject(lr->win_thread, 10) == WAIT_OBJECT_0) {
                break;
            }
        }
        CloseHandle(lr->win_thread);
        lr->win_thread = NULL;
    }

    pal_mutex_lock(wk->mu);
    wk->caller_gone = true;
    done = wk->worker_done;
    pal_mutex_unlock(wk->mu);

    if (done) {
        win_line_worker_free(wk);
    }
}

static int win_read_stdin_with_tick(cli_client_t *cli, line_reader_t *lr,
                                    char *dst, size_t dst_cap) {
    win_line_worker_t *wk;
    uint64_t last_tick_ms;

    if (!line_reader_ensure_win_worker(lr)) {
        return cli_read_stdin(dst, dst_cap);
    }
    wk = lr->win_wk;

    pal_mutex_lock(wk->mu);
    if (!wk->in_flight) {
        if (wk->worker_done) {
            pal_mutex_unlock(wk->mu);
            return 0;
        }
        wk->in_flight = true;
        (void) ResetEvent(wk->done_ev);
        (void) SetEvent(wk->req_ev);
    }
    pal_mutex_unlock(wk->mu);

    last_tick_ms = pal_time_ms();
    for (;;) {
        DWORD wr;
        uint64_t now_ms;

        if (cli_sigint_pending()) {
            if (lr->win_thread != NULL) {
                (void) CancelSynchronousIo(lr->win_thread);
                (void) WaitForSingleObject(wk->done_ev, 50);
            }
            errno = EINTR;
            return -1;
        }
        wr = WaitForSingleObject(wk->done_ev, 50);
        if (wr == WAIT_OBJECT_0) {
            int rn;
            int rerr;
            pal_mutex_lock(wk->mu);
            if (wk->worker_done && wk->in_flight) {
                rn = 0;
                rerr = 0;
            } else {
                rn = wk->read_n;
                rerr = wk->read_errno;
                if (rn > 0) {
                    size_t copy_len = ((size_t) rn <= dst_cap) ? (size_t) rn : dst_cap;
                    memcpy(dst, wk->buf, copy_len);
                    rn = (int) copy_len;
                }
            }
            (void) ResetEvent(wk->done_ev);
            pal_mutex_unlock(wk->mu);
            if (rn < 0) {
                errno = rerr != 0 ? rerr : EIO;
            }
            return rn;
        }
        now_ms = pal_time_ms();
        if (now_ms >= last_tick_ms && (now_ms - last_tick_ms) >= 500ULL) {
            cli_client_tick(cli);
            last_tick_ms = now_ms;
        }
    }
}
#else
static void line_reader_free(line_reader_t *lr) {
    (void) lr;
}
#endif

static read_line_rc_t read_next_line(cli_client_t *cli, line_reader_t *lr,
                                    char **out_line, size_t *out_len) {
    size_t cap = 256u;
    size_t len = 0u;
    char *line = (char *) malloc(cap);

    *out_line = NULL;
    *out_len = 0u;
    if (line == NULL) {
        return READ_LINE_ERROR;
    }

    for (;;) {
        if (lr->pos < lr->len) {
            char c = lr->buf[lr->pos++];
            if (c == '\n') {
                if (len > 0u && line[len - 1u] == '\r') {
                    len--;
                }
                line[len] = '\0';
                *out_line = line;
                *out_len = len;
                return READ_LINE_OK;
            }
            if (len + 2u > cap) {
                size_t ncap = cap * 2u;
                char *nb;
                if (ncap > 256u * 1024u) {
                    free(line);
                    return READ_LINE_ERROR;
                }
                nb = (char *) realloc(line, ncap);
                if (nb == NULL) {
                    free(line);
                    return READ_LINE_ERROR;
                }
                line = nb;
                cap = ncap;
            }
            line[len++] = c;
            continue;
        }

        if (lr->eof) {
            if (len > 0u) {
                if (line[len - 1u] == '\r') {
                    len--;
                }
                line[len] = '\0';
                *out_line = line;
                *out_len = len;
                return READ_LINE_OK;
            }
            free(line);
            return READ_LINE_EOF;
        }

        {
            int n;
            if (cli_sigint_pending()) {
                cli_sigint_clear();
                free(line);
                return READ_LINE_INTERRUPTED;
            }
#ifdef _WIN32
            if (cli != NULL && cli->proto == CLI_PROTO_MQTT) {
                n = win_read_stdin_with_tick(cli, lr, lr->buf, sizeof(lr->buf));
            } else {
                n = cli_read_stdin(lr->buf, sizeof(lr->buf));
            }
#else
            if (cli != NULL && cli->proto == CLI_PROTO_MQTT) {
                for (;;) {
                    struct pollfd pfd;
                    int pr;
                    if (cli_sigint_pending()) {
                        cli_sigint_clear();
                        free(line);
                        return READ_LINE_INTERRUPTED;
                    }
                    pfd.fd = STDIN_FILENO;
                    pfd.events = POLLIN;
                    pfd.revents = 0;
                    pr = poll(&pfd, 1, 500);
                    if (pr > 0) {
                        break;
                    }
                    if (pr == 0) {
                        cli_client_tick(cli);
                        continue;
                    }
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
            }
            n = cli_read_stdin(lr->buf, sizeof(lr->buf));
#endif
            if (n < 0) {
                if (errno == EINTR) {
                    if (cli_sigint_pending()) {
                        cli_sigint_clear();
                        free(line);
                        return READ_LINE_INTERRUPTED;
                    }
                    continue;
                }
                free(line);
                return READ_LINE_ERROR;
            }
            if (n == 0) {
                lr->eof = true;
                continue;
            }
            lr->pos = 0u;
            lr->len = (size_t) n;
        }
    }
}

static char *trim_line(char *s) {
    char *end;
    while (*s != '\0' && isspace((unsigned char) *s)) {
        s++;
    }
    if (*s == '\0') {
        return s;
    }
    end = s + strlen(s) - 1u;
    while (end > s && isspace((unsigned char) *end)) {
        *end-- = '\0';
    }
    return s;
}

/* =========================================================================
 * Main shell REPL entry
 * ========================================================================= */

static bool try_parse_exit_cmd(const char *line, int *io_exit_code) {
    const char *rest = NULL;
    char *end = NULL;
    long v;

    if (strcmp(line, "exit") == 0 || strcmp(line, "quit") == 0) {
        return true;
    }
    if (strncmp(line, "exit", 4) == 0 && (line[4] == ' ' || line[4] == '\t')) {
        rest = line + 4;
    } else if (strncmp(line, "quit", 4) == 0 && (line[4] == ' ' || line[4] == '\t')) {
        rest = line + 4;
    } else {
        return false;
    }
    while (*rest == ' ' || *rest == '\t') {
        rest++;
    }
    if (*rest == '\0' || *rest == '#') {
        return true;
    }
    errno = 0;
    v = strtol(rest, &end, 10);
    if (errno == 0 && end != rest) {
        while (*end == ' ' || *end == '\t') {
            end++;
        }
        if (*end == '\0' || *end == '#') {
            *io_exit_code = (int) (v & 0xFF);
            return true;
        }
    }
    return false;
}

static bool ascii_ieq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char) *a) != tolower((unsigned char) *b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/* Interactive/scripted remote shell loop: tracks local cwd/env/exit-code
 * across stateless exec.run invocations, intercepts export/unset/put/get/cd
 * builtins, and wraps remote commands in an EXIT trap that reports new cwd. */
int cli_session_run(cli_client_t *cli, const cli_args_t *args,
                    int *out_exit_code, cli_err_t *err) {
    cli_session_t sess;
    opslet_envelope_t info_env;
    line_reader_t lr;
    bool interactive = cli_stdin_is_tty();
    int last_exit_code = 0;
    int rc;

    if (out_exit_code != NULL) {
        *out_exit_code = 0;
    }
    memset(&sess, 0, sizeof(sess));
    memset(&lr, 0, sizeof(lr));

    /* Fetch remote node_id, os, and initial cwd via sys.info */
    rc = cli_rpc_call(cli, "sys.info", "{}", cli->timeout_ms, &info_env, err);
    if (rc != CLI_OK) {
        return rc;
    }

    opslet_snprintf(sess.node_id, sizeof(sess.node_id), "%s", "opslet");
    opslet_snprintf(sess.cwd, sizeof(sess.cwd), "%s", "/");
    if (info_env.raw_data_json != NULL) {
        char tmp_os[64];
        char tmp_id[128];
        char tmp_cwd[1024];
        if (opslet_json_get_str(info_env.raw_data_json, info_env.raw_data_len, "os",
                                tmp_os, sizeof(tmp_os)) == OPSLET_OK &&
            ascii_ieq(tmp_os, "windows")) {
            opslet_envelope_free(&info_env);
            if (err != NULL) {
                err->code = OPSLET_ERR_NOT_SUPPORTED;
                opslet_snprintf(err->msg, sizeof(err->msg), "%s",
                         "shell mode is not supported on Windows agents; use 'opsctl exec' instead");
            }
            return CLI_E_PROTO;
        }
        if (opslet_json_get_str(info_env.raw_data_json, info_env.raw_data_len, "node_id",
                                tmp_id, sizeof(tmp_id)) == OPSLET_OK &&
            tmp_id[0] != '\0') {
            opslet_snprintf(sess.node_id, sizeof(sess.node_id), "%s", tmp_id);
        }
        if (opslet_json_get_str(info_env.raw_data_json, info_env.raw_data_len, "cwd",
                                tmp_cwd, sizeof(tmp_cwd)) == OPSLET_OK &&
            tmp_cwd[0] != '\0') {
            opslet_snprintf(sess.cwd, sizeof(sess.cwd), "%s", tmp_cwd);
        }
    }
    opslet_envelope_free(&info_env);

    if (args->cwd[0] != '\0') {
        opslet_snprintf(sess.cwd, sizeof(sess.cwd), "%s", args->cwd);
    }

    OPSLET_LOGI("cli/shell", "session started node_id=%s cwd=%s",
                sess.node_id, sess.cwd);

    for (;;) {
        char *raw_line = NULL;
        size_t raw_len = 0u;
        char *line;
        read_line_rc_t lrc;

        if (interactive) {
            cli_printf_stdout("opslet(%s):%s$ ", sess.node_id, sess.cwd);
        }

        lrc = read_next_line(cli, &lr, &raw_line, &raw_len);
        if (lrc == READ_LINE_INTERRUPTED) {
            if (interactive) {
                cli_fputs_stdout("\n");
            }
            continue;
        }
        if (lrc == READ_LINE_EOF) {
            if (interactive) {
                cli_fputs_stdout("\n");
            }
            break;
        }
        if (lrc != READ_LINE_OK) {
            break;
        }

        line = trim_line(raw_line);
        if (line[0] == '\0') {
            free(raw_line);
            continue;
        }
        if (try_parse_exit_cmd(line, &last_exit_code)) {
            free(raw_line);
            break;
        }
        if (cli_session_try_handle_export(&sess, line, &last_exit_code) ||
            cli_session_try_handle_unset(&sess, line, &last_exit_code) ||
            try_handle_file_builtin(cli, &sess, line, &last_exit_code)) {
            free(raw_line);
            continue;
        }

        /* Prepend POSIX EXIT trap with a fresh per-command random marker so command
         * output cannot spoof CWD updates while trailing comments / 'exit N' still work. */
        {
            uint8_t rnd[8] = {0};
            char nonce_hex[17];
            char trap_head[192];
            char prev_ec_buf[32];
            size_t prev_len = 0u;
            int hn;
            size_t hlen;
            size_t llen = strlen(line);
            char *script;
            size_t slen;

            if (pal_random_bytes(rnd, sizeof(rnd)) != 0) {
                uint64_t fb = pal_time_ms() ^ pal_wall_time_ms();
                memcpy(rnd, &fb, sizeof(rnd));
            }
            opslet_sec_hex_encode(rnd, sizeof(rnd), nonce_hex);
            hn = opslet_snprintf(trap_head, sizeof(trap_head),
                          "trap '__opslet_ec=$?; set +e; trap - EXIT; "
                          "printf \"\\n__OPSLET_PWD_%s__:%%s\\n\" \"$(pwd)\"; "
                          "exit $__opslet_ec' EXIT\n",
                          nonce_hex);
            if (hn <= 0 || (size_t) hn >= sizeof(trap_head)) {
                cli_fputs_stderr("error: internal trap formatting error\n");
                free(raw_line);
                last_exit_code = 1;
                continue;
            }
            hlen = (size_t) hn;

            prev_ec_buf[0] = '\0';
            if (last_exit_code != 0) {
                int pn = opslet_snprintf(prev_ec_buf, sizeof(prev_ec_buf), "(exit %d)\n",
                                  last_exit_code & 0xFF);
                if (pn > 0 && (size_t) pn < sizeof(prev_ec_buf)) {
                    prev_len = (size_t) pn;
                }
            }

            slen = hlen + prev_len + llen + 1u;
            script = (char *) malloc(slen + 1u);
            if (script == NULL) {
                cli_fputs_stderr("error: out of memory\n");
                free(raw_line);
                last_exit_code = 1;
                continue;
            }
            memcpy(script, trap_head, hlen);
            if (prev_len > 0u) {
                memcpy(script + hlen, prev_ec_buf, prev_len);
            }
            memcpy(script + hlen + prev_len, line, llen);
            script[hlen + prev_len + llen] = '\n';
            script[slen] = '\0';
            free(raw_line);

            {
                pwd_filter_t pf;
                cli_exec_req_t ereq;
                cli_exec_result_t eres;
                cli_err_t eerr;
                int erc;

                pwd_filter_init(&pf, nonce_hex);
                memset(&ereq, 0, sizeof(ereq));
                memset(&eerr, 0, sizeof(eerr));

                ereq.script = script;
                ereq.script_len = slen;
                ereq.cwd = sess.cwd;
                ereq.envs = (sess.env_count > 0u) ? sess.envs : NULL;
                ereq.env_count = sess.env_count;
                ereq.use_stdin = false;
                ereq.no_stream = false;
                ereq.timeout_ms = cli->timeout_ms;
                ereq.on_stdout = pwd_filter_on_stdout;
                ereq.on_stderr = pwd_filter_on_stderr;
                ereq.cb_ctx = &pf;

                cli_sigint_clear();
                erc = cli_exec_run(cli, &ereq, &eres, &eerr);
                pwd_filter_flush(&pf);
                fflush(stdout);
                fflush(stderr);
                free(script);

                if (erc != CLI_OK) {
                    cli_printf_stderr("error: %s\n", eerr.msg);
                    last_exit_code = 255;
                } else {
                    last_exit_code = cli_normalize_remote_exit_code(eres.exit_code);
                    if (!eres.killed_by_sigint && pf.has_cwd && pf.new_cwd[0] == '/') {
                        opslet_snprintf(sess.cwd, sizeof(sess.cwd), "%s", pf.new_cwd);
                    }
                    if (eres.killed_by_sigint && interactive) {
                        cli_fputs_stderr("\n");
                    }
                }
                cli_sigint_clear();
            }
        }
    }

    if (out_exit_code != NULL) {
        *out_exit_code = last_exit_code;
    }
    line_reader_free(&lr);
    cli_session_free(&sess);
    OPSLET_LOGI("cli/shell", "session ended");
    return CLI_OK;
}
