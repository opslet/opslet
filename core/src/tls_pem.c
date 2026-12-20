/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/tls_pem.h"

#if !OPSLET_TLS_NONE

#include "mongoose.h"
#include "opslet/pal.h"
#include "opslet/sec.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_pem_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf != NULL && err_cap > 0u) {
        snprintf(err_buf, err_cap, "%s", msg != NULL ? msg : "TLS PEM error");
    }
}

int opslet_tls_load_pem_file(const char *path, char **out_buf, size_t *out_len,
                             char *err_buf, size_t err_cap) {
    FILE *fp;
    uint64_t file_size = 0u;
    size_t cap;
    char *buf;
    size_t nread;
    size_t skip;

    if (out_buf == NULL || out_len == NULL) {
        set_pem_err(err_buf, err_cap, "invalid output parameter");
        return -1;
    }
    *out_buf = NULL;
    *out_len = 0u;
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    fp = pal_file_open_read_reg(path, true, &file_size, NULL);
    if (fp == NULL) {
        if (err_buf != NULL && err_cap > 0u) {
            snprintf(err_buf, err_cap, "cannot open TLS file '%s': %s", path, strerror(errno));
        }
        return -1;
    }
    if (file_size == 0u || file_size > 2ULL * 1024ULL * 1024ULL) {
        fclose(fp);
        if (err_buf != NULL && err_cap > 0u) {
            snprintf(err_buf, err_cap, "invalid TLS PEM file '%s'", path);
        }
        return -2;
    }
    cap = (size_t) file_size + 1u;
    buf = (char *) malloc(cap);
    if (buf == NULL) {
        fclose(fp);
        set_pem_err(err_buf, err_cap, "out of memory");
        return -1;
    }
    nread = fread(buf, 1, (size_t) file_size, fp);
    if (ferror(fp) || nread != (size_t) file_size) {
        fclose(fp);
        opslet_sec_wipe(buf, cap);
        free(buf);
        if (err_buf != NULL && err_cap > 0u) {
            snprintf(err_buf, err_cap, "failed to read TLS PEM file '%s'", path);
        }
        return -1;
    }
    fclose(fp);
    buf[nread] = '\0';

    /* Strip leading UTF-8 BOM / whitespace and advance to first PEM header so
     * Mongoose's str.buf[0] == '-' PEM detection works on BOM or comment-prefixed files. */
    skip = 0u;
    if (nread >= 3u &&
        (unsigned char) buf[0] == 0xEFu &&
        (unsigned char) buf[1] == 0xBBu &&
        (unsigned char) buf[2] == 0xBFu) {
        skip = 3u;
    }
    while (skip < nread &&
           (buf[skip] == ' ' || buf[skip] == '\t' ||
            buf[skip] == '\r' || buf[skip] == '\n')) {
        skip++;
    }
    if (skip < nread && buf[skip] != '-') {
        static const char begin_marker[] = "-----BEGIN ";
        const size_t marker_len = sizeof(begin_marker) - 1u;
        size_t k;
        for (k = skip; k + marker_len <= nread; k++) {
            if ((k == 0u || buf[k - 1u] == '\n' || buf[k - 1u] == '\r') &&
                memcmp(buf + k, begin_marker, marker_len) == 0) {
                skip = k;
                break;
            }
        }
    }
    if (skip >= nread) {
        opslet_sec_wipe(buf, cap);
        free(buf);
        if (err_buf != NULL && err_cap > 0u) {
            snprintf(err_buf, err_cap, "invalid TLS PEM file '%s'", path);
        }
        return -2;
    }
    if (skip > 0u) {
        nread -= skip;
        memmove(buf, buf + skip, nread);
        opslet_sec_wipe(buf + nread, cap - nread);
    }

    *out_buf = buf;
    *out_len = nread;
    return 0;
}

int opslet_tls_init_conn(struct mg_connection *c, const char *url,
                         const opslet_tls_conn_cfg_t *cfg,
                         char *sni_out, size_t sni_cap) {
    struct mg_tls_opts opts;

    if (sni_out != NULL && sni_cap > 0u) {
        sni_out[0] = '\0';
    }
    if (c == NULL) {
        return -1;
    }
    if (cfg == NULL) {
        mg_error(c, "TLS configuration missing");
        return -1;
    }

    memset(&opts, 0, sizeof(opts));
    if (cfg->cert_buf != NULL && cfg->cert_len > 0u) {
        opts.cert = mg_str_n(cfg->cert_buf, cfg->cert_len);
    }
    if (cfg->key_buf != NULL && cfg->key_len > 0u) {
        opts.key = mg_str_n(cfg->key_buf, cfg->key_len);
    }

    if (cfg->is_server) {
#if OPSLET_ENABLE_MTLS
        if (cfg->ca_buf != NULL && cfg->ca_len > 0u) {
            opts.ca = mg_str_n(cfg->ca_buf, cfg->ca_len);
        }
#endif
        if (opts.cert.len == 0u || opts.key.len == 0u) {
            mg_error(c, "TLS server certificate and key required");
            return -1;
        }
    } else {
        if (url != NULL) {
            struct mg_str host = mg_url_host(url);
            if (host.len >= 2u && host.buf[0] == '[' && host.buf[host.len - 1u] == ']') {
                host.buf++;
                host.len -= 2u;
            }
            opts.name = host;
            if (sni_out != NULL && host.len > 0u && host.len < sni_cap) {
                memcpy(sni_out, host.buf, host.len);
                sni_out[host.len] = '\0';
            }
        }
#if OPSLET_TLS_BUILTIN
        opts.ca = mg_str_n(NULL, 0u);
        opts.skip_verification = 1;
#else
        if (cfg->insecure) {
            opts.ca = mg_str_n(NULL, 0u);
            opts.skip_verification = 1;
        } else if (cfg->ca_buf != NULL && cfg->ca_len > 0u) {
            opts.ca = mg_str_n(cfg->ca_buf, cfg->ca_len);
        } else {
            mg_error(c, "TLS CA certificate required");
            return -1;
        }
#endif
    }

    mg_tls_init(c, &opts);
    return c->is_closing ? -1 : 0;
}

#if OPSLET_TLS_BUILTIN
/* Extract and Base64-decode the first PEM block to verify header/footer
 * label parity and non-empty DER payload. */
static int decode_pem_block(const char *buf, size_t len,
                            struct mg_str *out_label,
                            unsigned char **out_der, size_t *out_der_len,
                            size_t *out_der_cap) {
    struct mg_str caps[6];
    char *b64;
    size_t b64_cap;
    size_t i;
    size_t n = 0u;
    size_t m;

    if (out_der != NULL) *out_der = NULL;
    if (out_der_len != NULL) *out_der_len = 0u;
    if (out_der_cap != NULL) *out_der_cap = 0u;

    if (!mg_match(mg_str_n(buf, len),
                  mg_str("#-----BEGIN #-----#-----END #-----#"), caps)) {
        return -1;
    }
    if (mg_strcmp(caps[1], caps[3]) != 0 || caps[2].len == 0u) {
        return -1;
    }
    b64_cap = caps[2].len + 1u;
    b64 = (char *) malloc(b64_cap);
    if (b64 == NULL) {
        return -2;
    }
    for (i = 0u; i < caps[2].len; i++) {
        char ch = caps[2].buf[i];
        if (ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t') {
            continue;
        }
        b64[n++] = ch;
    }
    if (n == 0u) {
        opslet_sec_wipe(b64, b64_cap);
        free(b64);
        return -1;
    }
    m = mg_base64_decode(b64, n, b64, n);
    if (m == 0u) {
        opslet_sec_wipe(b64, b64_cap);
        free(b64);
        return -1;
    }
    if (m < b64_cap) {
        opslet_sec_wipe(b64 + m, b64_cap - m);
    }
    *out_label = caps[1];
    *out_der = (unsigned char *) b64;
    *out_der_len = m;
    *out_der_cap = b64_cap;
    return 0;
}

const char *opslet_tls_validate_builtin_cert_pem(const char *buf, size_t len) {
    struct mg_str label;
    unsigned char *der = NULL;
    size_t der_len = 0u;
    size_t der_cap = 0u;
    int rc;

    if (buf == NULL || len == 0u) {
        return NULL;
    }
    rc = decode_pem_block(buf, len, &label, &der, &der_len, &der_cap);
    if (rc == -2) {
        return "out of memory while validating TLS certificate";
    }
    if (rc != 0 || mg_strcmp(label, mg_str("CERTIFICATE")) != 0) {
        opslet_sec_wipe(der, der_cap);
        free(der);
        return "OPSLET_TLS_BACKEND=BUILTIN requires a valid PEM CERTIFICATE";
    }
    opslet_sec_wipe(der, der_cap);
    free(der);
    return NULL;
}

const char *opslet_tls_validate_builtin_key_pem(const char *buf, size_t len) {
    struct mg_str label;
    unsigned char *der = NULL;
    size_t der_len = 0u;
    size_t der_cap = 0u;
    int rc;

    if (buf == NULL || len == 0u) {
        return NULL;
    }
    rc = decode_pem_block(buf, len, &label, &der, &der_len, &der_cap);
    if (rc == -2) {
        return "out of memory while validating TLS private key";
    }
    if (rc != 0) {
        opslet_sec_wipe(der, der_cap);
        free(der);
        return "BUILTIN TLS: requires PEM SEC1 EC key (secp256r1)";
    }
    /* Mongoose's built-in TLS 1.3 only supports SEC1 EC private keys on secp256r1
     * (32-byte scalar with curve OID 1.2.840.10045.3.1.7); fail fast with an
     * actionable message before Mongoose built-in TLS fails obscurely at handshake. */
    if (mg_strcmp(label, mg_str("PRIVATE KEY")) == 0) {
        opslet_sec_wipe(der, der_cap);
        free(der);
        return "BUILTIN TLS: PKCS#8 key unsupported (use SEC1 P-256)";
    }
    if (mg_strcmp(label, mg_str("RSA PRIVATE KEY")) == 0) {
        opslet_sec_wipe(der, der_cap);
        free(der);
        return "BUILTIN TLS: RSA key unsupported (use SEC1 P-256)";
    }
    if (mg_strcmp(label, mg_str("EC PRIVATE KEY")) != 0) {
        opslet_sec_wipe(der, der_cap);
        free(der);
        return "BUILTIN TLS: requires SEC1 EC key (secp256r1)";
    }
    {
        static const unsigned char secp256r1_oid[10] = {
            0x06u, 0x08u, 0x2Au, 0x86u, 0x48u, 0xCEu, 0x3Du, 0x03u, 0x01u, 0x07u
        };
        int has_p256_oid = 0;
        size_t i;
        if (der_len >= 39u && der[0] == 0x30u && (der[1] & 0x80u) == 0u &&
            memcmp(der + 2, "\x02\x01\x01\x04\x20", 5) == 0) {
            for (i = 39u; i + sizeof(secp256r1_oid) <= der_len; i++) {
                if (memcmp(der + i, secp256r1_oid, sizeof(secp256r1_oid)) == 0) {
                    has_p256_oid = 1;
                    break;
                }
            }
        }
        opslet_sec_wipe(der, der_cap);
        free(der);
        if (!has_p256_oid) {
            return "BUILTIN TLS: requires secp256r1 (32B) EC key";
        }
    }
    return NULL;
}
#endif

#endif /* !OPSLET_TLS_NONE */
