/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/tls_pem.h"

#if !OPSLET_TLS_NONE

#include "opslet/fmt.h"
#include "opslet/mg.h"
#include "opslet/pal.h"
#include "opslet/sec.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if OPSLET_TLS_OPENSSL
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#elif OPSLET_TLS_MBEDTLS
#include <mbedtls/entropy.h>
#include <mbedtls/pk.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#if defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000 && \
    defined(MBEDTLS_PSA_CRYPTO_C)
#include <psa/crypto.h>
#endif
#endif

static void set_pem_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf != NULL && err_cap > 0u) {
        opslet_snprintf(err_buf, err_cap, "%s", msg != NULL ? msg : "TLS PEM error");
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
            opslet_snprintf(err_buf, err_cap, "cannot open TLS file '%s': %s", path, strerror(errno));
        }
        return -1;
    }
    if (file_size == 0u || file_size > 2ULL * 1024ULL * 1024ULL) {
        fclose(fp);
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "invalid TLS PEM file '%s'", path);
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
            opslet_snprintf(err_buf, err_cap, "failed to read TLS PEM file '%s'", path);
        }
        return -1;
    }
    fclose(fp);
    buf[nread] = '\0';

    /* Strip leading UTF-8 BOM / whitespace and advance to first PEM header for
     * consistent PEM validation and parsing across TLS backends. */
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
            opslet_snprintf(err_buf, err_cap, "invalid TLS PEM file '%s'", path);
        }
        return -2;
    }
    if (skip > 0u) {
        nread -= skip;
        memmove(buf, buf + skip, nread);
        opslet_sec_wipe(buf + nread, cap - nread);
    }
    {
        struct mg_str caps[6];
        if (!mg_match(mg_str_n(buf, nread),
                      mg_str("#-----BEGIN #-----#-----END #-----#"), caps) ||
            caps[1].len == 0u ||
            mg_strcmp(caps[1], caps[3]) != 0 ||
            caps[2].len == 0u) {
            opslet_sec_wipe(buf, cap);
            free(buf);
            if (err_buf != NULL && err_cap > 0u) {
                opslet_snprintf(err_buf, err_cap, "invalid TLS PEM file '%s'", path);
            }
            return -2;
        }
    }

    *out_buf = buf;
    *out_len = nread;
    return 0;
}

#if !OPSLET_TLS_BUILTIN
static bool is_ip_literal(struct mg_str host) {
    struct mg_addr addr;
    size_t i;
    bool digits_or_dots = host.len > 0u;

    for (i = 0u; i < host.len; i++) {
        char ch = host.buf[i];
        if (ch == ':') {
            return true; /* IPv6 literal */
        }
        if ((ch < '0' || ch > '9') && ch != '.') {
            digits_or_dots = false;
        }
    }
    return digits_or_dots && mg_aton(host, &addr);
}
#endif

int opslet_tls_init_conn(struct mg_connection *c, const char *url,
                         const opslet_tls_conn_cfg_t *cfg,
                         char *sni_out, size_t sni_cap) {
    struct mg_tls_opts opts;
#if !OPSLET_TLS_BUILTIN
    struct mg_str host = mg_str_n(NULL, 0u);
#endif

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
#if OPSLET_TLS_BUILTIN
        (void) url;
        /* Mongoose 7.24 mg_tls_recv_cert() checks peer cert validity dates via
         * mg_now() (= mg_millis() + mg_boot_timestamp_ms) and opts.name even
         * when skip_verification=1. Seed mg_boot_timestamp_ms from OS wall
         * clock and leave opts.name empty for encryption-only BUILTIN links. */
        {
            uint64_t wall_ms = pal_wall_time_ms();
            uint64_t mono_ms = mg_millis();
            if (wall_ms > mono_ms) {
                mg_boot_timestamp_ms = wall_ms - mono_ms;
            }
        }
        opts.ca = mg_str_n(NULL, 0u);
        opts.skip_verification = 1;
#else
        if (url != NULL) {
            host = mg_url_host(url);
            if (host.len >= 2u && host.buf[0] == '[' && host.buf[host.len - 1u] == ']') {
                host.buf++;
                host.len -= 2u;
            }
        }
        if (cfg->insecure) {
            /* Leave opts.name empty so Mongoose skips hostname checks when no
             * CA is configured; SNI is set explicitly after mg_tls_init(). */
            opts.ca = mg_str_n(NULL, 0u);
            opts.skip_verification = 1;
        } else if (cfg->ca_buf != NULL && cfg->ca_len > 0u) {
            opts.ca = mg_str_n(cfg->ca_buf, cfg->ca_len);
            opts.name = host;
            if (sni_out != NULL && host.len > 0u && host.len < sni_cap) {
                memcpy(sni_out, host.buf, host.len);
                sni_out[host.len] = '\0';
            }
        } else {
            mg_error(c, "TLS CA certificate required");
            return -1;
        }
#endif
    }

    mg_tls_init(c, &opts);
    if (c->is_closing || c->tls == NULL) {
        return -1;
    }

#if OPSLET_TLS_MBEDTLS && defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER < 0x03000000
    {
        /* Mbed TLS 2.28 defaults min version to TLS 1.0; enforce TLS 1.2+. */
        struct mg_tls *tls = (struct mg_tls *) c->tls;
        mbedtls_ssl_conf_min_version(&tls->conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                     MBEDTLS_SSL_MINOR_VERSION_3);
    }
#endif

#if !OPSLET_TLS_BUILTIN
    if (!cfg->is_server && cfg->insecure && host.len > 0u) {
        /* Send SNI for DNS hostnames even under --tls-insecure (skipping IP
         * literals per RFC 6066) without enabling hostname verification. */
        char host_buf[256];
        if (!is_ip_literal(host) && host.len < sizeof(host_buf)) {
            struct mg_tls *tls = (struct mg_tls *) c->tls;
            memcpy(host_buf, host.buf, host.len);
            host_buf[host.len] = '\0';
#if OPSLET_TLS_OPENSSL
            if (tls->ssl != NULL) {
                (void) SSL_set_tlsext_host_name(tls->ssl, host_buf);
            }
#elif OPSLET_TLS_MBEDTLS
            (void) mbedtls_ssl_set_hostname(&tls->ssl, host_buf);
#endif
            if (sni_out != NULL && host.len < sni_cap) {
                memcpy(sni_out, host_buf, host.len + 1u);
            }
        }
    }
#endif

    return 0;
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

#if OPSLET_TLS_OPENSSL
static int openssl_no_pass_cb(char *buf, int size, int rwflag, void *u) {
    (void) buf;
    (void) size;
    (void) rwflag;
    (void) u;
    return -1;
}

static int openssl_validate_ca_pem(SSL_CTX *ctx, const char *ca_buf, size_t ca_len,
                                   const char *role, char *err_buf, size_t err_cap) {
    BIO *bio;
    X509_STORE *store;
    X509 *x;
    size_t count = 0u;

    if (ca_buf == NULL || ca_len == 0u) {
        return 0;
    }
    if (ca_len > (size_t) INT_MAX) {
        set_pem_err(err_buf, err_cap, "TLS CA PEM exceeds size limit");
        return -1;
    }
    bio = BIO_new_mem_buf(ca_buf, (int) ca_len);
    if (bio == NULL) {
        set_pem_err(err_buf, err_cap, "out of memory validating TLS CA");
        return -1;
    }
    store = SSL_CTX_get_cert_store(ctx);
    ERR_clear_error();
    while ((x = PEM_read_bio_X509_AUX(bio, NULL, openssl_no_pass_cb, NULL)) != NULL) {
        if (store != NULL && X509_STORE_add_cert(store, x) != 1) {
            unsigned long e = ERR_peek_last_error();
            if (ERR_GET_REASON(e) != X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                X509_free(x);
                BIO_free(bio);
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "invalid %s TLS CA certificate", role);
                }
                return -1;
            }
            ERR_clear_error();
        }
        X509_free(x);
        count++;
    }
    {
        unsigned long err = ERR_peek_last_error();
        if (err != 0ul &&
            !(ERR_GET_LIB(err) == ERR_LIB_PEM && ERR_GET_REASON(err) == PEM_R_NO_START_LINE)) {
            BIO_free(bio);
            if (err_buf != NULL && err_cap > 0u) {
                opslet_snprintf(err_buf, err_cap, "invalid %s TLS CA PEM certificate", role);
            }
            return -1;
        }
    }
    BIO_free(bio);
    if (count == 0u) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "invalid %s TLS CA PEM certificate", role);
        }
        return -1;
    }
    ERR_clear_error();
    return 0;
}

static int openssl_validate_cert_chain(SSL_CTX *ctx, const char *cert_buf, size_t cert_len,
                                       const char *role, char *err_buf, size_t err_cap) {
    BIO *bio;
    X509 *leaf;
    X509 *extra;

    if (cert_buf == NULL || cert_len == 0u) {
        return 0;
    }
    if (cert_len > (size_t) INT_MAX) {
        set_pem_err(err_buf, err_cap, "TLS certificate PEM exceeds size limit");
        return -1;
    }
    bio = BIO_new_mem_buf(cert_buf, (int) cert_len);
    if (bio == NULL) {
        set_pem_err(err_buf, err_cap, "out of memory validating TLS certificate");
        return -1;
    }
    ERR_clear_error();
    leaf = PEM_read_bio_X509_AUX(bio, NULL, openssl_no_pass_cb, NULL);
    if (leaf == NULL || SSL_CTX_use_certificate(ctx, leaf) != 1) {
        X509_free(leaf);
        BIO_free(bio);
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "invalid %s TLS certificate PEM", role);
        }
        return -1;
    }
    X509_free(leaf);
    ERR_clear_error();
    while ((extra = PEM_read_bio_X509(bio, NULL, openssl_no_pass_cb, NULL)) != NULL) {
        if (SSL_CTX_add_extra_chain_cert(ctx, extra) != 1) {
            X509_free(extra);
            BIO_free(bio);
            if (err_buf != NULL && err_cap > 0u) {
                opslet_snprintf(err_buf, err_cap, "invalid %s TLS certificate chain", role);
            }
            return -1;
        }
    }
    {
        unsigned long err = ERR_peek_last_error();
        if (err != 0ul &&
            !(ERR_GET_LIB(err) == ERR_LIB_PEM && ERR_GET_REASON(err) == PEM_R_NO_START_LINE)) {
            BIO_free(bio);
            if (err_buf != NULL && err_cap > 0u) {
                opslet_snprintf(err_buf, err_cap, "invalid %s TLS certificate chain", role);
            }
            return -1;
        }
    }
    BIO_free(bio);
    ERR_clear_error();
    return 0;
}

static int openssl_validate_key(SSL_CTX *ctx, const char *key_buf, size_t key_len,
                                const char *role, char *err_buf, size_t err_cap) {
    BIO *bio;
    EVP_PKEY *pkey;

    if (key_buf == NULL || key_len == 0u) {
        return 0;
    }
    if (key_len > (size_t) INT_MAX) {
        set_pem_err(err_buf, err_cap, "TLS private key PEM exceeds size limit");
        return -1;
    }
    bio = BIO_new_mem_buf(key_buf, (int) key_len);
    if (bio == NULL) {
        set_pem_err(err_buf, err_cap, "out of memory validating TLS private key");
        return -1;
    }
    ERR_clear_error();
    pkey = PEM_read_bio_PrivateKey(bio, NULL, openssl_no_pass_cb, NULL);
    BIO_free(bio);
    if (pkey == NULL) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "invalid or encrypted %s TLS private key PEM", role);
        }
        return -1;
    }
    if (SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
        unsigned long err = ERR_peek_last_error();
        int reason = ERR_GET_REASON(err);
        EVP_PKEY_free(pkey);
        if (err_buf != NULL && err_cap > 0u) {
            if (reason == X509_R_KEY_VALUES_MISMATCH
#ifdef SSL_R_KEY_VALUES_MISMATCH
                || reason == SSL_R_KEY_VALUES_MISMATCH
#endif
            ) {
                opslet_snprintf(err_buf, err_cap, "%s TLS certificate and private key do not match", role);
            } else {
                opslet_snprintf(err_buf, err_cap, "invalid %s TLS private key PEM", role);
            }
        }
        return -1;
    }
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return 0;
}
#elif OPSLET_TLS_MBEDTLS
#if defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000
static int opslet_mbed_rng(void *ctx, unsigned char *buf, size_t len) {
    (void) ctx;
    return pal_random_bytes(buf, len) == 0 ? 0 : MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
}
#endif
#endif

int opslet_tls_validate_pem_bundle(const char *ca_buf, size_t ca_len,
                                   const char *cert_buf, size_t cert_len,
                                   const char *key_buf, size_t key_len,
                                   bool is_server,
                                   char *err_buf, size_t err_cap) {
    const char *role = is_server ? "server" : "client";

    if ((ca_buf == NULL || ca_len == 0u) &&
        (cert_buf == NULL || cert_len == 0u) &&
        (key_buf == NULL || key_len == 0u)) {
        return 0;
    }

#if OPSLET_TLS_BUILTIN
    {
        const char *pem_err = opslet_tls_validate_builtin_cert_pem(cert_buf, cert_len);
        (void) ca_buf;
        (void) ca_len;
        (void) role;
        if (pem_err == NULL) {
            pem_err = opslet_tls_validate_builtin_key_pem(key_buf, key_len);
        }
        if (pem_err != NULL) {
            set_pem_err(err_buf, err_cap, pem_err);
            return -1;
        }
        return 0;
    }
#elif OPSLET_TLS_OPENSSL
    {
        const SSL_METHOD *meth = is_server ? TLS_server_method() : TLS_client_method();
        SSL_CTX *ctx = (meth != NULL) ? SSL_CTX_new(meth) : NULL;
        int rc = -1;
        if (ctx == NULL) {
            set_pem_err(err_buf, err_cap, "failed to create OpenSSL validation context");
            return -1;
        }
        if (openssl_validate_ca_pem(ctx, ca_buf, ca_len, role, err_buf, err_cap) != 0) {
            goto done;
        }
        if (openssl_validate_cert_chain(ctx, cert_buf, cert_len, role, err_buf, err_cap) != 0) {
            goto done;
        }
        if (openssl_validate_key(ctx, key_buf, key_len, role, err_buf, err_cap) != 0) {
            goto done;
        }
        if (cert_buf != NULL && cert_len > 0u && key_buf != NULL && key_len > 0u) {
            if (SSL_CTX_check_private_key(ctx) != 1) {
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "%s TLS certificate and private key do not match", role);
                }
                goto done;
            }
        }
        rc = 0;
    done:
        ERR_clear_error();
        SSL_CTX_free(ctx);
        return rc;
    }
#elif OPSLET_TLS_MBEDTLS
    {
        mbedtls_x509_crt ca;
        mbedtls_x509_crt cert;
        mbedtls_pk_context pk;
        int rc = -1;

#if defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000 && \
    defined(MBEDTLS_PSA_CRYPTO_C)
        if (psa_crypto_init() != PSA_SUCCESS) {
            set_pem_err(err_buf, err_cap, "failed to initialize PSA crypto for TLS validation");
            return -1;
        }
#endif
        mbedtls_x509_crt_init(&ca);
        mbedtls_x509_crt_init(&cert);
        mbedtls_pk_init(&pk);

        if (ca_buf != NULL && ca_len > 0u) {
            if (mbedtls_x509_crt_parse(&ca, (const unsigned char *) ca_buf, ca_len + 1u) != 0) {
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "invalid %s TLS CA PEM certificate", role);
                }
                goto mbed_done;
            }
        }
        if (cert_buf != NULL && cert_len > 0u) {
            if (mbedtls_x509_crt_parse(&cert, (const unsigned char *) cert_buf, cert_len + 1u) != 0) {
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "invalid %s TLS certificate PEM", role);
                }
                goto mbed_done;
            }
        }
        if (key_buf != NULL && key_len > 0u) {
#if defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000
            if (mbedtls_pk_parse_key(&pk, (const unsigned char *) key_buf, key_len + 1u,
                                     NULL, 0u, opslet_mbed_rng, NULL) != 0) {
#else
            if (mbedtls_pk_parse_key(&pk, (const unsigned char *) key_buf, key_len + 1u,
                                     NULL, 0u) != 0) {
#endif
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "invalid or encrypted %s TLS private key PEM", role);
                }
                goto mbed_done;
            }
        }
        if (cert_buf != NULL && cert_len > 0u && key_buf != NULL && key_len > 0u) {
#if defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000
            if (mbedtls_pk_check_pair(&cert.pk, &pk, opslet_mbed_rng, NULL) != 0) {
#else
            if (mbedtls_pk_check_pair(&cert.pk, &pk) != 0) {
#endif
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "%s TLS certificate and private key do not match", role);
                }
                goto mbed_done;
            }
        }
        rc = 0;
    mbed_done:
        mbedtls_pk_free(&pk);
        mbedtls_x509_crt_free(&cert);
        mbedtls_x509_crt_free(&ca);
        return rc;
    }
#else
    (void) role;
    return 0;
#endif
}

#endif /* !OPSLET_TLS_NONE */
