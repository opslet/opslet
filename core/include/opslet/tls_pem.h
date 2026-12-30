/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_TLS_PEM_H
#define OPSLET_TLS_PEM_H

#include "opslet/config_defs.h"

#include <stdbool.h>
#include <stddef.h>

struct mg_connection;

#ifdef __cplusplus
extern "C" {
#endif

#if !OPSLET_TLS_NONE
/* Load a PEM file into a NUL-terminated heap buffer (max 2 MiB).
 * Returns 0 on success (or empty/NULL path), -2 on invalid file size, -1 on I/O or OOM error. */
int opslet_tls_load_pem_file(const char *path, char **out_buf, size_t *out_len,
                             char *err_buf, size_t err_cap);

typedef struct {
    const char *ca_buf;
    size_t      ca_len;
    const char *cert_buf;
    size_t      cert_len;
    const char *key_buf;
    size_t      key_len;
    bool        is_server;
    bool        insecure;
} opslet_tls_conn_cfg_t;

/* Initialize Mongoose TLS on connection c using pre-loaded PEM buffers.
 * For client connections, extracts SNI from url (stripping IPv6 brackets) and
 * requires CA unless insecure is true (under OPSLET_TLS_BUILTIN, always enables
 * skip_verification). For server connections, requires cert+key and applies CA
 * only when OPSLET_ENABLE_MTLS is enabled.
 * If sni_out != NULL && sni_cap > 0, receives the NUL-terminated SNI (or empty).
 * Returns 0 on success, -1 on error. */
int opslet_tls_init_conn(struct mg_connection *c, const char *url,
                         const opslet_tls_conn_cfg_t *cfg,
                         char *sni_out, size_t sni_cap);

/* Dry-run validate pre-loaded TLS PEM buffers for the compiled TLS backend
 * (BUILTIN, MBEDTLS, or OPENSSL), including cert/key parsing and pair matching.
 * Non-empty PEM buffers must be NUL-terminated at buf[len] (as returned by
 * opslet_tls_load_pem_file()).
 * Returns 0 on success, -1 on error (populating err_buf when provided). */
int opslet_tls_validate_pem_bundle(const char *ca_buf, size_t ca_len,
                                   const char *cert_buf, size_t cert_len,
                                   const char *key_buf, size_t key_len,
                                   bool is_server,
                                   char *err_buf, size_t err_cap);

#if OPSLET_TLS_BUILTIN
/* Validate PEM blocks for Mongoose BUILTIN TLS 1.3 (PEM certificate chains and
 * SEC1/PKCS#8 secp256r1 EC or PKCS#1/PKCS#8 RSA private keys).
 * Returns NULL when valid (or empty/NULL), or a static human-readable error message. */
const char *opslet_tls_validate_builtin_cert_pem(const char *buf, size_t len);
const char *opslet_tls_validate_builtin_key_pem(const char *buf, size_t len);
#endif
#endif

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_TLS_PEM_H */
