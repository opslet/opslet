/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

/* Minimal incremental Mbed TLS 3.x user configuration for opslet / opsctl.
 *
 * Passed via -DMBEDTLS_USER_CONFIG_FILE=... when building static Mbed TLS 3.6.3.
 * Uses #undef on top of the default mbedtls_config.h so minor upgrades remain
 * maintainable.
 *
 * Preserved capabilities:
 *   - Roles & parsing : SSL_CLI_C, SSL_SRV_C, X509_CRT_PARSE_C, PEM_PARSE_C, PK_PARSE_C
 *   - Protocols       : TLS 1.2 (interoperability fallback),
 *                       TLS 1.3 (with PSA crypto & ephemeral mode), SNI
 *   - Ciphers / hashes: AES (GCM & CBC), CHACHA20-POLY1305, SHA-256, SHA-384/512
 *   - Certs / KEX     : ECDHE-RSA, ECDHE-ECDSA, RSA (PKCS#1 v1.5 + v2.1/PSS),
 *                       ECDSA/ECDH on secp256r1, secp384r1, curve25519
 */

#ifndef OPSLET_MBEDTLS_MINIMAL_CONFIG_H
#define OPSLET_MBEDTLS_MINIMAL_CONFIG_H

/* Debug, human-readable error/OID info strings, version strings, and self-tests */
#undef MBEDTLS_DEBUG_C
#undef MBEDTLS_ERROR_C
#define MBEDTLS_ERROR_STRERROR_DUMMY
#undef MBEDTLS_SELF_TEST
#undef MBEDTLS_SSL_DEBUG_ALL
#undef MBEDTLS_VERSION_FEATURES
#undef MBEDTLS_VERSION_C
#undef MBEDTLS_X509_REMOVE_INFO
#define MBEDTLS_X509_REMOVE_INFO

/* Legacy / unused symmetric ciphers, block modes, paddings, hashes, and MACs */
#undef MBEDTLS_CAMELLIA_C
#undef MBEDTLS_ARIA_C
#undef MBEDTLS_DES_C
#undef MBEDTLS_RIPEMD160_C
#undef MBEDTLS_CCM_C
#undef MBEDTLS_NIST_KW_C
#undef MBEDTLS_SHA1_C
#undef MBEDTLS_SHA224_C
#undef MBEDTLS_SHA3_C
#undef MBEDTLS_MD5_C
#undef MBEDTLS_CMAC_C
#undef MBEDTLS_LMS_C
#undef MBEDTLS_PADLOCK_C

#undef MBEDTLS_CIPHER_MODE_CFB
#undef MBEDTLS_CIPHER_MODE_CTR
#undef MBEDTLS_CIPHER_MODE_OFB
#undef MBEDTLS_CIPHER_MODE_XTS
#undef MBEDTLS_CIPHER_PADDING_PKCS7
#undef MBEDTLS_CIPHER_PADDING_ONE_AND_ZEROS
#undef MBEDTLS_CIPHER_PADDING_ZEROS_AND_LEN
#undef MBEDTLS_CIPHER_PADDING_ZEROS

/* Unused key exchanges and protocol extensions */
#undef MBEDTLS_KEY_EXCHANGE_RSA_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_ECDH_ECDSA_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_ECDH_RSA_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_DHE_RSA_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_DHE_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_ECDHE_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_RSA_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_ECJPAKE_ENABLED
#undef MBEDTLS_DHM_C
#undef MBEDTLS_ECJPAKE_C

#undef MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_ENABLED
#undef MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL_ENABLED

#undef MBEDTLS_SSL_PROTO_DTLS
#undef MBEDTLS_SSL_DTLS_ANTI_REPLAY
#undef MBEDTLS_SSL_DTLS_HELLO_VERIFY
#undef MBEDTLS_SSL_DTLS_CLIENT_PORT_REUSE
#undef MBEDTLS_SSL_DTLS_SRTP
#undef MBEDTLS_SSL_DTLS_CONNECTION_ID

#undef MBEDTLS_SSL_RENEGOTIATION
#undef MBEDTLS_SSL_SESSION_TICKETS
#undef MBEDTLS_SSL_TICKET_C
#undef MBEDTLS_SSL_ALPN
#undef MBEDTLS_SSL_COOKIE_C
#undef MBEDTLS_SSL_CACHE_C
#undef MBEDTLS_SSL_CONTEXT_SERIALIZATION
#undef MBEDTLS_SSL_MAX_FRAGMENT_LENGTH

/* Unused OS wrappers (Mongoose provides its own BIO; opslet reads PEMs via PAL) */
#undef MBEDTLS_NET_C
#undef MBEDTLS_TIMING_C
#undef MBEDTLS_FS_IO
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C

/* Certificate / CSR / CRL / key generation, writing, and password-encrypted keys */
#undef MBEDTLS_X509_CREATE_C
#undef MBEDTLS_X509_CRT_WRITE_C
#undef MBEDTLS_X509_CSR_PARSE_C
#undef MBEDTLS_X509_CSR_WRITE_C
#undef MBEDTLS_X509_CRL_PARSE_C
#undef MBEDTLS_PKCS5_C
#undef MBEDTLS_PKCS7_C
#undef MBEDTLS_PKCS12_C
#undef MBEDTLS_PK_WRITE_C
#undef MBEDTLS_PEM_WRITE_C
#undef MBEDTLS_GENPRIME
#undef MBEDTLS_PK_RSA_ALT_SUPPORT

/* Uncommon elliptic curves (keep SECP256R1, SECP384R1, CURVE25519) */
#undef MBEDTLS_ECP_DP_SECP192R1_ENABLED
#undef MBEDTLS_ECP_DP_SECP224R1_ENABLED
#undef MBEDTLS_ECP_DP_SECP521R1_ENABLED
#undef MBEDTLS_ECP_DP_SECP192K1_ENABLED
#undef MBEDTLS_ECP_DP_SECP224K1_ENABLED
#undef MBEDTLS_ECP_DP_SECP256K1_ENABLED
#undef MBEDTLS_ECP_DP_BP256R1_ENABLED
#undef MBEDTLS_ECP_DP_BP384R1_ENABLED
#undef MBEDTLS_ECP_DP_BP512R1_ENABLED
#undef MBEDTLS_ECP_DP_CURVE448_ENABLED

/* Size-priority crypto tuning (preserve MBEDTLS_ECP_NIST_OPTIM for ECC speed) */
#undef MBEDTLS_SHA256_SMALLER
#define MBEDTLS_SHA256_SMALLER
#undef MBEDTLS_SHA512_SMALLER
#define MBEDTLS_SHA512_SMALLER
#undef MBEDTLS_AES_FEWER_TABLES
#define MBEDTLS_AES_FEWER_TABLES
#undef MBEDTLS_ECP_FIXED_POINT_OPTIM
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 0
#undef MBEDTLS_ECP_WINDOW_SIZE
#define MBEDTLS_ECP_WINDOW_SIZE 2
#undef MBEDTLS_MPI_WINDOW_SIZE
#define MBEDTLS_MPI_WINDOW_SIZE 1

/* TLS 1.3 interoperability: disable outgoing RFC 8446 section 5.2 record
 * zero-padding. Mongoose built-in TLS 1.3 reads the last inner plaintext byte
 * as content_type without stripping trailing 0x00 padding bytes; setting
 * granularity to 1 omits outgoing padding while incoming padded records are
 * still accepted. */
#undef MBEDTLS_SSL_CID_TLS1_3_PADDING_GRANULARITY
#define MBEDTLS_SSL_CID_TLS1_3_PADDING_GRANULARITY 1

#endif /* OPSLET_MBEDTLS_MINIMAL_CONFIG_H */
