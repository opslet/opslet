# Build options & feature pruning switches for opslet

option(OPSLET_BUILD_AGENT        "Build opslet agent executable"                                  ON)
option(OPSLET_BUILD_CLI          "Build opsctl CLI executable"                                    ON)
set(OPSLET_AGENT_NAME "opslet" CACHE STRING "Output binary name for agent")
set(OPSLET_CLI_NAME   "opsctl" CACHE STRING "Output binary name for CLI")

# Transport adapters (compile-time pruning)
option(OPSLET_ENABLE_HTTP_SERVER "Enable forward HTTP server transport"                           ON)
option(OPSLET_ENABLE_WS_SERVER   "Enable forward WebSocket server transport"                      ON)
option(OPSLET_ENABLE_HTTP_CLIENT "Enable reverse console HTTP client transport"                   ON)
option(OPSLET_ENABLE_WS_CLIENT   "Enable reverse console WebSocket client transport"              ON)
option(OPSLET_ENABLE_MQTT        "Enable MQTT client transport"                                   ON)
option(OPSLET_ENABLE_CORS        "Enable CORS preflight and headers for forward HTTP server"      ON)

# Core agent capabilities
option(OPSLET_ENABLE_EXEC        "Enable remote command/script execution capability"              ON)
option(OPSLET_ENABLE_FILE_XFER   "Enable streaming file upload/download capability"               ON)

# Security & size options
set(OPSLET_TLS_BACKEND "NONE" CACHE STRING "TLS backend: NONE, BUILTIN, MBEDTLS, or OPENSSL")
set_property(CACHE OPSLET_TLS_BACKEND PROPERTY STRINGS "NONE" "BUILTIN" "MBEDTLS" "OPENSSL")
option(OPSLET_ENABLE_MTLS        "Enable mutual TLS (requires OPSLET_TLS_BACKEND=MBEDTLS or OPENSSL)" OFF)
option(OPSLET_OPTIMIZE_SIZE      "Enable binary size optimizations (-Os/LTO/gc-sections/strip)"       ON)
option(OPSLET_HARDENING          "Enable compiler/linker security hardening flags"                    ON)

# Logging (compile-time pruning)
set(OPSLET_LOG_MAX_LEVEL "DEBUG" CACHE STRING "Highest runtime log level compiled in: OFF, ERROR, WARN, INFO, or DEBUG")
set_property(CACHE OPSLET_LOG_MAX_LEVEL PROPERTY STRINGS "OFF" "ERROR" "WARN" "INFO" "DEBUG")

# --- Configuration validation ---

string(TOUPPER "${OPSLET_TLS_BACKEND}" OPSLET_TLS_BACKEND_UPPER)
string(TOUPPER "${OPSLET_LOG_MAX_LEVEL}" OPSLET_LOG_MAX_LEVEL_UPPER)

if(OPSLET_LOG_MAX_LEVEL_UPPER STREQUAL "OFF")
    set(OPSLET_LOG_MAX_LEVEL_NUM 0)
elseif(OPSLET_LOG_MAX_LEVEL_UPPER STREQUAL "ERROR")
    set(OPSLET_LOG_MAX_LEVEL_NUM 1)
elseif(OPSLET_LOG_MAX_LEVEL_UPPER STREQUAL "WARN")
    set(OPSLET_LOG_MAX_LEVEL_NUM 2)
elseif(OPSLET_LOG_MAX_LEVEL_UPPER STREQUAL "INFO")
    set(OPSLET_LOG_MAX_LEVEL_NUM 3)
elseif(OPSLET_LOG_MAX_LEVEL_UPPER STREQUAL "DEBUG")
    set(OPSLET_LOG_MAX_LEVEL_NUM 4)
else()
    message(FATAL_ERROR
        "Invalid OPSLET_LOG_MAX_LEVEL='${OPSLET_LOG_MAX_LEVEL}'. Expected one of: OFF, ERROR, WARN, INFO, DEBUG.")
endif()

set(OPSLET_TLS_NONE    0)
set(OPSLET_TLS_BUILTIN 0)
set(OPSLET_TLS_MBEDTLS 0)
set(OPSLET_TLS_OPENSSL 0)

if(OPSLET_TLS_BACKEND_UPPER STREQUAL "NONE")
    set(OPSLET_TLS_NONE 1)
    set(OPSLET_MG_TLS_MACRO "MG_TLS_NONE")
elseif(OPSLET_TLS_BACKEND_UPPER STREQUAL "BUILTIN")
    set(OPSLET_TLS_BUILTIN 1)
    set(OPSLET_MG_TLS_MACRO "MG_TLS_BUILTIN")
    message(WARNING
        "OPSLET_TLS_BACKEND=BUILTIN provides lightweight TLS 1.3 encryption only: "
        "it does NOT verify CA certificate chains (client connections skip certificate verification by default and ignore --tls-client-ca / --tls-ca with a WARN log; --tls-server-ca is rejected) "
        "and supports EC (secp256r1) or RSA (up to 4096-bit) keys in SEC1/PKCS#1/PKCS#8 PEM format (secp256r1 EC recommended on constrained devices). "
        "Use OPSLET_TLS_BACKEND=MBEDTLS or OPENSSL for production certificate verification.")
elseif(OPSLET_TLS_BACKEND_UPPER STREQUAL "MBEDTLS")
    set(OPSLET_TLS_MBEDTLS 1)
    # mongoose 7.24 uses MG_TLS_MBED (value 1) for mbedTLS
    set(OPSLET_MG_TLS_MACRO "MG_TLS_MBED")
elseif(OPSLET_TLS_BACKEND_UPPER STREQUAL "OPENSSL")
    set(OPSLET_TLS_OPENSSL 1)
    # mongoose 7.24 uses MG_TLS_OPENSSL (value 2) for OpenSSL
    set(OPSLET_MG_TLS_MACRO "MG_TLS_OPENSSL")
else()
    message(FATAL_ERROR
        "Invalid OPSLET_TLS_BACKEND='${OPSLET_TLS_BACKEND}'. Expected one of: NONE, BUILTIN, MBEDTLS, OPENSSL.")
endif()

if(OPSLET_ENABLE_MTLS AND NOT OPSLET_TLS_MBEDTLS AND NOT OPSLET_TLS_OPENSSL)
    message(FATAL_ERROR
        "OPSLET_ENABLE_MTLS=ON requires OPSLET_TLS_BACKEND=MBEDTLS or OPENSSL (current: ${OPSLET_TLS_BACKEND_UPPER}).")
endif()

if(NOT OPSLET_ENABLE_HTTP_SERVER AND OPSLET_ENABLE_CORS)
    set(OPSLET_ENABLE_CORS OFF)
endif()

if(OPSLET_BUILD_AGENT)
    if(NOT OPSLET_ENABLE_HTTP_SERVER
       AND NOT OPSLET_ENABLE_WS_SERVER
       AND NOT OPSLET_ENABLE_HTTP_CLIENT
       AND NOT OPSLET_ENABLE_WS_CLIENT
       AND NOT OPSLET_ENABLE_MQTT)
        message(FATAL_ERROR "At least one transport adapter must be enabled")
    endif()
    if(NOT OPSLET_ENABLE_EXEC AND NOT OPSLET_ENABLE_FILE_XFER)
        message(FATAL_ERROR "At least one capability (OPSLET_ENABLE_EXEC or OPSLET_ENABLE_FILE_XFER) must be enabled")
    endif()
endif()

# --- Mongoose compile-time pruning definitions ---
# Note: directory listing is disabled by default in mongoose 7.24
# (MG_ENABLE_DIRLIST was removed), and unused MQTT symbols are stripped
# via -ffunction-sections / --gc-sections.
set(OPSLET_MONGOOSE_DEFS
    MG_TLS=${OPSLET_MG_TLS_MACRO}
    MG_ENABLE_SSI=0
    MG_ENABLE_LOG=0
    MG_ENABLE_CUSTOM_RANDOM=1
    MG_IO_SIZE=8192
)

message(STATUS "opslet configuration:")
message(STATUS "  Build type     : ${CMAKE_BUILD_TYPE}")
message(STATUS "  Build targets  : AGENT=${OPSLET_BUILD_AGENT} (${OPSLET_AGENT_NAME}), CLI=${OPSLET_BUILD_CLI} (${OPSLET_CLI_NAME})")
message(STATUS "  Transports     : HTTP_SRV=${OPSLET_ENABLE_HTTP_SERVER} WS_SRV=${OPSLET_ENABLE_WS_SERVER} HTTP_CLI=${OPSLET_ENABLE_HTTP_CLIENT} WS_CLI=${OPSLET_ENABLE_WS_CLIENT} MQTT=${OPSLET_ENABLE_MQTT} CORS=${OPSLET_ENABLE_CORS}")
message(STATUS "  Capabilities   : EXEC=${OPSLET_ENABLE_EXEC} FILE_XFER=${OPSLET_ENABLE_FILE_XFER}")
message(STATUS "  Security       : TLS=${OPSLET_TLS_BACKEND_UPPER} (${OPSLET_MG_TLS_MACRO}) MTLS=${OPSLET_ENABLE_MTLS}")
message(STATUS "  Size optimize  : ${OPSLET_OPTIMIZE_SIZE}")
message(STATUS "  Log max level  : ${OPSLET_LOG_MAX_LEVEL_UPPER} (${OPSLET_LOG_MAX_LEVEL_NUM})")
