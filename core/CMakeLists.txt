configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/include/opslet/config_defs.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/include/opslet/config_defs.h"
    @ONLY
)

# Standalone OS CSPRNG & Mongoose custom random hook (leaf target to avoid
# a circular static-library dependency between opslet_core and opslet_deps).
add_library(opslet_random STATIC src/pal_random.c)
target_include_directories(opslet_random PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
if("MG_ENABLE_CUSTOM_RANDOM=1" IN_LIST OPSLET_MONGOOSE_DEFS)
    target_compile_definitions(opslet_random PRIVATE MG_ENABLE_CUSTOM_RANDOM=1)
endif()
target_link_libraries(opslet_random PRIVATE opslet_warnings opslet_size_opts)
if(WIN32)
    target_link_libraries(opslet_random PUBLIC bcrypt)
endif()

# Third-party single-file dependencies compiled separately to isolate warning flags
set(_OPSLET_DEPS_SOURCES
    "${CMAKE_SOURCE_DIR}/third_party/mongoose/mongoose.c"
)
set(_OPSLET_DEPS_INCLUDES
    "${CMAKE_SOURCE_DIR}/third_party/mongoose"
)

add_library(opslet_deps STATIC ${_OPSLET_DEPS_SOURCES})
target_include_directories(opslet_deps PUBLIC ${_OPSLET_DEPS_INCLUDES})
target_compile_definitions(opslet_deps PUBLIC ${OPSLET_MONGOOSE_DEFS})
target_link_libraries(opslet_deps
    PUBLIC opslet_random
    PRIVATE opslet_size_opts
)

set(_OPSLET_IS_BIG_ENDIAN FALSE)
if(CMAKE_C_BYTE_ORDER)
    if(CMAKE_C_BYTE_ORDER STREQUAL "BIG_ENDIAN")
        set(_OPSLET_IS_BIG_ENDIAN TRUE)
    endif()
else()
    include(TestBigEndian)
    test_big_endian(_OPSLET_IS_BIG_ENDIAN)
endif()
if(_OPSLET_IS_BIG_ENDIAN)
    # Prevent Mongoose chacha-portable from misdetecting big-endian hosts via musl's LITTLE_ENDIAN macro.
    target_compile_definitions(opslet_deps PRIVATE TEST_SLOW_PATH=1)
endif()

function(_opslet_assert_static_lib _backend _lib_path _label)
    if(_lib_path)
        string(TOLOWER "${_lib_path}" _lib_lower)
        if(_lib_lower MATCHES "(\\.(so|dylib|dll)(\\.[0-9]+)*$|\\.dll\\.a$)")
            message(FATAL_ERROR
                "Static linking (-static) cannot use shared system ${_backend} library '${_lib_path}'${_label}. "
                "Provide static target archives (.a) in sysroot/prefix, or use OPSLET_TLS_BACKEND=NONE or BUILTIN.")
        endif()
    endif()
endfunction()

function(_opslet_assert_static_target _backend _tgt)
    get_target_property(_tgt_type "${_tgt}" TYPE)
    if(_tgt_type STREQUAL "SHARED_LIBRARY")
        message(FATAL_ERROR
            "Static linking (-static) cannot use shared system ${_backend} target '${_tgt}'. "
            "Provide static target archives (.a) in sysroot/prefix, or use OPSLET_TLS_BACKEND=NONE or BUILTIN.")
    endif()
    foreach(_loc_prop IN ITEMS
            IMPORTED_LOCATION IMPORTED_LOCATION_RELEASE IMPORTED_LOCATION_MINSIZEREL
            IMPORTED_LOCATION_RELWITHDEBINFO IMPORTED_LOCATION_DEBUG IMPORTED_LOCATION_NOCONFIG
            IMPORTED_IMPLIB IMPORTED_IMPLIB_RELEASE IMPORTED_IMPLIB_MINSIZEREL
            IMPORTED_IMPLIB_RELWITHDEBINFO IMPORTED_IMPLIB_DEBUG IMPORTED_IMPLIB_NOCONFIG)
        get_target_property(_tgt_loc "${_tgt}" "${_loc_prop}")
        if(_tgt_loc)
            _opslet_assert_static_lib("${_backend}" "${_tgt_loc}" " (${_tgt})")
        endif()
    endforeach()
endfunction()

if(OPSLET_TLS_MBEDTLS OR OPSLET_TLS_OPENSSL)
    set(_opslet_exe_linker_flags_all
        "${CMAKE_EXE_LINKER_FLAGS} ${CMAKE_EXE_LINKER_FLAGS_INIT} ${CMAKE_EXE_LINKER_FLAGS_RELEASE} ${CMAKE_EXE_LINKER_FLAGS_MINSIZEREL} ${CMAKE_EXE_LINKER_FLAGS_RELWITHDEBINFO} ${CMAKE_EXE_LINKER_FLAGS_DEBUG}")
    if(CMAKE_BUILD_TYPE)
        string(TOUPPER "${CMAKE_BUILD_TYPE}" _opslet_bt_upper)
        if(DEFINED "CMAKE_EXE_LINKER_FLAGS_${_opslet_bt_upper}")
            set(_opslet_exe_linker_flags_all
                "${_opslet_exe_linker_flags_all} ${CMAKE_EXE_LINKER_FLAGS_${_opslet_bt_upper}}")
        endif()
    endif()
    set(_opslet_static_link FALSE)
    if(_opslet_exe_linker_flags_all MATCHES "(^|[ \t])(-static|-static-pie)([ \t]|$)")
        set(_opslet_static_link TRUE)
    endif()
endif()

if(OPSLET_TLS_MBEDTLS)
    set(_opslet_mbedtls_via "")
    set(_opslet_mbedtls_probe_includes "")
    set(_opslet_mbedtls_probe_libs "")
    set(_opslet_mbedtls_inc_dir "")

    find_package(MbedTLS CONFIG QUIET)
    if(MbedTLS_FOUND AND TARGET MbedTLS::mbedtls AND TARGET MbedTLS::mbedx509 AND TARGET MbedTLS::mbedcrypto)
        if(_opslet_static_link)
            foreach(_tgt IN ITEMS MbedTLS::mbedtls MbedTLS::mbedx509 MbedTLS::mbedcrypto)
                _opslet_assert_static_target("Mbed TLS" "${_tgt}")
            endforeach()
        endif()

        target_link_libraries(opslet_deps PUBLIC MbedTLS::mbedtls MbedTLS::mbedx509 MbedTLS::mbedcrypto)
        set(_opslet_mbedtls_via "CMake package")
        set(_opslet_mbedtls_probe_libs MbedTLS::mbedtls MbedTLS::mbedx509 MbedTLS::mbedcrypto)
        get_target_property(_opslet_mbedtls_inc_dir MbedTLS::mbedtls INTERFACE_INCLUDE_DIRECTORIES)
    else()
        if(_opslet_static_link)
            set(_opslet_saved_suffixes "${CMAKE_FIND_LIBRARY_SUFFIXES}")
            set(CMAKE_FIND_LIBRARY_SUFFIXES "${CMAKE_STATIC_LIBRARY_SUFFIX}")
        endif()

        find_path(MBEDTLS_INCLUDE_DIR NAMES mbedtls/ssl.h)
        find_library(MBEDTLS_LIB NAMES mbedtls)
        find_library(MBEDX509_LIB NAMES mbedx509)
        find_library(MBEDCRYPTO_LIB NAMES mbedcrypto)

        if(_opslet_static_link)
            set(CMAKE_FIND_LIBRARY_SUFFIXES "${_opslet_saved_suffixes}")
        endif()

        if(NOT MBEDTLS_INCLUDE_DIR OR NOT MBEDTLS_LIB OR NOT MBEDX509_LIB OR NOT MBEDCRYPTO_LIB)
            message(FATAL_ERROR
                "OPSLET_TLS_BACKEND=MBEDTLS requires system Mbed TLS headers (mbedtls/ssl.h) and libraries (mbedtls, mbedx509, mbedcrypto). "
                "Install Mbed TLS development files (e.g. libmbedtls-dev / mbedtls-dev), set CMAKE_PREFIX_PATH or MbedTLS_DIR, "
                "or choose OPSLET_TLS_BACKEND=OPENSSL, BUILTIN, or NONE.")
        endif()

        if(_opslet_static_link)
            foreach(_lib IN ITEMS "${MBEDTLS_LIB}" "${MBEDX509_LIB}" "${MBEDCRYPTO_LIB}")
                _opslet_assert_static_lib("Mbed TLS" "${_lib}" "")
            endforeach()
        endif()

        target_include_directories(opslet_deps PUBLIC "${MBEDTLS_INCLUDE_DIR}")
        target_link_libraries(opslet_deps PUBLIC "${MBEDTLS_LIB}" "${MBEDX509_LIB}" "${MBEDCRYPTO_LIB}")
        set(_opslet_mbedtls_via "${MBEDTLS_INCLUDE_DIR}")
        set(_opslet_mbedtls_probe_includes "${MBEDTLS_INCLUDE_DIR}")
        set(_opslet_mbedtls_probe_libs "${MBEDTLS_LIB}" "${MBEDX509_LIB}" "${MBEDCRYPTO_LIB}")
        set(_opslet_mbedtls_inc_dir "${MBEDTLS_INCLUDE_DIR}")
    endif()

    if(WIN32)
        target_link_libraries(opslet_deps PUBLIC advapi32)
        list(APPEND _opslet_mbedtls_probe_libs ws2_32 advapi32 bcrypt)
    endif()

    include(CheckCSourceCompiles)
    set(_opslet_saved_req_includes "${CMAKE_REQUIRED_INCLUDES}")
    set(_opslet_saved_req_libs "${CMAKE_REQUIRED_LIBRARIES}")
    set(_opslet_saved_req_flags "${CMAKE_REQUIRED_FLAGS}")
    set(CMAKE_REQUIRED_INCLUDES "${_opslet_mbedtls_probe_includes}")
    set(CMAKE_REQUIRED_LIBRARIES "${_opslet_mbedtls_probe_libs}")
    set(CMAKE_REQUIRED_FLAGS "")

    unset(OPSLET_SYSTEM_MBEDTLS_COMPATIBLE CACHE)
    check_c_source_compiles("
        #include <mbedtls/version.h>
        #include <mbedtls/ssl.h>
        #include <mbedtls/x509_crt.h>
        #include <mbedtls/pk.h>
        #include <mbedtls/net_sockets.h>
        #include <mbedtls/debug.h>
        #include <mbedtls/ssl_ticket.h>
        #if !defined(MBEDTLS_VERSION_NUMBER) || MBEDTLS_VERSION_NUMBER < 0x021C0000
        #error \"Mbed TLS >= 2.28.0 is required\"
        #endif
        #if !defined(MBEDTLS_SSL_CLI_C) || !defined(MBEDTLS_SSL_SRV_C)
        #error \"Mbed TLS requires MBEDTLS_SSL_CLI_C and MBEDTLS_SSL_SRV_C\"
        #endif
        #if !defined(MBEDTLS_X509_CRT_PARSE_C) || !defined(MBEDTLS_PEM_PARSE_C) || !defined(MBEDTLS_PK_PARSE_C)
        #error \"Mbed TLS requires X.509, PEM, and PK parsing support\"
        #endif
        #if !defined(MBEDTLS_SSL_SERVER_NAME_INDICATION)
        #error \"Mbed TLS requires MBEDTLS_SSL_SERVER_NAME_INDICATION\"
        #endif
        #if !defined(MBEDTLS_SSL_PROTO_TLS1_2) && !defined(MBEDTLS_SSL_PROTO_TLS1_3)
        #error \"Mbed TLS requires TLS 1.2 or TLS 1.3 support\"
        #endif
        #if MBEDTLS_VERSION_NUMBER >= 0x03000000 && defined(MBEDTLS_PSA_CRYPTO_C)
        #include <psa/crypto.h>
        #endif
        int main(void) {
            mbedtls_ssl_context ssl;
            mbedtls_ssl_init(&ssl);
            mbedtls_ssl_free(&ssl);
        #if MBEDTLS_VERSION_NUMBER >= 0x03000000 && defined(MBEDTLS_PSA_CRYPTO_C)
            (void) psa_crypto_init();
        #endif
            return 0;
        }
    " OPSLET_SYSTEM_MBEDTLS_COMPATIBLE)

    set(CMAKE_REQUIRED_INCLUDES "${_opslet_saved_req_includes}")
    set(CMAKE_REQUIRED_LIBRARIES "${_opslet_saved_req_libs}")
    set(CMAKE_REQUIRED_FLAGS "${_opslet_saved_req_flags}")

    if(NOT OPSLET_SYSTEM_MBEDTLS_COMPATIBLE)
        unset(OPSLET_SYSTEM_MBEDTLS_COMPATIBLE CACHE)
        message(FATAL_ERROR
            "System Mbed TLS (${_opslet_mbedtls_via}) failed version/feature compatibility probe. "
            "Requires Mbed TLS >= 2.28 with SSL client/server, X.509/PEM/PK parsing, SNI, and TLS 1.2/1.3 enabled.")
    endif()

    set(_opslet_mbedtls_ver "unknown")
    if(MbedTLS_VERSION)
        set(_opslet_mbedtls_ver "${MbedTLS_VERSION}")
    elseif(_opslet_mbedtls_inc_dir)
        foreach(_dir IN LISTS _opslet_mbedtls_inc_dir)
            if(EXISTS "${_dir}/mbedtls/version.h")
                file(STRINGS "${_dir}/mbedtls/version.h" _ver_line REGEX "^[ \t]*#define[ \t]+MBEDTLS_VERSION_STRING[ \t]+\"[^\"]+\"")
                if(_ver_line MATCHES "\"([^\"]+)\"")
                    set(_opslet_mbedtls_ver "${CMAKE_MATCH_1}")
                endif()
                break()
            endif()
        endforeach()
    endif()
    message(STATUS "  Mbed TLS       : SYSTEM (${_opslet_mbedtls_via}, version=${_opslet_mbedtls_ver})")
elseif(OPSLET_TLS_OPENSSL)
    if(_opslet_static_link)
        set(OPENSSL_USE_STATIC_LIBS TRUE)
    endif()

    find_package(OpenSSL QUIET)
    if(NOT OpenSSL_FOUND OR NOT TARGET OpenSSL::SSL OR NOT TARGET OpenSSL::Crypto)
        message(FATAL_ERROR
            "OPSLET_TLS_BACKEND=OPENSSL requires system OpenSSL headers and libraries (libssl, libcrypto). "
            "Install OpenSSL development files (e.g. libssl-dev / openssl-dev / openssl-devel), "
            "set OPENSSL_ROOT_DIR or CMAKE_PREFIX_PATH, or choose OPSLET_TLS_BACKEND=MBEDTLS, BUILTIN, or NONE.")
    endif()

    if(_opslet_static_link)
        foreach(_tgt IN ITEMS OpenSSL::SSL OpenSSL::Crypto)
            _opslet_assert_static_target("OpenSSL" "${_tgt}")
        endforeach()
        _opslet_assert_static_lib("OpenSSL" "${OPENSSL_SSL_LIBRARY}" " (OPENSSL_SSL_LIBRARY)")
        _opslet_assert_static_lib("OpenSSL" "${OPENSSL_CRYPTO_LIBRARY}" " (OPENSSL_CRYPTO_LIBRARY)")
    endif()

    target_link_libraries(opslet_deps PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    set(_opslet_openssl_probe_libs OpenSSL::SSL OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(opslet_deps PUBLIC ws2_32 crypt32)
        list(APPEND _opslet_openssl_probe_libs ws2_32 crypt32)
    endif()

    include(CheckCSourceCompiles)
    set(_opslet_saved_req_includes "${CMAKE_REQUIRED_INCLUDES}")
    set(_opslet_saved_req_libs "${CMAKE_REQUIRED_LIBRARIES}")
    set(_opslet_saved_req_flags "${CMAKE_REQUIRED_FLAGS}")
    set(CMAKE_REQUIRED_INCLUDES "")
    set(CMAKE_REQUIRED_LIBRARIES "${_opslet_openssl_probe_libs}")
    set(CMAKE_REQUIRED_FLAGS "")

    unset(OPSLET_SYSTEM_OPENSSL_COMPATIBLE CACHE)
    check_c_source_compiles("
        #include <openssl/opensslv.h>
        #include <openssl/ssl.h>
        #include <openssl/err.h>
        #include <openssl/x509v3.h>
        #if !defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER < 0x10101000L
        #error \"OpenSSL >= 1.1.1 is required\"
        #endif
        int main(void) {
            const SSL_METHOD *cm = TLS_client_method();
            const SSL_METHOD *sm = TLS_server_method();
            SSL_CTX *ctx = cm ? SSL_CTX_new(cm) : NULL;
            SSL *ssl = ctx ? SSL_new(ctx) : NULL;
            if (ssl != NULL) {
                (void) SSL_set1_host(ssl, \"localhost\");
                (void) X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), \"127.0.0.1\");
                (void) SSL_set_tlsext_host_name(ssl, \"localhost\");
                SSL_free(ssl);
            }
            if (ctx != NULL) SSL_CTX_free(ctx);
            (void) sm;
            return 0;
        }
    " OPSLET_SYSTEM_OPENSSL_COMPATIBLE)

    set(CMAKE_REQUIRED_INCLUDES "${_opslet_saved_req_includes}")
    set(CMAKE_REQUIRED_LIBRARIES "${_opslet_saved_req_libs}")
    set(CMAKE_REQUIRED_FLAGS "${_opslet_saved_req_flags}")

    if(NOT OPSLET_SYSTEM_OPENSSL_COMPATIBLE)
        unset(OPSLET_SYSTEM_OPENSSL_COMPATIBLE CACHE)
        message(FATAL_ERROR
            "System OpenSSL (${OPENSSL_INCLUDE_DIR}) failed version/feature compatibility probe. "
            "Requires OpenSSL >= 1.1.1 with TLS client/server, X.509/PEM parsing, hostname/IP verification, and SNI support.")
    endif()

    set(_opslet_openssl_ver "unknown")
    if(OPENSSL_VERSION)
        set(_opslet_openssl_ver "${OPENSSL_VERSION}")
    endif()
    message(STATUS "  OpenSSL        : SYSTEM (${OPENSSL_INCLUDE_DIR}, version=${_opslet_openssl_ver})")
endif()

if(WIN32)
    target_link_libraries(opslet_deps PUBLIC ws2_32 bcrypt)
endif()

# Core shared static library (opslet_core)
set(_OPSLET_CORE_SOURCES
    src/chacha20_poly1305.c
    src/conf.c
    src/dns.c
    src/fmt.c
    src/hash.c
    src/http_chunk.c
    src/log.c
    src/mqtt_ws.c
    src/protocol.c
    src/sec.c
    src/utf8_win.c
    src/util.c
    src/ws_io.c
)

if(NOT OPSLET_TLS_NONE)
    list(APPEND _OPSLET_CORE_SOURCES src/tls_pem.c)
endif()

if(WIN32)
    list(APPEND _OPSLET_CORE_SOURCES src/pal_win32.c)
else()
    list(APPEND _OPSLET_CORE_SOURCES src/pal_posix.c)
endif()

add_library(opslet_core STATIC ${_OPSLET_CORE_SOURCES})
target_include_directories(opslet_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_BINARY_DIR}/include"
)
target_link_libraries(opslet_core
    PUBLIC opslet_deps opslet_random
    PRIVATE opslet_warnings opslet_size_opts
)

if(NOT WIN32)
    find_package(Threads REQUIRED)
    target_link_libraries(opslet_core PUBLIC Threads::Threads)
endif()
