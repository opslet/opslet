cmake_minimum_required(VERSION 3.16)

project(opslet
    VERSION 0.5.0
    LANGUAGES C
)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "MinSizeRel" CACHE STRING "Build type (Debug, Release, MinSizeRel, RelWithDebInfo)" FORCE)
endif()

include(cmake/options.cmake)
include(cmake/compiler_flags.cmake)

add_subdirectory(core)

if(OPSLET_BUILD_AGENT)
    add_subdirectory(agent)
endif()

if(OPSLET_BUILD_CLI)
    add_subdirectory(cli)
endif()

option(OPSLET_BUILD_TESTS "Build C unit tests" OFF)
if(OPSLET_BUILD_TESTS)
    enable_testing()
    add_executable(opslet_test_sec tests/test_sec.c)
    target_link_libraries(opslet_test_sec PRIVATE opslet_core opslet_warnings opslet_size_opts)
    add_test(NAME opslet_test_sec COMMAND opslet_test_sec)

    add_executable(opslet_test_log tests/test_log.c)
    target_link_libraries(opslet_test_log PRIVATE opslet_core opslet_warnings opslet_size_opts)
    add_test(NAME opslet_test_log COMMAND opslet_test_log)

    add_executable(opslet_test_utf8_win tests/test_utf8_win.c)
    target_link_libraries(opslet_test_utf8_win PRIVATE opslet_core opslet_warnings opslet_size_opts)
    add_test(NAME opslet_test_utf8_win COMMAND opslet_test_utf8_win)

    add_executable(opslet_test_conf tests/test_conf.c)
    target_link_libraries(opslet_test_conf PRIVATE opslet_core opslet_warnings opslet_size_opts)
    add_test(NAME opslet_test_conf COMMAND opslet_test_conf)

    add_executable(opslet_test_pal_restart tests/test_pal_restart.c)
    target_link_libraries(opslet_test_pal_restart PRIVATE opslet_core opslet_warnings opslet_size_opts)
    add_test(NAME opslet_test_pal_restart COMMAND opslet_test_pal_restart)

    add_executable(opslet_test_protocol tests/test_protocol.c)
    target_link_libraries(opslet_test_protocol PRIVATE opslet_core opslet_warnings opslet_size_opts)
    add_test(NAME opslet_test_protocol COMMAND opslet_test_protocol)

    add_executable(opslet_test_http_chunk tests/test_http_chunk.c)
    target_link_libraries(opslet_test_http_chunk PRIVATE opslet_core opslet_warnings opslet_size_opts)
    add_test(NAME opslet_test_http_chunk COMMAND opslet_test_http_chunk)

    if(OPSLET_BUILD_CLI)
        add_executable(opslet_test_cli_session tests/test_cli_session.c)
        target_link_libraries(opslet_test_cli_session PRIVATE opslet_cli_lib opslet_warnings opslet_size_opts)
        add_test(NAME opslet_test_cli_session COMMAND opslet_test_cli_session)
    endif()

    if(OPSLET_BUILD_AGENT AND (OPSLET_ENABLE_HTTP_SERVER OR OPSLET_ENABLE_WS_SERVER))
        add_executable(opslet_test_http_ingress
            tests/test_http_ingress.c
            agent/src/transport/http_ingress.c
            agent/src/transport/http_headers.c
        )
        target_include_directories(opslet_test_http_ingress
            PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/agent/src"
        )
        target_link_libraries(opslet_test_http_ingress PRIVATE opslet_core opslet_warnings opslet_size_opts)
        add_test(NAME opslet_test_http_ingress COMMAND opslet_test_http_ingress)
    endif()
endif()
