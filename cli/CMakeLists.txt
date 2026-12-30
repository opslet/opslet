set(_OPSLET_CLI_LIB_SOURCES
    src/args.c
    src/stdio.c
    src/client.c
    src/transport/http.c
    src/transport/ws.c
    src/transport/mqtt.c
    src/exec/exec.c
    src/file/file_put.c
    src/file/file_get.c
    src/session.c
)

add_library(opslet_cli_lib STATIC ${_OPSLET_CLI_LIB_SOURCES})
target_include_directories(opslet_cli_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(opslet_cli_lib
    PUBLIC opslet_core
    PRIVATE opslet_warnings opslet_size_opts
)

add_executable(opslet_cli src/main.c)
set_target_properties(opslet_cli PROPERTIES OUTPUT_NAME "${OPSLET_CLI_NAME}")

target_link_libraries(opslet_cli
    PRIVATE opslet_cli_lib opslet_warnings opslet_size_opts
)
