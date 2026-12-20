set(_OPSLET_CLI_SOURCES
    src/main.c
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

add_executable(opslet_cli ${_OPSLET_CLI_SOURCES})
set_target_properties(opslet_cli PROPERTIES OUTPUT_NAME "${OPSLET_CLI_NAME}")
target_include_directories(opslet_cli PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")

target_link_libraries(opslet_cli
    PRIVATE opslet_core opslet_warnings opslet_size_opts
)
