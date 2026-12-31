set(_OPSLET_AGENT_SOURCES
    src/main.c
    src/config.c
    src/dispatcher.c
    src/transport/http_headers.c
    src/transport/transport_mgr.c
)

if(OPSLET_ENABLE_EXEC)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/wakeup.c
        src/exec/exec_mgr.c
        src/exec/exec_worker.c
    )
endif()

if(OPSLET_ENABLE_FILE_XFER)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/file/file_xfer.c
    )
    if(OPSLET_ENABLE_HTTP_SERVER)
        list(APPEND _OPSLET_AGENT_SOURCES
            src/file/file_http.c
        )
    endif()
endif()

if(OPSLET_ENABLE_HTTP_SERVER OR OPSLET_ENABLE_WS_SERVER)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/transport/http_ingress.c
    )
endif()

if(OPSLET_ENABLE_HTTP_SERVER)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/transport/http_server.c
    )
endif()

if(OPSLET_ENABLE_WS_SERVER OR OPSLET_ENABLE_WS_CLIENT)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/transport/ws_common.c
    )
endif()

if(OPSLET_ENABLE_WS_SERVER)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/transport/ws_server.c
    )
endif()

if(OPSLET_ENABLE_HTTP_CLIENT)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/transport/http_client.c
    )
endif()

if(OPSLET_ENABLE_WS_CLIENT)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/transport/ws_client.c
    )
endif()

if(OPSLET_ENABLE_MQTT)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/transport/mqtt_client.c
    )
endif()

if(WIN32)
    list(APPEND _OPSLET_AGENT_SOURCES
        src/win_service.c
    )
endif()

add_executable(opslet_agent ${_OPSLET_AGENT_SOURCES})
set_target_properties(opslet_agent PROPERTIES OUTPUT_NAME "${OPSLET_AGENT_NAME}")

target_include_directories(opslet_agent
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_link_libraries(opslet_agent
    PRIVATE opslet_core opslet_warnings opslet_size_opts
)

if(WIN32)
    target_link_libraries(opslet_agent PRIVATE advapi32)
endif()
