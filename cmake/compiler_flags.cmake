# Compiler warning flags and binary size optimization flags

include(CheckCCompilerFlag)
include(CheckCSourceCompiles)

add_library(opslet_warnings INTERFACE)
add_library(opslet_size_opts INTERFACE)

if(UNIX)
    add_compile_definitions(_FILE_OFFSET_BITS=64)
endif()

if(APPLE)
    add_compile_definitions(_DARWIN_C_SOURCE)
endif()

if(WIN32)
    add_compile_definitions(WIN32_LEAN_AND_MEAN)
    set(_OPSLET_ALL_C_FLAGS
        "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_RELEASE} ${CMAKE_C_FLAGS_MINSIZEREL} ${CMAKE_C_FLAGS_RELWITHDEBINFO} ${CMAKE_C_FLAGS_DEBUG}")
    if(NOT _OPSLET_ALL_C_FLAGS MATCHES "_WIN32_WINNT")
        add_compile_definitions(_WIN32_WINNT=0x0600)
    endif()
    if(MINGW)
        # Disable MinGW's bundled ANSI stdio shims (which -std=c11 enables by default)
        # so unused sscanf/printf references in third-party headers/sources do not pull
        # ~36-53 KiB of libmingwex formatting/scanning code into static binaries.
        add_compile_definitions(__USE_MINGW_ANSI_STDIO=0)
    endif()
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(opslet_warnings INTERFACE
        -Wall
        -Wextra
        -Wshadow
        -Wformat=2
        -Wno-unused-parameter
    )

    if(OPSLET_HARDENING)
        set(_OPSLET_EXE_LINKER_FLAGS_ALL
            "${CMAKE_EXE_LINKER_FLAGS} ${CMAKE_EXE_LINKER_FLAGS_INIT} ${CMAKE_EXE_LINKER_FLAGS_RELEASE} ${CMAKE_EXE_LINKER_FLAGS_MINSIZEREL} ${CMAKE_EXE_LINKER_FLAGS_RELWITHDEBINFO} ${CMAKE_EXE_LINKER_FLAGS_DEBUG}")
        if(CMAKE_BUILD_TYPE)
            string(TOUPPER "${CMAKE_BUILD_TYPE}" _OPSLET_BT_UPPER)
            if(DEFINED "CMAKE_EXE_LINKER_FLAGS_${_OPSLET_BT_UPPER}")
                set(_OPSLET_EXE_LINKER_FLAGS_ALL
                    "${_OPSLET_EXE_LINKER_FLAGS_ALL} ${CMAKE_EXE_LINKER_FLAGS_${_OPSLET_BT_UPPER}}")
            endif()
        endif()
        set(_OPSLET_IS_STATIC_LINK FALSE)
        if(_OPSLET_EXE_LINKER_FLAGS_ALL MATCHES "(^|[ \t])(-static|-static-pie)([ \t]|$)")
            set(_OPSLET_IS_STATIC_LINK TRUE)
        endif()
        set(_OPSLET_DISABLE_PIE ${_OPSLET_IS_STATIC_LINK})
        if(_OPSLET_EXE_LINKER_FLAGS_ALL MATCHES "(^|[ \t])-no-pie([ \t]|$)")
            set(_OPSLET_DISABLE_PIE TRUE)
        endif()

        check_c_compiler_flag(-fstack-protector-strong _OPSLET_HAS_SSP_STRONG)
        if(_OPSLET_HAS_SSP_STRONG)
            target_compile_options(opslet_size_opts INTERFACE -fstack-protector-strong)
            if(MINGW)
                target_link_options(opslet_size_opts INTERFACE -fstack-protector-strong)
            endif()
        endif()
        if(UNIX AND NOT APPLE)
            target_link_options(opslet_size_opts INTERFACE -Wl,-z,noexecstack)
            if(NOT _OPSLET_IS_STATIC_LINK)
                target_link_options(opslet_size_opts INTERFACE -Wl,-z,relro,-z,now)
            endif()
            if(NOT _OPSLET_DISABLE_PIE)
                set(_opslet_saved_req_flags "${CMAKE_REQUIRED_FLAGS}")
                set(_opslet_saved_req_link_opts "${CMAKE_REQUIRED_LINK_OPTIONS}")
                set(CMAKE_REQUIRED_FLAGS "-fPIE")
                set(CMAKE_REQUIRED_LINK_OPTIONS "-pie")
                check_c_source_compiles("int main(void) { return 0; }" _OPSLET_HAS_PIE)
                set(CMAKE_REQUIRED_FLAGS "${_opslet_saved_req_flags}")
                set(CMAKE_REQUIRED_LINK_OPTIONS "${_opslet_saved_req_link_opts}")
                if(_OPSLET_HAS_PIE)
                    target_compile_options(opslet_size_opts INTERFACE -fPIE)
                    target_link_options(opslet_size_opts INTERFACE
                        $<$<STREQUAL:$<TARGET_PROPERTY:TYPE>,EXECUTABLE>:-pie>
                    )
                endif()
            endif()
            set(_opslet_fortify_cond "$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>,$<CONFIG:RelWithDebInfo>>")
            target_compile_options(opslet_size_opts INTERFACE
                $<${_opslet_fortify_cond}:-U_FORTIFY_SOURCE>
                $<${_opslet_fortify_cond}:-D_FORTIFY_SOURCE=2>
            )
        endif()
        if(MINGW)
            target_link_options(opslet_size_opts INTERFACE -Wl,--dynamicbase -Wl,--nxcompat)
            if(CMAKE_SIZEOF_VOID_P EQUAL 8)
                target_link_options(opslet_size_opts INTERFACE -Wl,--high-entropy-va)
            endif()
        endif()
    endif()

    if(OPSLET_OPTIMIZE_SIZE)
        # Prefer matching gcc-ar/gcc-ranlib when GCC LTO is enabled to keep static archives clean.
        # Never fall back to host bare gcc-ar/gcc-ranlib when cross-compiling.
        if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
            get_filename_component(_OPSLET_CC_STEM "${CMAKE_C_COMPILER}" NAME_WLE)
            get_filename_component(_OPSLET_CC_DIR  "${CMAKE_C_COMPILER}" DIRECTORY)
            if(_OPSLET_CC_STEM MATCHES "^(.*gcc)(-(win32|posix|[0-9]+(\\.[0-9]+)*))$")
                set(_OPSLET_GCC_AR_NAME "${CMAKE_MATCH_1}-ar${CMAKE_MATCH_2}")
                set(_OPSLET_GCC_RANLIB_NAME "${CMAKE_MATCH_1}-ranlib${CMAKE_MATCH_2}")
            else()
                set(_OPSLET_GCC_AR_NAME "${_OPSLET_CC_STEM}-ar")
                set(_OPSLET_GCC_RANLIB_NAME "${_OPSLET_CC_STEM}-ranlib")
            endif()

            if(NOT CMAKE_AR MATCHES "gcc-ar(-(win32|posix|[0-9]+(\\.[0-9]+)*))?(\\.exe)?$" OR NOT EXISTS "${CMAKE_AR}")
                if(DEFINED CMAKE_C_COMPILER_AR AND EXISTS "${CMAKE_C_COMPILER_AR}")
                    set(CMAKE_AR "${CMAKE_C_COMPILER_AR}" CACHE FILEPATH "Archiver" FORCE)
                else()
                    if(CMAKE_CROSSCOMPILING)
                        find_program(_OPSLET_GCC_AR NAMES "${_OPSLET_GCC_AR_NAME}" HINTS "${_OPSLET_CC_DIR}")
                    else()
                        find_program(_OPSLET_GCC_AR NAMES "${_OPSLET_GCC_AR_NAME}" gcc-ar HINTS "${_OPSLET_CC_DIR}")
                    endif()
                    if(_OPSLET_GCC_AR)
                        set(CMAKE_AR "${_OPSLET_GCC_AR}" CACHE FILEPATH "Archiver" FORCE)
                    endif()
                endif()
            endif()

            if(NOT CMAKE_RANLIB MATCHES "gcc-ranlib(-(win32|posix|[0-9]+(\\.[0-9]+)*))?(\\.exe)?$" OR NOT EXISTS "${CMAKE_RANLIB}")
                if(DEFINED CMAKE_C_COMPILER_RANLIB AND EXISTS "${CMAKE_C_COMPILER_RANLIB}")
                    set(CMAKE_RANLIB "${CMAKE_C_COMPILER_RANLIB}" CACHE FILEPATH "Ranlib" FORCE)
                else()
                    if(CMAKE_CROSSCOMPILING)
                        find_program(_OPSLET_GCC_RANLIB NAMES "${_OPSLET_GCC_RANLIB_NAME}" HINTS "${_OPSLET_CC_DIR}")
                    else()
                        find_program(_OPSLET_GCC_RANLIB NAMES "${_OPSLET_GCC_RANLIB_NAME}" gcc-ranlib HINTS "${_OPSLET_CC_DIR}")
                    endif()
                    if(_OPSLET_GCC_RANLIB)
                        set(CMAKE_RANLIB "${_OPSLET_GCC_RANLIB}" CACHE FILEPATH "Ranlib" FORCE)
                    endif()
                endif()
            endif()
        endif()

        set(_opslet_opt_cond "$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>")

        target_compile_options(opslet_size_opts INTERFACE
            $<${_opslet_opt_cond}:-Os>
            $<${_opslet_opt_cond}:-ffunction-sections>
            $<${_opslet_opt_cond}:-fdata-sections>
            $<${_opslet_opt_cond}:-flto>
            $<${_opslet_opt_cond}:-fno-unwind-tables>
            $<${_opslet_opt_cond}:-fno-asynchronous-unwind-tables>
        )

        if(APPLE)
            target_link_options(opslet_size_opts INTERFACE
                $<${_opslet_opt_cond}:-flto>
                $<${_opslet_opt_cond}:-Wl,-dead_strip>
                $<${_opslet_opt_cond}:-Wl,-x>
            )
        else()
            target_link_options(opslet_size_opts INTERFACE
                $<${_opslet_opt_cond}:-flto>
                $<${_opslet_opt_cond}:-Wl,--gc-sections>
                $<${_opslet_opt_cond}:-s>
            )
        endif()
    endif()
elseif(MSVC)
    target_compile_options(opslet_warnings INTERFACE /W4)
    if(OPSLET_HARDENING)
        target_compile_options(opslet_size_opts INTERFACE /GS)
        target_link_options(opslet_size_opts INTERFACE /DYNAMICBASE /NXCOMPAT)
        if(CMAKE_SIZEOF_VOID_P EQUAL 8)
            target_link_options(opslet_size_opts INTERFACE /HIGHENTROPYVA)
        endif()
    endif()
    if(OPSLET_OPTIMIZE_SIZE)
        set(_opslet_opt_cond "$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>")
        target_compile_options(opslet_size_opts INTERFACE
            $<${_opslet_opt_cond}:/O1>
            $<${_opslet_opt_cond}:/Gy>
            $<${_opslet_opt_cond}:/GL>
        )
        target_link_options(opslet_size_opts INTERFACE
            $<${_opslet_opt_cond}:/OPT:REF>
            $<${_opslet_opt_cond}:/OPT:ICF>
            $<${_opslet_opt_cond}:/LTCG>
        )
    endif()
endif()
