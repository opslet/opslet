# Toolchain for Linux MIPS little-endian (mipsle) static musl builds
# Compatible with musl-cross-make (mipsel-linux-muslsf- / mipsel-linux-musl-)
# and OpenWrt SDK (mipsel-openwrt-linux-musl-).
# Override via CROSS_PREFIX env var or -DCROSS_PREFIX=...

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR mipsel)

if(NOT DEFINED CROSS_PREFIX OR "${CROSS_PREFIX}" STREQUAL "")
    if(DEFINED ENV{CROSS_PREFIX} AND NOT "$ENV{CROSS_PREFIX}" STREQUAL "")
        set(CROSS_PREFIX "$ENV{CROSS_PREFIX}" CACHE STRING "Cross-compiler prefix" FORCE)
    else()
        # Prefer soft-float musl cross-compiler for FPU-less MIPS routers (MT7628/MT7621).
        foreach(_prefix IN ITEMS "mipsel-unknown-linux-muslsf-" "mipsel-linux-muslsf-" "mipsel-openwrt-linux-musl-" "mipsel-linux-musl-")
            unset(_MIPSLE_PROBE_CC CACHE)
            find_program(_MIPSLE_PROBE_CC NAMES "${_prefix}gcc")
            if(_MIPSLE_PROBE_CC)
                set(CROSS_PREFIX "${_prefix}" CACHE STRING "Cross-compiler prefix" FORCE)
                break()
            endif()
        endforeach()
        unset(_MIPSLE_PROBE_CC CACHE)
        if(NOT CROSS_PREFIX)
            set(CROSS_PREFIX "mipsel-linux-musl-")
        endif()
    endif()
endif()

find_program(_MIPSLE_CC NAMES "${CROSS_PREFIX}gcc")
if(_MIPSLE_CC)
    set(CMAKE_C_COMPILER "${_MIPSLE_CC}")
else()
    set(CMAKE_C_COMPILER "${CROSS_PREFIX}gcc")
endif()

find_program(_MIPSLE_AR NAMES "${CROSS_PREFIX}gcc-ar" "${CROSS_PREFIX}ar")
find_program(_MIPSLE_RANLIB NAMES "${CROSS_PREFIX}gcc-ranlib" "${CROSS_PREFIX}ranlib")
find_program(_MIPSLE_STRIP NAMES "${CROSS_PREFIX}strip")

if(_MIPSLE_AR)
    set(CMAKE_AR "${_MIPSLE_AR}" CACHE FILEPATH "Archiver")
endif()
if(_MIPSLE_RANLIB)
    set(CMAKE_RANLIB "${_MIPSLE_RANLIB}" CACHE FILEPATH "Ranlib")
endif()
if(_MIPSLE_STRIP)
    set(CMAKE_STRIP "${_MIPSLE_STRIP}" CACHE FILEPATH "Strip")
endif()

# Default to soft-float for FPU-less MIPS routers (MT7628/MT7621), unless the selected
# toolchain is a hard-float-only single-lib sysroot (mixing -msoft-float with hard-float
# libc.a silently corrupts floating-point ABI and still traps on FPU-less CPUs).
if(NOT DEFINED MIPS_FLOAT_ABI)
    set(_MIPSLE_DEFAULT_FLOAT_ABI "-msoft-float")
    if(_MIPSLE_CC)
        execute_process(
            COMMAND "${_MIPSLE_CC}" -x c -dM -E -
            INPUT_FILE /dev/null
            OUTPUT_VARIABLE _MIPSLE_CC_DEFS
            ERROR_QUIET
        )
        execute_process(
            COMMAND "${_MIPSLE_CC}" -print-multi-lib
            OUTPUT_VARIABLE _MIPSLE_MULTILIB
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(_MIPSLE_CC_DEFS MATCHES "__mips_hard_float" AND _MIPSLE_MULTILIB STREQUAL ".;")
            message(WARNING
                "Selected MIPS toolchain (${_MIPSLE_CC}) is hard-float-only (--disable-multilib). "
                "Omitting -msoft-float to avoid libc ABI mismatch; use mipsel-linux-muslsf- for FPU-less routers.")
            set(_MIPSLE_DEFAULT_FLOAT_ABI "")
        endif()
    endif()
    set(MIPS_FLOAT_ABI "${_MIPSLE_DEFAULT_FLOAT_ABI}" CACHE STRING "MIPS floating-point ABI flag")
endif()

set(CMAKE_C_FLAGS_INIT "${MIPS_FLOAT_ABI}")
if(MIPS_FLOAT_ABI)
    set(CMAKE_EXE_LINKER_FLAGS_INIT "${MIPS_FLOAT_ABI} -static")
else()
    set(CMAKE_EXE_LINKER_FLAGS_INIT "-static")
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
