# Toolchain for Linux MIPS big-endian (mips) static musl builds
# Compatible with musl-cross (mips-unknown-linux-muslsf- / mips-linux-muslsf- / mips-linux-musl-)
# and OpenWrt SDK (mips-openwrt-linux-musl-).
# Override via CROSS_PREFIX env var or -DCROSS_PREFIX=...

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR mips)

if(NOT DEFINED CROSS_PREFIX OR "${CROSS_PREFIX}" STREQUAL "")
    if(DEFINED ENV{CROSS_PREFIX} AND NOT "$ENV{CROSS_PREFIX}" STREQUAL "")
        set(CROSS_PREFIX "$ENV{CROSS_PREFIX}" CACHE STRING "Cross-compiler prefix" FORCE)
    else()
        # Prefer soft-float musl cross-compiler for FPU-less big-endian MIPS routers (QCA9531/AR93xx).
        foreach(_prefix IN ITEMS "mips-unknown-linux-muslsf-" "mips-linux-muslsf-" "mips-openwrt-linux-musl-" "mips-linux-musl-")
            unset(_MIPS_PROBE_CC CACHE)
            find_program(_MIPS_PROBE_CC NAMES "${_prefix}gcc")
            if(_MIPS_PROBE_CC)
                set(CROSS_PREFIX "${_prefix}" CACHE STRING "Cross-compiler prefix" FORCE)
                break()
            endif()
        endforeach()
        unset(_MIPS_PROBE_CC CACHE)
        if(NOT CROSS_PREFIX)
            set(CROSS_PREFIX "mips-linux-musl-")
        endif()
    endif()
endif()

find_program(_MIPS_CC NAMES "${CROSS_PREFIX}gcc")
if(_MIPS_CC)
    set(CMAKE_C_COMPILER "${_MIPS_CC}")
else()
    set(CMAKE_C_COMPILER "${CROSS_PREFIX}gcc")
endif()

find_program(_MIPS_AR NAMES "${CROSS_PREFIX}gcc-ar" "${CROSS_PREFIX}ar")
find_program(_MIPS_RANLIB NAMES "${CROSS_PREFIX}gcc-ranlib" "${CROSS_PREFIX}ranlib")
find_program(_MIPS_STRIP NAMES "${CROSS_PREFIX}strip")

if(_MIPS_AR)
    set(CMAKE_AR "${_MIPS_AR}" CACHE FILEPATH "Archiver")
endif()
if(_MIPS_RANLIB)
    set(CMAKE_RANLIB "${_MIPS_RANLIB}" CACHE FILEPATH "Ranlib")
endif()
if(_MIPS_STRIP)
    set(CMAKE_STRIP "${_MIPS_STRIP}" CACHE FILEPATH "Strip")
endif()

# Default to soft-float for FPU-less MIPS routers (QCA9531/AR93xx), unless the selected
# toolchain is a hard-float-only single-lib sysroot.
if(NOT DEFINED MIPS_FLOAT_ABI)
    set(_MIPS_DEFAULT_FLOAT_ABI "-msoft-float")
    if(_MIPS_CC)
        execute_process(
            COMMAND "${_MIPS_CC}" -x c -dM -E -
            INPUT_FILE /dev/null
            OUTPUT_VARIABLE _MIPS_CC_DEFS
            ERROR_QUIET
        )
        execute_process(
            COMMAND "${_MIPS_CC}" -print-multi-lib
            OUTPUT_VARIABLE _MIPS_MULTILIB
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
        if(_MIPS_CC_DEFS MATCHES "__mips_hard_float" AND _MIPS_MULTILIB STREQUAL ".;")
            message(WARNING
                "Selected MIPS toolchain (${_MIPS_CC}) is hard-float-only (--disable-multilib). "
                "Omitting -msoft-float to avoid libc ABI mismatch; use mips-unknown-linux-muslsf- for FPU-less routers.")
            set(_MIPS_DEFAULT_FLOAT_ABI "")
        endif()
    endif()
    set(MIPS_FLOAT_ABI "${_MIPS_DEFAULT_FLOAT_ABI}" CACHE STRING "MIPS floating-point ABI flag")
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
