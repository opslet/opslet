# Toolchain for Linux ARMv7 hard-float (armv7 / armhf) static musl builds
# Override compiler prefix via CROSS_PREFIX env var or -DCROSS_PREFIX=...
# Override architecture/FPU flags via -DARMV7_ARCH_FLAGS="..."

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR armv7l)

if(NOT DEFINED CROSS_PREFIX OR "${CROSS_PREFIX}" STREQUAL "")
    if(DEFINED ENV{CROSS_PREFIX} AND NOT "$ENV{CROSS_PREFIX}" STREQUAL "")
        set(CROSS_PREFIX "$ENV{CROSS_PREFIX}" CACHE STRING "Cross-compiler prefix" FORCE)
    else()
        foreach(_prefix IN ITEMS "armv7-unknown-linux-musleabihf-" "armv7-linux-musleabihf-" "arm-unknown-linux-musleabihf-" "arm-linux-musleabihf-" "arm-openwrt-linux-muslgnueabihf-")
            unset(_MUSL_ARMV7_PROBE_CC CACHE)
            find_program(_MUSL_ARMV7_PROBE_CC NAMES "${_prefix}gcc")
            if(_MUSL_ARMV7_PROBE_CC)
                set(CROSS_PREFIX "${_prefix}" CACHE STRING "Cross-compiler prefix" FORCE)
                break()
            endif()
        endforeach()
        unset(_MUSL_ARMV7_PROBE_CC CACHE)
        if(NOT CROSS_PREFIX)
            set(CROSS_PREFIX "armv7-linux-musleabihf-")
        endif()
    endif()
endif()

find_program(_MUSL_ARMV7_CC NAMES "${CROSS_PREFIX}gcc")
if(_MUSL_ARMV7_CC)
    set(CMAKE_C_COMPILER "${_MUSL_ARMV7_CC}")
else()
    set(CMAKE_C_COMPILER "${CROSS_PREFIX}gcc")
endif()

find_program(_MUSL_ARMV7_AR NAMES "${CROSS_PREFIX}gcc-ar" "${CROSS_PREFIX}ar")
find_program(_MUSL_ARMV7_RANLIB NAMES "${CROSS_PREFIX}gcc-ranlib" "${CROSS_PREFIX}ranlib")
find_program(_MUSL_ARMV7_STRIP NAMES "${CROSS_PREFIX}strip")

if(_MUSL_ARMV7_AR)
    set(CMAKE_AR "${_MUSL_ARMV7_AR}" CACHE FILEPATH "Archiver")
endif()
if(_MUSL_ARMV7_RANLIB)
    set(CMAKE_RANLIB "${_MUSL_ARMV7_RANLIB}" CACHE FILEPATH "Ranlib")
endif()
if(_MUSL_ARMV7_STRIP)
    set(CMAKE_STRIP "${_MUSL_ARMV7_STRIP}" CACHE FILEPATH "Strip")
endif()

# Target portable ARMv7-A hard-float baseline (VFPv3-D16 without mandatory NEON).
if(NOT DEFINED ARMV7_ARCH_FLAGS)
    set(ARMV7_ARCH_FLAGS "-march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard" CACHE STRING "ARMv7 architecture and FPU flags")
endif()

set(CMAKE_C_FLAGS_INIT "${ARMV7_ARCH_FLAGS}")
if(ARMV7_ARCH_FLAGS)
    set(CMAKE_EXE_LINKER_FLAGS_INIT "${ARMV7_ARCH_FLAGS} -static")
else()
    set(CMAKE_EXE_LINKER_FLAGS_INIT "-static")
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
