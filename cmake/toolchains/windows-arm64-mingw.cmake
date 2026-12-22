# Toolchain for Windows ARM64 (aarch64) llvm-mingw (UCRT) cross-compilation from Linux
# Override compiler prefix via CROSS_PREFIX env var or -DCROSS_PREFIX=...

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

if(NOT DEFINED CROSS_PREFIX OR "${CROSS_PREFIX}" STREQUAL "")
    if(DEFINED ENV{CROSS_PREFIX} AND NOT "$ENV{CROSS_PREFIX}" STREQUAL "")
        set(CROSS_PREFIX "$ENV{CROSS_PREFIX}")
    else()
        set(CROSS_PREFIX "aarch64-w64-mingw32-")
    endif()
endif()

if(NOT DEFINED CMAKE_C_COMPILER OR "${CMAKE_C_COMPILER}" STREQUAL "")
    find_program(_MINGW_ARM64_CC NAMES
        "${CROSS_PREFIX}clang"
        "${CROSS_PREFIX}gcc"
    )
    if(_MINGW_ARM64_CC)
        set(CMAKE_C_COMPILER "${_MINGW_ARM64_CC}")
    else()
        set(CMAKE_C_COMPILER "${CROSS_PREFIX}clang")
    endif()
endif()

get_filename_component(_MINGW_CC_DIR "${CMAKE_C_COMPILER}" DIRECTORY)
get_filename_component(_MINGW_CC_NAME "${CMAKE_C_COMPILER}" NAME_WLE)

if(_MINGW_CC_NAME MATCHES "clang")
    set(_MINGW_AR_NAMES "${CROSS_PREFIX}llvm-ar" "${CROSS_PREFIX}ar" llvm-ar)
    set(_MINGW_RANLIB_NAMES "${CROSS_PREFIX}llvm-ranlib" "${CROSS_PREFIX}ranlib" llvm-ranlib)
    set(_MINGW_STRIP_NAMES "${CROSS_PREFIX}llvm-strip" "${CROSS_PREFIX}strip" llvm-strip)
else()
    set(_MINGW_AR_NAMES "${CROSS_PREFIX}gcc-ar" "${CROSS_PREFIX}ar")
    set(_MINGW_RANLIB_NAMES "${CROSS_PREFIX}gcc-ranlib" "${CROSS_PREFIX}ranlib")
    set(_MINGW_STRIP_NAMES "${CROSS_PREFIX}strip")
endif()

if(NOT DEFINED CMAKE_AR OR "${CMAKE_AR}" STREQUAL "")
    find_program(_MINGW_ARM64_AR NAMES ${_MINGW_AR_NAMES} HINTS "${_MINGW_CC_DIR}")
    if(_MINGW_ARM64_AR)
        set(CMAKE_AR "${_MINGW_ARM64_AR}" CACHE FILEPATH "Archiver")
    endif()
endif()
if(NOT DEFINED CMAKE_RANLIB OR "${CMAKE_RANLIB}" STREQUAL "")
    find_program(_MINGW_ARM64_RANLIB NAMES ${_MINGW_RANLIB_NAMES} HINTS "${_MINGW_CC_DIR}")
    if(_MINGW_ARM64_RANLIB)
        set(CMAKE_RANLIB "${_MINGW_ARM64_RANLIB}" CACHE FILEPATH "Ranlib")
    endif()
endif()
if(NOT DEFINED CMAKE_STRIP OR "${CMAKE_STRIP}" STREQUAL "")
    find_program(_MINGW_ARM64_STRIP NAMES ${_MINGW_STRIP_NAMES} HINTS "${_MINGW_CC_DIR}")
    if(_MINGW_ARM64_STRIP)
        set(CMAKE_STRIP "${_MINGW_ARM64_STRIP}" CACHE FILEPATH "Strip")
    endif()
endif()
if(NOT DEFINED CMAKE_RC_COMPILER OR "${CMAKE_RC_COMPILER}" STREQUAL "")
    find_program(_MINGW_ARM64_RC NAMES "${CROSS_PREFIX}windres" llvm-windres HINTS "${_MINGW_CC_DIR}")
    if(_MINGW_ARM64_RC)
        set(CMAKE_RC_COMPILER "${_MINGW_ARM64_RC}" CACHE FILEPATH "Resource compiler")
    endif()
endif()

# Link compiler runtime / SSP statically so opslet.exe and opsctl.exe depend only on Windows system DLLs.
set(CMAKE_EXE_LINKER_FLAGS_INIT "-static")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
