# Toolchain for Windows x86_64 (amd64) MinGW-w64 cross-compilation from Linux
# Override compiler prefix via CROSS_PREFIX env var or -DCROSS_PREFIX=...
# Both win32 and posix MinGW thread models are supported (opslet has zero pthread dependency on Windows).

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

if(NOT DEFINED CROSS_PREFIX OR "${CROSS_PREFIX}" STREQUAL "")
    if(DEFINED ENV{CROSS_PREFIX} AND NOT "$ENV{CROSS_PREFIX}" STREQUAL "")
        set(CROSS_PREFIX "$ENV{CROSS_PREFIX}")
    else()
        set(CROSS_PREFIX "x86_64-w64-mingw32-")
    endif()
endif()

if(NOT DEFINED CMAKE_C_COMPILER OR "${CMAKE_C_COMPILER}" STREQUAL "")
    find_program(_MINGW_AMD64_CC NAMES
        "${CROSS_PREFIX}gcc"
        "${CROSS_PREFIX}gcc-win32"
        "${CROSS_PREFIX}gcc-posix"
    )
    if(_MINGW_AMD64_CC)
        set(CMAKE_C_COMPILER "${_MINGW_AMD64_CC}")
    else()
        set(CMAKE_C_COMPILER "${CROSS_PREFIX}gcc")
    endif()
endif()

get_filename_component(_MINGW_CC_DIR "${CMAKE_C_COMPILER}" DIRECTORY)
get_filename_component(_MINGW_CC_NAME "${CMAKE_C_COMPILER}" NAME_WLE)
set(_MINGW_MODEL_SUFFIX "")
if(_MINGW_CC_NAME MATCHES "-(win32|posix)$")
    set(_MINGW_MODEL_SUFFIX "-${CMAKE_MATCH_1}")
endif()

if(_MINGW_CC_NAME MATCHES "gcc")
    set(_MINGW_AR_NAMES
        "${CROSS_PREFIX}gcc-ar${_MINGW_MODEL_SUFFIX}"
        "${CROSS_PREFIX}gcc-ar"
        "${CROSS_PREFIX}gcc-ar-win32"
        "${CROSS_PREFIX}gcc-ar-posix"
        "${CROSS_PREFIX}ar"
    )
    set(_MINGW_RANLIB_NAMES
        "${CROSS_PREFIX}gcc-ranlib${_MINGW_MODEL_SUFFIX}"
        "${CROSS_PREFIX}gcc-ranlib"
        "${CROSS_PREFIX}gcc-ranlib-win32"
        "${CROSS_PREFIX}gcc-ranlib-posix"
        "${CROSS_PREFIX}ranlib"
    )
else()
    set(_MINGW_AR_NAMES "${CROSS_PREFIX}ar" llvm-ar)
    set(_MINGW_RANLIB_NAMES "${CROSS_PREFIX}ranlib" llvm-ranlib)
endif()

if(NOT DEFINED CMAKE_AR OR "${CMAKE_AR}" STREQUAL "")
    find_program(_MINGW_AMD64_AR NAMES ${_MINGW_AR_NAMES} HINTS "${_MINGW_CC_DIR}")
    if(_MINGW_AMD64_AR)
        set(CMAKE_AR "${_MINGW_AMD64_AR}" CACHE FILEPATH "Archiver")
    endif()
endif()
if(NOT DEFINED CMAKE_RANLIB OR "${CMAKE_RANLIB}" STREQUAL "")
    find_program(_MINGW_AMD64_RANLIB NAMES ${_MINGW_RANLIB_NAMES} HINTS "${_MINGW_CC_DIR}")
    if(_MINGW_AMD64_RANLIB)
        set(CMAKE_RANLIB "${_MINGW_AMD64_RANLIB}" CACHE FILEPATH "Ranlib")
    endif()
endif()
if(NOT DEFINED CMAKE_STRIP OR "${CMAKE_STRIP}" STREQUAL "")
    find_program(_MINGW_AMD64_STRIP NAMES "${CROSS_PREFIX}strip" HINTS "${_MINGW_CC_DIR}")
    if(_MINGW_AMD64_STRIP)
        set(CMAKE_STRIP "${_MINGW_AMD64_STRIP}" CACHE FILEPATH "Strip")
    endif()
endif()
if(NOT DEFINED CMAKE_RC_COMPILER OR "${CMAKE_RC_COMPILER}" STREQUAL "")
    find_program(_MINGW_AMD64_RC NAMES "${CROSS_PREFIX}windres" HINTS "${_MINGW_CC_DIR}")
    if(_MINGW_AMD64_RC)
        set(CMAKE_RC_COMPILER "${_MINGW_AMD64_RC}" CACHE FILEPATH "Resource compiler")
    endif()
endif()

# Link libgcc / libssp statically so opslet.exe and opsctl.exe depend only on Windows system DLLs.
set(CMAKE_EXE_LINKER_FLAGS_INIT "-static")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
