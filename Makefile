BUILD_DIR   ?= build
BUILD_TYPE  ?= MinSizeRel
JOBS        ?= $(shell nproc 2>/dev/null || echo 4)
CMAKE_ARGS  ?=

TARGET      = native
PROFILE     = full
TLS_BACKEND = NONE
MTLS        = OFF
BUILD_CLI   =
TOOLCHAIN   =

.PHONY: all build clean

all: build

ifneq ($(MAKECMDGOALS),clean)
  TLS_UPPER  := $(shell printf '%s' '$(subst ','\'',$(TLS_BACKEND))' | tr '[:lower:]' '[:upper:]')
  TLS_LOWER  := $(shell printf '%s' '$(subst ','\'',$(TLS_BACKEND))' | tr '[:upper:]' '[:lower:]')
  MTLS_UPPER := $(shell printf '%s' '$(subst ','\'',$(MTLS))' | tr '[:lower:]' '[:upper:]')

  ifeq ($(TARGET),native)
    TARGET_TOOLCHAIN :=
  else ifeq ($(TARGET),amd64)
    TARGET_TOOLCHAIN := cmake/toolchains/linux-amd64-musl.cmake
  else ifeq ($(TARGET),mipsle)
    TARGET_TOOLCHAIN := cmake/toolchains/linux-mipsle-musl.cmake
  else ifeq ($(TARGET),win64)
    TARGET_TOOLCHAIN := cmake/toolchains/windows-amd64-mingw.cmake
  else
    $(error Invalid TARGET='$(TARGET)'. Expected one of: native, amd64, mipsle, win64)
  endif

  ifeq ($(PROFILE),full)
    PROFILE_CMAKE_ARGS := \
      -DOPSLET_ENABLE_HTTP_SERVER=ON \
      -DOPSLET_ENABLE_WS_SERVER=ON \
      -DOPSLET_ENABLE_HTTP_CLIENT=ON \
      -DOPSLET_ENABLE_WS_CLIENT=ON \
      -DOPSLET_ENABLE_MQTT=ON
    PROFILE_DEFAULT_CLI := ON
  else ifeq ($(PROFILE),direct)
    PROFILE_CMAKE_ARGS := \
      -DOPSLET_ENABLE_HTTP_SERVER=ON \
      -DOPSLET_ENABLE_WS_SERVER=ON \
      -DOPSLET_ENABLE_HTTP_CLIENT=OFF \
      -DOPSLET_ENABLE_WS_CLIENT=OFF \
      -DOPSLET_ENABLE_MQTT=OFF
    PROFILE_DEFAULT_CLI := ON
  else ifeq ($(PROFILE),edge-http)
    PROFILE_CMAKE_ARGS := \
      -DOPSLET_ENABLE_HTTP_SERVER=OFF \
      -DOPSLET_ENABLE_WS_SERVER=OFF \
      -DOPSLET_ENABLE_HTTP_CLIENT=ON \
      -DOPSLET_ENABLE_WS_CLIENT=OFF \
      -DOPSLET_ENABLE_MQTT=OFF
    PROFILE_DEFAULT_CLI := OFF
  else ifeq ($(PROFILE),edge-ws)
    PROFILE_CMAKE_ARGS := \
      -DOPSLET_ENABLE_HTTP_SERVER=OFF \
      -DOPSLET_ENABLE_WS_SERVER=OFF \
      -DOPSLET_ENABLE_HTTP_CLIENT=OFF \
      -DOPSLET_ENABLE_WS_CLIENT=ON \
      -DOPSLET_ENABLE_MQTT=OFF
    PROFILE_DEFAULT_CLI := OFF
  else ifeq ($(PROFILE),iot-mqtt)
    PROFILE_CMAKE_ARGS := \
      -DOPSLET_ENABLE_HTTP_SERVER=OFF \
      -DOPSLET_ENABLE_WS_SERVER=OFF \
      -DOPSLET_ENABLE_HTTP_CLIENT=OFF \
      -DOPSLET_ENABLE_WS_CLIENT=OFF \
      -DOPSLET_ENABLE_MQTT=ON
    PROFILE_DEFAULT_CLI := OFF
  else
    $(error Invalid PROFILE='$(PROFILE)'. Expected one of: full, direct, edge-http, edge-ws, iot-mqtt)
  endif

  ifneq ($(words $(TLS_UPPER)),1)
    $(error Invalid TLS_BACKEND='$(TLS_BACKEND)'. Expected one of: NONE, BUILTIN, MBEDTLS, OPENSSL)
  endif
  ifeq ($(filter $(TLS_UPPER),NONE BUILTIN MBEDTLS OPENSSL),)
    $(error Invalid TLS_BACKEND='$(TLS_BACKEND)'. Expected one of: NONE, BUILTIN, MBEDTLS, OPENSSL)
  endif

  ifneq ($(words $(MTLS_UPPER)),1)
    $(error Invalid MTLS='$(MTLS)'. Expected one of: ON, OFF)
  endif
  ifeq ($(filter $(MTLS_UPPER),ON OFF),)
    $(error Invalid MTLS='$(MTLS)'. Expected one of: ON, OFF)
  endif

  ifdef BUILD_CLI
    ifneq ($(strip $(BUILD_CLI)),)
      EFFECTIVE_BUILD_CLI := $(shell printf '%s' '$(subst ','\'',$(BUILD_CLI))' | tr '[:lower:]' '[:upper:]')
    else
      EFFECTIVE_BUILD_CLI := $(PROFILE_DEFAULT_CLI)
    endif
  else
    EFFECTIVE_BUILD_CLI := $(PROFILE_DEFAULT_CLI)
  endif
  ifneq ($(words $(EFFECTIVE_BUILD_CLI)),1)
    $(error Invalid BUILD_CLI='$(BUILD_CLI)'. Expected one of: ON, OFF)
  endif
  ifeq ($(filter $(EFFECTIVE_BUILD_CLI),ON OFF),)
    $(error Invalid BUILD_CLI='$(BUILD_CLI)'. Expected one of: ON, OFF)
  endif

  EFFECTIVE_TOOLCHAIN := $(if $(TOOLCHAIN),$(TOOLCHAIN),$(TARGET_TOOLCHAIN))
  TOOLCHAIN_FLAG      := $(if $(EFFECTIVE_TOOLCHAIN),-DCMAKE_TOOLCHAIN_FILE=$(EFFECTIVE_TOOLCHAIN),)
  OUT_TARGET          := $(if $(TOOLCHAIN),$(basename $(notdir $(TOOLCHAIN))),$(TARGET))
  OUT_DIR             := $(BUILD_DIR)/$(OUT_TARGET)-$(PROFILE)-$(TLS_LOWER)
endif

build:
	cmake -S . -B $(OUT_DIR) \
		-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
		$(TOOLCHAIN_FLAG) \
		-DOPSLET_BUILD_CLI=$(EFFECTIVE_BUILD_CLI) \
		$(PROFILE_CMAKE_ARGS) \
		-DOPSLET_TLS_BACKEND=$(TLS_UPPER) \
		-DOPSLET_ENABLE_MTLS=$(MTLS_UPPER) \
		$(CMAKE_ARGS)
	cmake --build $(OUT_DIR) -j$(JOBS)

clean:
	rm -rf $(BUILD_DIR)
