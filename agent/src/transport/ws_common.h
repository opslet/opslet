/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_WS_COMMON_H
#define OPSLET_AGENT_WS_COMMON_H

#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/ws_io.h"

#include "opslet/mg.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WS_SEND_HIGH_WATER 524288u

void ws_common_send_close(struct mg_connection *c, uint16_t code);
bool ws_common_can_write(struct mg_connection *c);

#endif /* OPSLET_AGENT_WS_COMMON_H */
