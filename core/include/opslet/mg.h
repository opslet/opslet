/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_MG_H
#define OPSLET_MG_H

#include "mongoose.h"

/* Mongoose maps snprintf/vsnprintf to MSVCRT _snprintf/_vsnprintf on Win32
 * for pre-C99 MSVC compatibility. Restore standard C99/C11 declarations on
 * MinGW and MSVC >= 2015 (UCRT); production code uses opslet_snprintf(). */
#if defined(_WIN32) && (!defined(_MSC_VER) || _MSC_VER >= 1900)
#undef snprintf
#undef vsnprintf
#endif

#endif /* OPSLET_MG_H */
