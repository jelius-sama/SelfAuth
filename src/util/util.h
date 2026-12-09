/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef UTIL_H_
#define UTIL_H_

#include "cutil.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int (*sha256Hex)(const uint8_t *, size_t, char[65]);
    int (*randomBytes)(uint8_t *, size_t);
    int (*sha256Raw)(const uint8_t *, size_t, uint8_t[32]);
    int (*consttimeEqual)(const uint8_t *, const uint8_t *, size_t);
} Checksum;

typedef struct {
    Checksum checksum;
    Result (*sendMail)(const char *, const char *, const char *);
} UtilNamespace;

extern const UtilNamespace Util;

#endif // UTIL_H_
