/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef AUTH_H_
#define AUTH_H_

#include "cutil.h"

typedef struct {
    Result (*validateClient)(void *);
    Result (*signIn)(void *);
    Result (*verifyOtp)(void *);
    Result (*getPoWChallenge)(void *);
    Result (*validatePoWChallenge)(void *);
    Result (*logout)(void *);
    Result (*cleanup)();
} AuthHandlerNamespace;

#endif // AUTH_H_
