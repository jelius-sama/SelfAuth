#ifndef AUTH_H_
#define AUTH_H_

#include "cutil.h"

typedef struct {
    Result (*signIn)(void *);
    Result (*verifyOtp)(void *);
    Result (*verifyPow)(void *);
} AuthHandlerNamespace;

#endif // AUTH_H_
