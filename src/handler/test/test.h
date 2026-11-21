#ifndef TEST_H_
#define TEST_H_

#include "cutil.h"

typedef struct {
    void (*initialize)();
    Result (*get)(void *);
    Result (*post)(void *);
} TestHandlerNamespace;

#endif
