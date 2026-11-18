#ifndef TEST_H_
#define TEST_H_

#include "cutil.h"

typedef struct {
    Result (*get)(void *);
    Result (*post)(void *);
} test_handler_namespace;

#endif
