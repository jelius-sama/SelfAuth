#ifndef HANDLER_H_
#define HANDLER_H_

#include "test/test.h"

typedef struct {
    void (*initialize)(void);
    test_handler_namespace test;
} handler_namespace;

extern handler_namespace Handler;
extern test_handler_namespace TestHandler;

#endif // HANDLER_H_
