#ifndef HANDLER_H_
#define HANDLER_H_

#include "test/test.h"
#include "web/web.h"

typedef struct {
    void (*initialize)(void);
    TestHandlerNamespace test;
    WebHandlerNamespace web;
} HandlerNamespace;

extern HandlerNamespace Handler;
extern TestHandlerNamespace TestHandler;
extern WebHandlerNamespace WebHandler;

#endif // HANDLER_H_
