#ifndef WEB_H_
#define WEB_H_

#include "cutil.h"

typedef struct {
    Result (*home)(void *);
    Result (*error)(void *);
    Result (*blocked)(void *);
} WebHandlerNamespace;

#endif
