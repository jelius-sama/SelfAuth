#ifndef HANDLER_H_
#define HANDLER_H_

typedef struct {
    void (*initialize)(void);
} handler_namespace;

extern handler_namespace Handler;

#endif // HANDLER_H_
