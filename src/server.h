#pragma once
#include "cutil.h"
#include <stddef.h>
#include <stdint.h>

// Forward-declare an opaque struct.
// Swift natively bridges this to `OpaquePointer`.
typedef struct HttpRequest HttpRequest;

// The Swift callback signature
typedef void (*HttpRouteHandler)(HttpRequest *, String, String, String);

// C APIs exposed to Swift
typedef struct {
    void (*start)(const char *, const uint16_t, HttpRouteHandler);
    void (*json)(HttpRequest *, uint16_t, const void *, size_t);
    void (*text)(HttpRequest *, uint16_t, const char *);
} server_namespace;

extern server_namespace Server;
