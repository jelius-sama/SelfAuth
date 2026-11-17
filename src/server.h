#pragma once
#include "cutil.h"
#include <stddef.h>
#include <stdint.h>

// Forward-declare an opaque struct.
// Swift natively bridges this to `OpaquePointer`.
typedef struct HttpRequest HttpRequest;

// The Swift callback signature
typedef void (*HttpRouteHandler)(HttpRequest *req, String method, String path,
                                 String body);

// C APIs exposed to Swift
void server_start(const char *port, HttpRouteHandler handler);
void server_send_json(HttpRequest *req, uint16_t status, const void *data,
                      size_t len);
void server_send_text(HttpRequest *req, uint16_t status, const char *text);
