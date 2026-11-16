#pragma once
#include <stddef.h>
#include <stdint.h>

// Forward-declare an opaque struct.
// Swift natively bridges this to `OpaquePointer`.
typedef struct HttpRequest HttpRequest;

// String slice matching your libcutil architecture
typedef struct {
    const char *data;
    size_t len;
} StringView;

// The Swift callback signature
typedef void (*HttpRouteHandler)(HttpRequest *req, StringView method,
                                 StringView path, StringView body);

// C APIs exposed to Swift
void server_start(const char *port, HttpRouteHandler handler);
void server_send_json(HttpRequest *req, uint16_t status, const void *data,
                      size_t len);
void server_send_text(HttpRequest *req, uint16_t status, const char *text);
