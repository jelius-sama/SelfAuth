#define FIO_HTTP
#include "fio-stl.h"
#include "server.h"
#include <stdlib.h>
#include <unistd.h>

static HttpRouteHandler app_handler = NULL;

static void on_http_request(fio_http_s *req) {
    if (!app_handler)
        return;

    fio_str_info_s method = fio_http_method(req);
    fio_str_info_s path = fio_http_path(req);

    StringView m = {method.buf, method.len};
    StringView p = {path.buf, path.len};

    size_t body_len = fio_http_body_length(req);
    const char *body_data = NULL;
    size_t actual_len = 0;

    if (body_len > 0) {
        // Read directly into facil.io's returned string info structure
        fio_str_info_s body_info = fio_http_body_read(req, body_len);
        if (body_info.buf && body_info.len > 0) {
            body_data = body_info.buf;
            actual_len = body_info.len;
        }
    }

    StringView b = {body_data, actual_len};
    app_handler((HttpRequest *)req, m, p, b);
}

void server_start(const char *port, HttpRouteHandler handler) {
    app_handler = handler;

    char binding[64];
    __builtin_memset(binding, 0, sizeof(binding));
    __builtin___snprintf_chk(binding, sizeof(binding), 0,
                             __builtin_object_size(binding, 0),
                             "http://0.0.0.0:%s", port);

    fio_http_listen(binding, .on_http = on_http_request);
    fio_io_start(0);
}

void server_send_json(HttpRequest *req, uint16_t status, const void *data,
                      size_t len) {
    fio_http_s *fio_req = (fio_http_s *)req;
    fio_http_status_set(fio_req, status);

    void *copy = malloc(len);
    __builtin_memcpy(copy, data, len);

    fio_http_write(fio_req, .buf = copy, .len = len, .finish = 1,
                   .dealloc = free);
}

void server_send_text(HttpRequest *req, uint16_t status, const char *text) {
    fio_http_s *fio_req = (fio_http_s *)req;
    fio_http_status_set(fio_req, status);

    size_t len = __builtin_strlen(text);
    void *copy = malloc(len);
    __builtin_memcpy(copy, text, len);

    fio_http_write(fio_req, .buf = copy, .len = len, .finish = 1,
                   .dealloc = free);
}
