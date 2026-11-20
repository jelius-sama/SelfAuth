#define FIO_HTTP
#include "fio-stl.h"
#include "shim.h"
#include <stdlib.h>
#include <unistd.h>

static HttpRouteHandler app_handler = NULL;

static inline void on_http_request(fio_http_s *req) {
    if (!app_handler)
        return;

    fio_str_info_s method = fio_http_method(req);
    fio_str_info_s path = fio_http_path(req);

    String m = {method.buf, method.len};
    String p = {path.buf, path.len};

    size_t body_len = fio_http_body_length(req);
    char *body_data = NULL;
    size_t actual_len = 0;

    if (body_len > 0) {
        fio_str_info_s body_info = fio_http_body_read(req, body_len);
        if (body_info.buf && body_info.len > 0) {
            body_data = body_info.buf;
            actual_len = body_info.len;
        }
    }

    String b = {body_data, actual_len};
    app_handler((HttpRequest *)req, m, p, b);
}

static inline void server_start(const char *host, const uint16_t port,
                                HttpRouteHandler handler) {
    app_handler = handler;

    String binding = string.sprint("http://%s:%u%c", host, port, '\0');
    binding.len--;

    fio_http_listen(binding.data, .on_http = on_http_request);
    fio_io_start(0);
    string.destroy(&binding);
}

static inline void server_send_json(HttpRequest *req, uint16_t status,
                                    const void *data, size_t len) {
    fio_http_s *fio_req = (fio_http_s *)req;
    fio_http_status_set(fio_req, status);

    void *copy = malloc(len);
    memcpy(copy, data, len);

    fio_http_write(fio_req, .buf = copy, .len = len, .finish = 1,
                   .dealloc = free);
}

static inline void server_send_text(HttpRequest *req, uint16_t status,
                                    const char *text) {
    fio_http_s *fio_req = (fio_http_s *)req;
    fio_http_status_set(fio_req, status);

    size_t len = strlen(text);
    void *copy = malloc(len);
    memcpy(copy, text, len);

    fio_http_write(fio_req, .buf = copy, .len = len, .finish = 1,
                   .dealloc = free);
}

const ServerNamespace Server = {
    .start = server_start,
    .json = server_send_json,
    .text = server_send_text,
};
