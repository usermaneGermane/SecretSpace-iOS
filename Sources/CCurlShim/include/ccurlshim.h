#ifndef CCURLSHIM_H
#define CCURLSHIM_H

#include <stddef.h>

// One HTTPS request through libcurl, for platforms without Apple's
// URLSession trust delegate (Linux, where the core is tested). libcurl is
// opened at run time (it is there wherever FoundationNetworking is), so
// nothing links against it. With `ca_file` that file is the ONLY trust
// anchor: the system's certificates are not consulted.

typedef struct {
    long status;              // the HTTP status, 0 when there was none
    int curl_code;            // CURLcode, 0 = done
    char error[256];          // libcurl's words for a failure
    unsigned char *body;      // the answer (free with ss_http_free)
    size_t body_len;
    size_t max_body;          // more than this is not read ...
    int too_large;            // ... and then this is 1
} ss_http_result;

// 1 when libcurl could be opened.
int ss_http_available(void);

// 0 when an answer arrived (any status), else the CURLcode (or -1: no libcurl).
// An answer longer than `max_body` bytes is not read to its end: too_large is 1.
int ss_http_request(const char *method, const char *url, const char *const *headers, int header_count,
                    const unsigned char *body, size_t body_len, const char *ca_file, long timeout_ms, size_t max_body,
                    ss_http_result *out);

void ss_http_free(ss_http_result *r);

// One connection, made and checked by libcurl (CURLOPT_CONNECT_ONLY, the TLS
// handshake included) and then used by the caller: what is sent goes over this
// connection or nowhere. `code` and `error` (256 bytes) say why it is NULL.
typedef struct ss_line ss_line;
ss_line *ss_line_open(const char *url, const char *ca_file, long timeout_ms, int *code, char *error);
// The certificate (PEM) the other end of this connection showed, its own first;
// NULL without TLS. Good until ss_line_close.
const char *ss_line_certificate(ss_line *line);
// 0, or a CURLcode (28: it took longer than timeout_ms).
int ss_line_send(ss_line *line, const unsigned char *data, size_t len, long timeout_ms);
// How many bytes came, 0 when the other end has closed, or a CURLcode below 0.
long ss_line_receive(ss_line *line, unsigned char *buffer, size_t len, long timeout_ms);
void ss_line_close(ss_line *line);

// For the tests only: ss_http_request on a handle that keeps its connection for
// the next request, as HTTP libraries do.
void *ss_kept_new(void);
int ss_kept_request(void *kept, const char *method, const char *url, const unsigned char *body, size_t body_len,
                    const char *ca_file, long timeout_ms, size_t max_body, ss_http_result *out);
const char *ss_kept_certificate(void *kept);
void ss_kept_free(void *kept);

#endif
