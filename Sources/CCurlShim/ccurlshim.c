#include "ccurlshim.h"

#if defined(__linux__)

#include <dlfcn.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// The few libcurl names and numbers used here (curl/curl.h; stable ABI).
enum {
    OPT_WRITEDATA = 10001, OPT_URL = 10002, OPT_ERRORBUFFER = 10010, OPT_POSTFIELDS = 10015,
    OPT_HTTPHEADER = 10023, OPT_CUSTOMREQUEST = 10036, OPT_CAINFO = 10065, OPT_CAPATH = 10097,
    OPT_WRITEFUNCTION = 20011, OPT_POSTFIELDSIZE = 60, OPT_SSL_VERIFYPEER = 64, OPT_HTTPGET = 80,
    OPT_SSL_VERIFYHOST = 81, OPT_FOLLOWLOCATION = 52, OPT_NOSIGNAL = 99, OPT_TIMEOUT_MS = 155,
    OPT_CONNECTTIMEOUT_MS = 156, OPT_PROXY = 10004, OPT_CONNECT_ONLY = 141, OPT_SSL_SESSIONID_CACHE = 150,
    OPT_CERTINFO = 172,
    INFO_RESPONSE_CODE = 0x200000 + 2, INFO_CERTINFO = 0x400000 + 34, INFO_ACTIVESOCKET = 0x500000 + 44,
    E_OPERATION_TIMEDOUT = 28, E_AGAIN = 81,
    GLOBAL_ALL = 3,
};

typedef void *(*init_fn)(void);
typedef int (*setopt_fn)(void *, int, ...);
typedef int (*perform_fn)(void *);
typedef int (*getinfo_fn)(void *, int, ...);
typedef void (*cleanup_fn)(void *);
typedef void *(*slist_append_fn)(void *, const char *);
typedef void (*slist_free_fn)(void *);
typedef const char *(*strerror_fn)(int);
typedef int (*global_init_fn)(long);
typedef int (*send_fn)(void *, const void *, size_t, size_t *);
typedef int (*recv_fn)(void *, void *, size_t, size_t *);
struct slist { char *data; struct slist *next; };
struct certinfo { int num_of_certs; struct slist **certinfo; };

static struct {
    void *lib;
    init_fn init;
    setopt_fn setopt;
    perform_fn perform;
    getinfo_fn getinfo;
    cleanup_fn cleanup;
    slist_append_fn slist_append;
    slist_free_fn slist_free;
    strerror_fn strerror;
    cleanup_fn reset;
    send_fn send;
    recv_fn recv;
} curl;

static pthread_once_t once = PTHREAD_ONCE_INIT;

static void load(void) {
    const char *names[] = {"libcurl.so.4", "libcurl.so", "libcurl-gnutls.so.4"};
    for (size_t i = 0; i < sizeof names / sizeof *names && !curl.lib; i++) curl.lib = dlopen(names[i], RTLD_NOW);
    if (!curl.lib) return;
    global_init_fn global_init = (global_init_fn)dlsym(curl.lib, "curl_global_init");
    curl.init = (init_fn)dlsym(curl.lib, "curl_easy_init");
    curl.setopt = (setopt_fn)dlsym(curl.lib, "curl_easy_setopt");
    curl.perform = (perform_fn)dlsym(curl.lib, "curl_easy_perform");
    curl.getinfo = (getinfo_fn)dlsym(curl.lib, "curl_easy_getinfo");
    curl.cleanup = (cleanup_fn)dlsym(curl.lib, "curl_easy_cleanup");
    curl.slist_append = (slist_append_fn)dlsym(curl.lib, "curl_slist_append");
    curl.slist_free = (slist_free_fn)dlsym(curl.lib, "curl_slist_free_all");
    curl.strerror = (strerror_fn)dlsym(curl.lib, "curl_easy_strerror");
    curl.reset = (cleanup_fn)dlsym(curl.lib, "curl_easy_reset");
    curl.send = (send_fn)dlsym(curl.lib, "curl_easy_send");
    curl.recv = (recv_fn)dlsym(curl.lib, "curl_easy_recv");
    if (!global_init || !curl.init || !curl.setopt || !curl.perform || !curl.getinfo || !curl.cleanup ||
        !curl.slist_append || !curl.slist_free || !curl.strerror || !curl.reset || !curl.send || !curl.recv) {
        curl.lib = NULL;
        return;
    }
    global_init(GLOBAL_ALL);
}

int ss_http_available(void) {
    pthread_once(&once, load);
    return curl.lib != NULL;
}

static size_t collect(char *data, size_t size, size_t count, void *user) {
    ss_http_result *r = user;
    size_t n = size * count;
    if (n > r->max_body - r->body_len) {                       // whatever it said about its length
        r->too_large = 1;
        return 0;                                              // ends the request
    }
    unsigned char *grown = realloc(r->body, r->body_len + n + 1);
    if (!grown) return 0;
    memcpy(grown + r->body_len, data, n);
    r->body = grown;
    r->body_len += n;
    r->body[r->body_len] = 0;
    return n;
}

// Where to, and whom to believe.
static void aim(void *h, const char *url, const char *ca_file, long timeout_ms, char *error) {
    curl.setopt(h, OPT_URL, url);
    curl.setopt(h, OPT_NOSIGNAL, 1L);
    curl.setopt(h, OPT_PROXY, "");                             // a private server is never reached through a proxy
    curl.setopt(h, OPT_TIMEOUT_MS, timeout_ms);
    curl.setopt(h, OPT_CONNECTTIMEOUT_MS, timeout_ms);
    curl.setopt(h, OPT_ERRORBUFFER, error);
    curl.setopt(h, OPT_SSL_VERIFYPEER, 1L);
    curl.setopt(h, OPT_SSL_VERIFYHOST, 2L);
    if (ca_file && *ca_file) {
        curl.setopt(h, OPT_CAINFO, ca_file);                    // this certificate and no other
        curl.setopt(h, OPT_CAPATH, (const char *)NULL);
    }
}

static int request_on(void *h, const char *method, const char *url, const char *const *headers, int header_count,
                      const unsigned char *body, size_t body_len, const char *ca_file, long timeout_ms, size_t max_body,
                      ss_http_result *out) {
    memset(out, 0, sizeof *out);
    out->max_body = max_body;
    if (!h) {
        out->curl_code = -1;
        strcpy(out->error, curl.lib ? "libcurl could not start a request" : "libcurl is not available");
        return -1;
    }
    void *list = NULL;
    for (int i = 0; i < header_count; i++) list = curl.slist_append(list, headers[i]);
    list = curl.slist_append(list, "Expect:");                 // no 100-continue round trip
    aim(h, url, ca_file, timeout_ms, out->error);
    curl.setopt(h, OPT_FOLLOWLOCATION, 0L);                    // never follow a redirect
    curl.setopt(h, OPT_HTTPHEADER, list);
    curl.setopt(h, OPT_WRITEFUNCTION, collect);
    curl.setopt(h, OPT_WRITEDATA, out);
    if (strcmp(method, "GET") == 0) {
        curl.setopt(h, OPT_HTTPGET, 1L);
    } else {
        curl.setopt(h, OPT_CUSTOMREQUEST, method);
        if (body) {
            curl.setopt(h, OPT_POSTFIELDSIZE, (long)body_len);
            curl.setopt(h, OPT_POSTFIELDS, (const char *)body);
        }
    }
    int code = curl.perform(h);
    out->curl_code = code;
    if (code == 0) {
        curl.getinfo(h, INFO_RESPONSE_CODE, &out->status);
    } else if (!out->error[0]) {
        strncpy(out->error, curl.strerror(code), sizeof out->error - 1);
    }
    curl.slist_free(list);
    return code;
}

int ss_http_request(const char *method, const char *url, const char *const *headers, int header_count,
                    const unsigned char *body, size_t body_len, const char *ca_file, long timeout_ms, size_t max_body,
                    ss_http_result *out) {
    void *h = ss_http_available() ? curl.init() : NULL;
    int code = request_on(h, method, url, headers, header_count, body, body_len, ca_file, timeout_ms, max_body, out);
    if (h) curl.cleanup(h);
    return code;
}

// ---------------------------------------------------------------- one connection, used by the caller
struct ss_line {
    void *h;
    char error[256];
    long long socket;
};

static const char *shown(void *h) {
    struct certinfo *info = NULL;
    if (curl.getinfo(h, INFO_CERTINFO, &info) != 0 || !info || info->num_of_certs < 1) return NULL;
    for (struct slist *s = info->certinfo[0]; s; s = s->next) {
        if (strncmp(s->data, "Cert:", 5) == 0) return s->data + 5;
    }
    return NULL;
}

ss_line *ss_line_open(const char *url, const char *ca_file, long timeout_ms, int *code, char *error) {
    ss_line *line = ss_http_available() ? calloc(1, sizeof *line) : NULL;
    if (line) line->h = curl.init();
    if (!line || !line->h) {
        free(line);
        *code = -1;
        strcpy(error, "libcurl is not available");
        return NULL;
    }
    aim(line->h, url, ca_file, timeout_ms, line->error);
    curl.setopt(line->h, OPT_CONNECT_ONLY, 1L);
    curl.setopt(line->h, OPT_CERTINFO, 1L);
    curl.setopt(line->h, OPT_SSL_SESSIONID_CACHE, 0L);         // a full handshake, with its certificate
    *code = curl.perform(line->h);
    if (*code == 0) *code = curl.getinfo(line->h, INFO_ACTIVESOCKET, &line->socket);
    if (*code == 0) return line;
    strncpy(error, line->error[0] ? line->error : curl.strerror(*code), 255);
    ss_line_close(line);
    return NULL;
}

const char *ss_line_certificate(ss_line *line) { return shown(line->h); }

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int wait_for(ss_line *line, short what, long until) {
    long left = until - now_ms();
    struct pollfd p = {(int)line->socket, what, 0};
    return left > 0 && poll(&p, 1, (int)left) != 0 ? 0 : E_OPERATION_TIMEDOUT;
}

int ss_line_send(ss_line *line, const unsigned char *data, size_t len, long timeout_ms) {
    long until = now_ms() + timeout_ms;
    while (len) {
        size_t n = 0;
        int code = curl.send(line->h, data, len, &n);
        if (code == E_AGAIN) code = wait_for(line, POLLOUT, until);
        if (code) return code;
        data += n;
        len -= n;
    }
    return 0;
}

long ss_line_receive(ss_line *line, unsigned char *buffer, size_t len, long timeout_ms) {
    long until = now_ms() + timeout_ms;
    while (1) {
        size_t n = 0;
        int code = curl.recv(line->h, buffer, len, &n);
        if (code == 0) return (long)n;
        if (code == E_AGAIN) code = wait_for(line, POLLIN, until);
        if (code) return -code;
    }
}

void ss_line_close(ss_line *line) {
    if (!line) return;
    curl.cleanup(line->h);
    free(line);
}

// ---------------------------------------------------------------- for the tests: a handle that keeps its connection
void *ss_kept_new(void) { return ss_http_available() ? curl.init() : NULL; }

int ss_kept_request(void *kept, const char *method, const char *url, const unsigned char *body, size_t body_len,
                    const char *ca_file, long timeout_ms, size_t max_body, ss_http_result *out) {
    if (kept) {
        curl.reset(kept);                                      // the options go, the connection stays
        curl.setopt(kept, OPT_CERTINFO, 1L);
    }
    return request_on(kept, method, url, NULL, 0, body, body_len, ca_file, timeout_ms, max_body, out);
}

const char *ss_kept_certificate(void *kept) { return shown(kept); }

void ss_kept_free(void *kept) { if (kept) curl.cleanup(kept); }

void ss_http_free(ss_http_result *r) {
    free(r->body);
    r->body = NULL;
    r->body_len = 0;
}

#else

int ss_http_available(void) { return 0; }

int ss_http_request(const char *method, const char *url, const char *const *headers, int header_count,
                    const unsigned char *body, size_t body_len, const char *ca_file, long timeout_ms, size_t max_body,
                    ss_http_result *out) {
    (void)method; (void)url; (void)headers; (void)header_count; (void)body; (void)body_len; (void)ca_file;
    (void)timeout_ms; (void)max_body;
    out->max_body = 0;
    out->too_large = 0;
    out->status = 0;
    out->curl_code = -1;
    out->body = 0;
    out->body_len = 0;
    out->error[0] = 0;
    return -1;
}

void ss_http_free(ss_http_result *r) { (void)r; }

ss_line *ss_line_open(const char *url, const char *ca_file, long timeout_ms, int *code, char *error) {
    (void)url; (void)ca_file; (void)timeout_ms;
    *code = -1;
    error[0] = 0;
    return 0;
}
const char *ss_line_certificate(ss_line *line) { (void)line; return 0; }
int ss_line_send(ss_line *line, const unsigned char *data, size_t len, long timeout_ms) {
    (void)line; (void)data; (void)len; (void)timeout_ms;
    return -1;
}
long ss_line_receive(ss_line *line, unsigned char *buffer, size_t len, long timeout_ms) {
    (void)line; (void)buffer; (void)len; (void)timeout_ms;
    return -1;
}
void ss_line_close(ss_line *line) { (void)line; }
void *ss_kept_new(void) { return 0; }
int ss_kept_request(void *kept, const char *method, const char *url, const unsigned char *body, size_t body_len,
                    const char *ca_file, long timeout_ms, size_t max_body, ss_http_result *out) {
    (void)kept;
    return ss_http_request(method, url, 0, 0, body, body_len, ca_file, timeout_ms, max_body, out);
}
const char *ss_kept_certificate(void *kept) { (void)kept; return 0; }
void ss_kept_free(void *kept) { (void)kept; }

#endif
