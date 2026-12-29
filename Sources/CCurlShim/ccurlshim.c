#include "ccurlshim.h"

#if defined(__linux__)

#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

// The few libcurl names and numbers used here (curl/curl.h; stable ABI).
enum {
    OPT_WRITEDATA = 10001, OPT_URL = 10002, OPT_ERRORBUFFER = 10010, OPT_POSTFIELDS = 10015,
    OPT_HTTPHEADER = 10023, OPT_CUSTOMREQUEST = 10036, OPT_CAINFO = 10065, OPT_CAPATH = 10097,
    OPT_WRITEFUNCTION = 20011, OPT_POSTFIELDSIZE = 60, OPT_SSL_VERIFYPEER = 64, OPT_HTTPGET = 80,
    OPT_SSL_VERIFYHOST = 81, OPT_FOLLOWLOCATION = 52, OPT_NOSIGNAL = 99, OPT_TIMEOUT_MS = 155,
    OPT_CONNECTTIMEOUT_MS = 156, OPT_PROXY = 10004,
    INFO_RESPONSE_CODE = 0x200000 + 2,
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
    if (!global_init || !curl.init || !curl.setopt || !curl.perform || !curl.getinfo || !curl.cleanup ||
        !curl.slist_append || !curl.slist_free || !curl.strerror) {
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

int ss_http_request(const char *method, const char *url, const char *const *headers, int header_count,
                    const unsigned char *body, size_t body_len, const char *ca_file, long timeout_ms, size_t max_body,
                    ss_http_result *out) {
    memset(out, 0, sizeof *out);
    out->max_body = max_body;
    if (!ss_http_available()) {
        out->curl_code = -1;
        strcpy(out->error, "libcurl is not available");
        return -1;
    }
    void *h = curl.init();
    if (!h) {
        out->curl_code = -1;
        strcpy(out->error, "libcurl could not start a request");
        return -1;
    }
    void *list = NULL;
    for (int i = 0; i < header_count; i++) list = curl.slist_append(list, headers[i]);
    list = curl.slist_append(list, "Expect:");                 // no 100-continue round trip
    curl.setopt(h, OPT_URL, url);
    curl.setopt(h, OPT_NOSIGNAL, 1L);
    curl.setopt(h, OPT_PROXY, "");                             // a private server is never reached through a proxy
    curl.setopt(h, OPT_FOLLOWLOCATION, 0L);                    // never follow a redirect
    curl.setopt(h, OPT_TIMEOUT_MS, timeout_ms);
    curl.setopt(h, OPT_CONNECTTIMEOUT_MS, timeout_ms);
    curl.setopt(h, OPT_ERRORBUFFER, out->error);
    curl.setopt(h, OPT_HTTPHEADER, list);
    curl.setopt(h, OPT_WRITEFUNCTION, collect);
    curl.setopt(h, OPT_WRITEDATA, out);
    curl.setopt(h, OPT_SSL_VERIFYPEER, 1L);
    curl.setopt(h, OPT_SSL_VERIFYHOST, 2L);
    if (ca_file && *ca_file) {
        curl.setopt(h, OPT_CAINFO, ca_file);                    // this certificate and no other
        curl.setopt(h, OPT_CAPATH, (const char *)NULL);
    }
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
    curl.cleanup(h);
    return code;
}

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

#endif
