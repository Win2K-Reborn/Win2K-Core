#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <wininet.h>

// Zero-CRT Windows 2000 TLS 1.2/1.3 WININET shim (w2kinet.dll)
// Uses OpenSSL 1.1.1 (libssl-1_1.dll) for INTERNET_FLAG_SECURE / https:// requests,
// and forwards plain HTTP and utility calls directly to Win2000 WININET.dll.

#pragma function(memset, memcpy)
void * __cdecl memset(void *p, int v, size_t n) {
    volatile BYTE *b = (volatile BYTE *)p;
    while (n--) *b++ = (BYTE)v;
    return p;
}
void * __cdecl memcpy(void *dst, const void *src, size_t n) {
    BYTE *d = (BYTE *)dst;
    const BYTE *s = (const BYTE *)src;
    while (n--) *d++ = *s++;
    return dst;
}

// ---- Minimal string helpers (no CRT) ----
static int ci_eq_n(const char *a, const char *b, int n) {
    for (int i = 0; i < n; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
        if (ca == 0) return 1;
    }
    return 1;
}

static const char *find_substr(const char *hay, int hay_len, const char *needle) {
    int nlen = lstrlenA(needle);
    if (nlen == 0 || hay_len < nlen) return NULL;
    for (int i = 0; i <= hay_len - nlen; i++) {
        int ok = 1;
        for (int j = 0; j < nlen; j++) {
            if (hay[i + j] != needle[j]) { ok = 0; break; }
        }
        if (ok) return hay + i;
    }
    return NULL;
}

static const char *find_substr_ci(const char *hay, int hay_len, const char *needle) {
    int nlen = lstrlenA(needle);
    if (nlen == 0 || hay_len < nlen) return NULL;
    for (int i = 0; i <= hay_len - nlen; i++) {
        if (ci_eq_n(hay + i, needle, nlen)) return hay + i;
    }
    return NULL;
}

static DWORD parse_dec(const char *s) {
    DWORD v = 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (DWORD)(*s - '0'); s++; }
    return v;
}

static DWORD parse_hex(const char *s, const char **endp) {
    DWORD v = 0;
    while (*s == ' ' || *s == '\t') s++;
    while (1) {
        char c = *s;
        if (c >= '0' && c <= '9') v = (v << 4) | (DWORD)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (DWORD)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (DWORD)(c - 'A' + 10);
        else break;
        s++;
    }
    if (endp) *endp = s;
    return v;
}

// ---- Dynamic OpenSSL 1.1.1 loader ----
typedef void * (__cdecl *PFN_TLS_client_method)(void);
typedef void * (__cdecl *PFN_SSL_CTX_new)(void *);
typedef void * (__cdecl *PFN_SSL_new)(void *);
typedef int    (__cdecl *PFN_SSL_set_fd)(void *, int);
typedef long   (__cdecl *PFN_SSL_ctrl)(void *, int, long, void *);
typedef int    (__cdecl *PFN_SSL_connect)(void *);
typedef int    (__cdecl *PFN_SSL_write)(void *, const void *, int);
typedef int    (__cdecl *PFN_SSL_read)(void *, void *, int);
typedef int    (__cdecl *PFN_SSL_shutdown)(void *);
typedef void   (__cdecl *PFN_SSL_free)(void *);
typedef int    (__cdecl *PFN_OPENSSL_init_ssl)(unsigned __int64, const void *);

static PFN_TLS_client_method p_TLS_client_method = NULL;
static PFN_SSL_CTX_new       p_SSL_CTX_new = NULL;
static PFN_SSL_new           p_SSL_new = NULL;
static PFN_SSL_set_fd        p_SSL_set_fd = NULL;
static PFN_SSL_ctrl          p_SSL_ctrl = NULL;
static PFN_SSL_connect       p_SSL_connect = NULL;
static PFN_SSL_write         p_SSL_write = NULL;
static PFN_SSL_read          p_SSL_read = NULL;
static PFN_SSL_shutdown      p_SSL_shutdown = NULL;
static PFN_SSL_free          p_SSL_free = NULL;
static PFN_OPENSSL_init_ssl  p_OPENSSL_init_ssl = NULL;
static void *g_ssl_ctx = NULL;
static int g_ssl_ready = 0;

static CRITICAL_SECTION g_cs;
static LONG g_inited = 0;

static void ensure_init(void) {
    if (InterlockedCompareExchange(&g_inited, 1, 0) == 0) {
        InitializeCriticalSection(&g_cs);
        InterlockedExchange(&g_inited, 2);
    } else {
        while (g_inited != 2) Sleep(0);
    }
}

static int ensure_ssl(void) {
    if (g_ssl_ready) return g_ssl_ready > 0;
    ensure_init();
    EnterCriticalSection(&g_cs);
    if (!g_ssl_ready) {
        WSADATA wd;
        WSAStartup(0x0202, &wd);
        HMODULE hSsl = LoadLibraryA("libssl-1_1.dll");
        if (hSsl) {
            p_TLS_client_method = (PFN_TLS_client_method)GetProcAddress(hSsl, "TLS_client_method");
            p_SSL_CTX_new       = (PFN_SSL_CTX_new)GetProcAddress(hSsl, "SSL_CTX_new");
            p_SSL_new           = (PFN_SSL_new)GetProcAddress(hSsl, "SSL_new");
            p_SSL_set_fd        = (PFN_SSL_set_fd)GetProcAddress(hSsl, "SSL_set_fd");
            p_SSL_ctrl          = (PFN_SSL_ctrl)GetProcAddress(hSsl, "SSL_ctrl");
            p_SSL_connect       = (PFN_SSL_connect)GetProcAddress(hSsl, "SSL_connect");
            p_SSL_write         = (PFN_SSL_write)GetProcAddress(hSsl, "SSL_write");
            p_SSL_read          = (PFN_SSL_read)GetProcAddress(hSsl, "SSL_read");
            p_SSL_shutdown      = (PFN_SSL_shutdown)GetProcAddress(hSsl, "SSL_shutdown");
            p_SSL_free          = (PFN_SSL_free)GetProcAddress(hSsl, "SSL_free");
            p_OPENSSL_init_ssl  = (PFN_OPENSSL_init_ssl)GetProcAddress(hSsl, "OPENSSL_init_ssl");
            if (p_OPENSSL_init_ssl) p_OPENSSL_init_ssl(0, NULL);
            if (p_TLS_client_method && p_SSL_CTX_new && p_SSL_new && p_SSL_set_fd &&
                p_SSL_connect && p_SSL_write && p_SSL_read && p_SSL_free) {
                g_ssl_ctx = p_SSL_CTX_new(p_TLS_client_method());
                g_ssl_ready = g_ssl_ctx ? 1 : -1;
            } else {
                g_ssl_ready = -1;
            }
        } else {
            g_ssl_ready = -1;
        }
    }
    LeaveCriticalSection(&g_cs);
    return g_ssl_ready > 0;
}

// ---- Handle table ----
#define MAX_OBJS 512
#define TAG_MAGIC 0x57320000UL
#define OBJ_FREE    0
#define OBJ_SESSION 1
#define OBJ_CONNECT 2
#define OBJ_REQUEST 3

typedef struct {
    int type;
    HINTERNET real_h;
    int is_https;
    DWORD flags;
    char ua[160];
    char host[256];
    WORD port;
    char method[16];
    char path[2048];
    char *req_headers;
    DWORD req_headers_len;
    DWORD req_headers_cap;
    DWORD status_code;
    char *resp_headers;
    DWORD resp_headers_len;
    BYTE *resp_body;
    DWORD resp_body_len;
    DWORD resp_read_pos;
} InetObj;

static InetObj g_objs[MAX_OBJS];

static HINTERNET alloc_obj(int type, InetObj **out) {
    ensure_init();
    EnterCriticalSection(&g_cs);
    for (int i = 1; i < MAX_OBJS; i++) {
        if (g_objs[i].type == OBJ_FREE) {
            memset(&g_objs[i], 0, sizeof(InetObj));
            g_objs[i].type = type;
            *out = &g_objs[i];
            LeaveCriticalSection(&g_cs);
            return (HINTERNET)(ULONG_PTR)(TAG_MAGIC | (DWORD)i);
        }
    }
    LeaveCriticalSection(&g_cs);
    return NULL;
}

static InetObj *get_obj(HINTERNET h) {
    ULONG_PTR v = (ULONG_PTR)h;
    if ((v & 0xFFFF0000UL) != TAG_MAGIC) return NULL;
    DWORD idx = (DWORD)(v & 0xFFFFUL);
    if (idx == 0 || idx >= MAX_OBJS) return NULL;
    if (g_objs[idx].type == OBJ_FREE) return NULL;
    return &g_objs[idx];
}

static void append_str(char **buf, DWORD *len, DWORD *cap, const char *s, DWORD slen) {
    if (!s || slen == 0) return;
    HANDLE hHeap = GetProcessHeap();
    if (*len + slen + 1 > *cap) {
        DWORD ncap = (*cap ? *cap * 2 : 1024);
        while (ncap < *len + slen + 1) ncap *= 2;
        char *nb = *buf ? (char *)HeapReAlloc(hHeap, 0, *buf, ncap) : (char *)HeapAlloc(hHeap, 0, ncap);
        if (!nb) return;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, s, slen);
    *len += slen;
    (*buf)[*len] = 0;
}

static void free_obj_buffers(InetObj *o) {
    HANDLE hHeap = GetProcessHeap();
    if (o->req_headers)  { HeapFree(hHeap, 0, o->req_headers);  o->req_headers = NULL; }
    if (o->resp_headers) { HeapFree(hHeap, 0, o->resp_headers); o->resp_headers = NULL; }
    if (o->resp_body)    { HeapFree(hHeap, 0, o->resp_body);    o->resp_body = NULL; }
    o->req_headers_len = o->req_headers_cap = 0;
    o->resp_headers_len = o->resp_body_len = o->resp_read_pos = 0;
}

// ---- Chunked transfer decoding ----
static BYTE *decode_chunked(const BYTE *src, DWORD src_len, DWORD *out_len) {
    HANDLE hHeap = GetProcessHeap();
    BYTE *dst = (BYTE *)HeapAlloc(hHeap, 0, src_len + 16);
    if (!dst) return NULL;
    DWORD dpos = 0, spos = 0;
    while (spos < src_len) {
        const char *endp = NULL;
        DWORD csz = parse_hex((const char *)(src + spos), &endp);
        const char *crlf = find_substr((const char *)(src + spos), (int)(src_len - spos), "\r\n");
        if (!crlf) break;
        spos = (DWORD)((const BYTE *)crlf - src) + 2;
        if (csz == 0) break;
        if (spos + csz > src_len) csz = src_len - spos;
        memcpy(dst + dpos, src + spos, csz);
        dpos += csz;
        spos += csz;
        if (spos + 2 <= src_len && src[spos] == '\r' && src[spos + 1] == '\n') spos += 2;
    }
    dst[dpos] = 0;
    *out_len = dpos;
    return dst;
}

// ---- Core HTTPS request over OpenSSL 1.1.1 ----
static BOOL execute_https(InetObj *req, const char *extra_hdrs, DWORD extra_len, const void *body, DWORD body_len, int redirects_left) {
    char dbg[256];
    wsprintfA(dbg, "[W2KINET] REQ %s https://%s:%u%.80s", req->method, req->host, (unsigned)req->port, req->path);
    OutputDebugStringA(dbg);
    if (!ensure_ssl()) { OutputDebugStringA("[W2KINET] FAIL ensure_ssl"); SetLastError(ERROR_INTERNET_SECURITY_CHANNEL_ERROR); return FALSE; }

    unsigned long ip = inet_addr(req->host);
    if (ip == INADDR_NONE) {
        struct hostent *he = gethostbyname(req->host);
        if (!he || !he->h_addr_list || !he->h_addr_list[0]) {
            OutputDebugStringA("[W2KINET] FAIL dns");
            SetLastError(ERROR_INTERNET_NAME_NOT_RESOLVED);
            return FALSE;
        }
        ip = *(unsigned long *)he->h_addr_list[0];
    }

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { OutputDebugStringA("[W2KINET] FAIL socket"); SetLastError(ERROR_INTERNET_CANNOT_CONNECT); return FALSE; }

    DWORD tv = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(req->port ? req->port : 443);
    sin.sin_addr.s_addr = ip;

    if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        OutputDebugStringA("[W2KINET] FAIL connect");
        closesocket(s);
        SetLastError(ERROR_INTERNET_CANNOT_CONNECT);
        return FALSE;
    }

    void *ssl = p_SSL_new(g_ssl_ctx);
    if (!ssl) { OutputDebugStringA("[W2KINET] FAIL SSL_new"); closesocket(s); SetLastError(ERROR_INTERNET_SECURITY_CHANNEL_ERROR); return FALSE; }
    if (p_SSL_ctrl) p_SSL_ctrl(ssl, 55 /*SSL_CTRL_SET_TLSEXT_HOSTNAME*/, 0, req->host);
    p_SSL_set_fd(ssl, (int)s);
    if (p_SSL_connect(ssl) != 1) {
        OutputDebugStringA("[W2KINET] FAIL SSL_connect");
        p_SSL_free(ssl);
        closesocket(s);
        SetLastError(ERROR_INTERNET_SECURITY_CHANNEL_ERROR);
        return FALSE;
    }

    // Build HTTP/1.1 request
    char *rbuf = NULL;
    DWORD rlen = 0, rcap = 0;
    const char *method = req->method[0] ? req->method : "GET";
    const char *path = req->path[0] ? req->path : "/";
    append_str(&rbuf, &rlen, &rcap, method, (DWORD)lstrlenA(method));
    append_str(&rbuf, &rlen, &rcap, " ", 1);
    append_str(&rbuf, &rlen, &rcap, path, (DWORD)lstrlenA(path));
    append_str(&rbuf, &rlen, &rcap, " HTTP/1.1\r\nHost: ", 17);
    append_str(&rbuf, &rlen, &rcap, req->host, (DWORD)lstrlenA(req->host));
    append_str(&rbuf, &rlen, &rcap, "\r\n", 2);

    int has_ua = 0, has_cookie = 0, has_conn = 0, has_cl = 0;
    if (req->req_headers && req->req_headers_len) {
        if (find_substr_ci(req->req_headers, (int)req->req_headers_len, "User-Agent:")) has_ua = 1;
        if (find_substr_ci(req->req_headers, (int)req->req_headers_len, "Cookie:")) has_cookie = 1;
        if (find_substr_ci(req->req_headers, (int)req->req_headers_len, "Connection:")) has_conn = 1;
        if (find_substr_ci(req->req_headers, (int)req->req_headers_len, "Content-Length:")) has_cl = 1;
    }
    if (extra_hdrs && extra_len) {
        if (find_substr_ci(extra_hdrs, (int)extra_len, "User-Agent:")) has_ua = 1;
        if (find_substr_ci(extra_hdrs, (int)extra_len, "Cookie:")) has_cookie = 1;
        if (find_substr_ci(extra_hdrs, (int)extra_len, "Connection:")) has_conn = 1;
        if (find_substr_ci(extra_hdrs, (int)extra_len, "Content-Length:")) has_cl = 1;
    }

    if (!has_ua) {
        const char *ua = req->ua[0] ? req->ua : "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1)";
        append_str(&rbuf, &rlen, &rcap, "User-Agent: ", 12);
        append_str(&rbuf, &rlen, &rcap, ua, (DWORD)lstrlenA(ua));
        append_str(&rbuf, &rlen, &rcap, "\r\n", 2);
    }
    if (!has_conn) {
        append_str(&rbuf, &rlen, &rcap, "Connection: close\r\n", 19);
    }
    if (body && body_len > 0 && !has_cl) {
        char clbuf[64];
        wsprintfA(clbuf, "Content-Length: %u\r\n", body_len);
        append_str(&rbuf, &rlen, &rcap, clbuf, (DWORD)lstrlenA(clbuf));
    }
    if (!has_cookie && !(req->flags & INTERNET_FLAG_NO_COOKIES)) {
        char url[512], cbuf[2048];
        wsprintfA(url, "https://%s%s", req->host, path);
        DWORD csz = sizeof(cbuf);
        if (InternetGetCookieA(url, NULL, cbuf, &csz) && cbuf[0]) {
            append_str(&rbuf, &rlen, &rcap, "Cookie: ", 8);
            append_str(&rbuf, &rlen, &rcap, cbuf, (DWORD)lstrlenA(cbuf));
            append_str(&rbuf, &rlen, &rcap, "\r\n", 2);
        }
    }
    if (req->req_headers && req->req_headers_len) {
        append_str(&rbuf, &rlen, &rcap, req->req_headers, req->req_headers_len);
        if (rlen >= 2 && (rbuf[rlen - 2] != '\r' || rbuf[rlen - 1] != '\n'))
            append_str(&rbuf, &rlen, &rcap, "\r\n", 2);
    }
    if (extra_hdrs && extra_len) {
        append_str(&rbuf, &rlen, &rcap, extra_hdrs, extra_len);
        if (rlen >= 2 && (rbuf[rlen - 2] != '\r' || rbuf[rlen - 1] != '\n'))
            append_str(&rbuf, &rlen, &rcap, "\r\n", 2);
    }
    append_str(&rbuf, &rlen, &rcap, "\r\n", 2);

    // Send headers
    DWORD sent = 0;
    while (sent < rlen) {
        int n = p_SSL_write(ssl, rbuf + sent, (int)(rlen - sent));
        if (n <= 0) break;
        sent += (DWORD)n;
    }
    HANDLE hHeap = GetProcessHeap();
    if (rbuf) HeapFree(hHeap, 0, rbuf);

    // Send body if any
    if (sent == rlen && body && body_len > 0) {
        DWORD bsent = 0;
        while (bsent < body_len) {
            int n = p_SSL_write(ssl, (const BYTE *)body + bsent, (int)(body_len - bsent));
            if (n <= 0) break;
            bsent += (DWORD)n;
        }
    }

    // Read response, stopping immediately once Content-Length or chunked EOF is reached
    DWORD raw_cap = 16384, raw_len = 0;
    BYTE *raw = (BYTE *)HeapAlloc(hHeap, 0, raw_cap);
    if (!raw) {
        if (p_SSL_shutdown) p_SSL_shutdown(ssl);
        p_SSL_free(ssl);
        closesocket(s);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    int hdr_parsed = 0;
    DWORD parsed_hdr_len = 0;
    int has_content_len = 0;
    DWORD expected_body_len = 0;
    int resp_is_chunked = 0;
    for (;;) {
        if (raw_len + 8192 > raw_cap) {
            raw_cap *= 2;
            BYTE *nr = (BYTE *)HeapReAlloc(hHeap, 0, raw, raw_cap);
            if (!nr) break;
            raw = nr;
        }
        int n = p_SSL_read(ssl, raw + raw_len, 8192);
        if (n <= 0) break;
        raw_len += (DWORD)n;
        raw[raw_len] = 0;

        if (!hdr_parsed) {
            const char *sep0 = find_substr((const char *)raw, (int)raw_len, "\r\n\r\n");
            if (sep0) {
                hdr_parsed = 1;
                parsed_hdr_len = (DWORD)((const BYTE *)sep0 - raw) + 4;
                const char *cl = find_substr_ci((const char *)raw, (int)parsed_hdr_len, "\r\nContent-Length:");
                if (cl) {
                    has_content_len = 1;
                    expected_body_len = parse_dec(cl + 17);
                }
                if (find_substr_ci((const char *)raw, (int)parsed_hdr_len, "Transfer-Encoding: chunked")) {
                    resp_is_chunked = 1;
                }
            }
        }
        if (hdr_parsed) {
            DWORD got_body = raw_len - parsed_hdr_len;
            if (has_content_len && got_body >= expected_body_len) break;
            if (resp_is_chunked && got_body >= 5 &&
                raw[raw_len - 5] == '0' && raw[raw_len - 4] == '\r' && raw[raw_len - 3] == '\n' &&
                raw[raw_len - 2] == '\r' && raw[raw_len - 1] == '\n') break;
        }
    }
    if (p_SSL_shutdown) p_SSL_shutdown(ssl);
    p_SSL_free(ssl);
    closesocket(s);

    if (raw_len == 0) {
        OutputDebugStringA("[W2KINET] FAIL empty_resp");
        HeapFree(hHeap, 0, raw);
        SetLastError(ERROR_INTERNET_CONNECTION_RESET);
        return FALSE;
    }
    raw[raw_len] = 0;

    // Split headers and body
    const char *sep = find_substr((const char *)raw, (int)raw_len, "\r\n\r\n");
    if (!sep) {
        HeapFree(hHeap, 0, raw);
        SetLastError(ERROR_HTTP_INVALID_SERVER_RESPONSE);
        return FALSE;
    }
    DWORD hdr_len = (DWORD)((const BYTE *)sep - raw) + 4;
    DWORD raw_body_len = raw_len - hdr_len;

    if (req->resp_headers) HeapFree(hHeap, 0, req->resp_headers);
    if (req->resp_body) HeapFree(hHeap, 0, req->resp_body);
    req->resp_headers = (char *)HeapAlloc(hHeap, 0, hdr_len + 1);
    memcpy(req->resp_headers, raw, hdr_len);
    req->resp_headers[hdr_len] = 0;
    req->resp_headers_len = hdr_len;

    // Parse status code: "HTTP/1.x NNN ..."
    req->status_code = 200;
    const char *sp = find_substr(req->resp_headers, (int)hdr_len, " ");
    if (sp) req->status_code = parse_dec(sp + 1);

    // Store Set-Cookie headers into WinINet cookie jar so InternetGetCookieW sees them!
    if (!(req->flags & INTERNET_FLAG_NO_COOKIES)) {
        char url[512];
        wsprintfA(url, "https://%s/", req->host);
        const char *p = req->resp_headers;
        const char *end = req->resp_headers + hdr_len;
        while (p < end) {
            const char *eol = find_substr(p, (int)(end - p), "\r\n");
            if (!eol) break;
            if ((eol - p) > 11 && ci_eq_n(p, "Set-Cookie:", 11)) {
                const char *val = p + 11;
                while (val < eol && (*val == ' ' || *val == '\t')) val++;
                int vlen = (int)(eol - val);
                if (vlen > 0 && vlen < 1024) {
                    char ck[1024];
                    memcpy(ck, val, vlen);
                    ck[vlen] = 0;
                    InternetSetCookieA(url, NULL, ck);
                }
            }
            p = eol + 2;
        }
    }

    // Handle redirect if 301/302/303/307 and allowed
    if (redirects_left > 0 && !(req->flags & INTERNET_FLAG_NO_AUTO_REDIRECT) &&
        (req->status_code == 301 || req->status_code == 302 || req->status_code == 303 || req->status_code == 307)) {
        const char *loc = find_substr_ci(req->resp_headers, (int)hdr_len, "\r\nLocation:");
        if (loc) {
            loc += 11;
            while (*loc == ' ' || *loc == '\t') loc++;
            const char *eol = find_substr(loc, (int)(req->resp_headers + hdr_len - loc), "\r\n");
            int llen = eol ? (int)(eol - loc) : lstrlenA(loc);
            if (llen > 0 && llen < 1024) {
                char newurl[1024];
                memcpy(newurl, loc, llen);
                newurl[llen] = 0;
                HeapFree(hHeap, 0, raw);
                if (ci_eq_n(newurl, "https://", 8)) {
                    const char *hstart = newurl + 8;
                    const char *slash = find_substr(hstart, lstrlenA(hstart), "/");
                    int hlen = slash ? (int)(slash - hstart) : lstrlenA(hstart);
                    if (hlen > 0 && hlen < 255) {
                        memcpy(req->host, hstart, hlen);
                        req->host[hlen] = 0;
                        req->port = 443;
                    }
                    lstrcpynA(req->path, slash ? slash : "/", sizeof(req->path));
                    lstrcpyA(req->method, "GET");
                    return execute_https(req, NULL, 0, NULL, 0, redirects_left - 1);
                }
            }
        }
    }

    // Decode chunked body if needed
    int is_chunked = (find_substr_ci(req->resp_headers, (int)hdr_len, "Transfer-Encoding: chunked") != NULL);
    if (is_chunked) {
        req->resp_body = decode_chunked(raw + hdr_len, raw_body_len, &req->resp_body_len);
    } else {
        req->resp_body = (BYTE *)HeapAlloc(hHeap, 0, raw_body_len + 1);
        if (req->resp_body) {
            if (raw_body_len) memcpy(req->resp_body, raw + hdr_len, raw_body_len);
            req->resp_body[raw_body_len] = 0;
            req->resp_body_len = raw_body_len;
        }
    }
    req->resp_read_pos = 0;
    HeapFree(hHeap, 0, raw);
    {
        char dbg[256];
        wsprintfA(dbg, "[W2KINET] %s %s -> %u (%u bytes)", req->method, req->host, req->status_code, req->resp_body_len);
        OutputDebugStringA(dbg);
    }
    return TRUE;
}

// ---- Exported WININET shims ----
HINTERNET WINAPI W2K_InternetOpenA(LPCSTR lpszAgent, DWORD dwAccessType, LPCSTR lpszProxy, LPCSTR lpszProxyBypass, DWORD dwFlags) {
    HINTERNET real_h = InternetOpenA(lpszAgent, dwAccessType, lpszProxy, lpszProxyBypass, dwFlags);
    if (!real_h) return NULL;
    InetObj *o = NULL;
    HINTERNET th = alloc_obj(OBJ_SESSION, &o);
    if (!th) return real_h;
    o->real_h = real_h;
    if (lpszAgent) lstrcpynA(o->ua, lpszAgent, sizeof(o->ua));
    return th;
}

HINTERNET WINAPI W2K_InternetOpenW(LPCWSTR lpszAgent, DWORD dwAccessType, LPCWSTR lpszProxy, LPCWSTR lpszProxyBypass, DWORD dwFlags) {
    HINTERNET real_h = InternetOpenW(lpszAgent, dwAccessType, lpszProxy, lpszProxyBypass, dwFlags);
    if (!real_h) return NULL;
    InetObj *o = NULL;
    HINTERNET th = alloc_obj(OBJ_SESSION, &o);
    if (!th) return real_h;
    o->real_h = real_h;
    if (lpszAgent) WideCharToMultiByte(CP_ACP, 0, lpszAgent, -1, o->ua, sizeof(o->ua), NULL, NULL);
    return th;
}

HINTERNET WINAPI W2K_InternetConnectA(HINTERNET hInternet, LPCSTR lpszServerName, INTERNET_PORT nServerPort, LPCSTR lpszUserName, LPCSTR lpszPassword, DWORD dwService, DWORD dwFlags, DWORD_PTR dwContext) {
    InetObj *sess = get_obj(hInternet);
    HINTERNET real_sess = sess ? sess->real_h : hInternet;
    HINTERNET real_c = InternetConnectA(real_sess, lpszServerName, nServerPort, lpszUserName, lpszPassword, dwService, dwFlags, dwContext);
    InetObj *o = NULL;
    HINTERNET th = alloc_obj(OBJ_CONNECT, &o);
    if (!th) return real_c;
    o->real_h = real_c;
    if (sess) lstrcpynA(o->ua, sess->ua, sizeof(o->ua));
    if (lpszServerName) lstrcpynA(o->host, lpszServerName, sizeof(o->host));
    o->port = nServerPort;
    return th;
}

HINTERNET WINAPI W2K_InternetConnectW(HINTERNET hInternet, LPCWSTR lpszServerName, INTERNET_PORT nServerPort, LPCWSTR lpszUserName, LPCWSTR lpszPassword, DWORD dwService, DWORD dwFlags, DWORD_PTR dwContext) {
    InetObj *sess = get_obj(hInternet);
    HINTERNET real_sess = sess ? sess->real_h : hInternet;
    HINTERNET real_c = InternetConnectW(real_sess, lpszServerName, nServerPort, lpszUserName, lpszPassword, dwService, dwFlags, dwContext);
    InetObj *o = NULL;
    HINTERNET th = alloc_obj(OBJ_CONNECT, &o);
    if (!th) return real_c;
    o->real_h = real_c;
    if (sess) lstrcpynA(o->ua, sess->ua, sizeof(o->ua));
    if (lpszServerName) WideCharToMultiByte(CP_ACP, 0, lpszServerName, -1, o->host, sizeof(o->host), NULL, NULL);
    o->port = nServerPort;
    return th;
}

HINTERNET WINAPI W2K_HttpOpenRequestA(HINTERNET hConnect, LPCSTR lpszVerb, LPCSTR lpszObjectName, LPCSTR lpszVersion, LPCSTR lpszReferrer, LPCSTR *lplpszAcceptTypes, DWORD dwFlags, DWORD_PTR dwContext) {
    InetObj *conn = get_obj(hConnect);
    if (conn && ((dwFlags & INTERNET_FLAG_SECURE) || conn->port == 443)) {
        InetObj *o = NULL;
        HINTERNET th = alloc_obj(OBJ_REQUEST, &o);
        if (!th) return NULL;
        o->is_https = 1;
        o->flags = dwFlags;
        lstrcpynA(o->ua, conn->ua, sizeof(o->ua));
        lstrcpynA(o->host, conn->host, sizeof(o->host));
        o->port = conn->port ? conn->port : 443;
        lstrcpynA(o->method, (lpszVerb && lpszVerb[0]) ? lpszVerb : "GET", sizeof(o->method));
        lstrcpynA(o->path, (lpszObjectName && lpszObjectName[0]) ? lpszObjectName : "/", sizeof(o->path));
        if (lpszReferrer && lpszReferrer[0]) {
            append_str(&o->req_headers, &o->req_headers_len, &o->req_headers_cap, "Referer: ", 9);
            append_str(&o->req_headers, &o->req_headers_len, &o->req_headers_cap, lpszReferrer, (DWORD)lstrlenA(lpszReferrer));
            append_str(&o->req_headers, &o->req_headers_len, &o->req_headers_cap, "\r\n", 2);
        }
        return th;
    }
    return HttpOpenRequestA(conn ? conn->real_h : hConnect, lpszVerb, lpszObjectName, lpszVersion, lpszReferrer, lplpszAcceptTypes, dwFlags, dwContext);
}

HINTERNET WINAPI W2K_HttpOpenRequestW(HINTERNET hConnect, LPCWSTR lpszVerb, LPCWSTR lpszObjectName, LPCWSTR lpszVersion, LPCWSTR lpszReferrer, LPCWSTR *lplpszAcceptTypes, DWORD dwFlags, DWORD_PTR dwContext) {
    InetObj *conn = get_obj(hConnect);
    if (conn && ((dwFlags & INTERNET_FLAG_SECURE) || conn->port == 443)) {
        InetObj *o = NULL;
        HINTERNET th = alloc_obj(OBJ_REQUEST, &o);
        if (!th) return NULL;
        o->is_https = 1;
        o->flags = dwFlags;
        lstrcpynA(o->ua, conn->ua, sizeof(o->ua));
        lstrcpynA(o->host, conn->host, sizeof(o->host));
        o->port = conn->port ? conn->port : 443;
        if (lpszVerb && lpszVerb[0]) WideCharToMultiByte(CP_ACP, 0, lpszVerb, -1, o->method, sizeof(o->method), NULL, NULL);
        else lstrcpyA(o->method, "GET");
        if (lpszObjectName && lpszObjectName[0]) WideCharToMultiByte(CP_ACP, 0, lpszObjectName, -1, o->path, sizeof(o->path), NULL, NULL);
        else lstrcpyA(o->path, "/");
        if (lpszReferrer && lpszReferrer[0]) {
            char ref[512];
            WideCharToMultiByte(CP_ACP, 0, lpszReferrer, -1, ref, sizeof(ref), NULL, NULL);
            append_str(&o->req_headers, &o->req_headers_len, &o->req_headers_cap, "Referer: ", 9);
            append_str(&o->req_headers, &o->req_headers_len, &o->req_headers_cap, ref, (DWORD)lstrlenA(ref));
            append_str(&o->req_headers, &o->req_headers_len, &o->req_headers_cap, "\r\n", 2);
        }
        return th;
    }
    return HttpOpenRequestW(conn ? conn->real_h : hConnect, lpszVerb, lpszObjectName, lpszVersion, lpszReferrer, lplpszAcceptTypes, dwFlags, dwContext);
}

BOOL WINAPI W2K_HttpAddRequestHeadersA(HINTERNET hRequest, LPCSTR lpszHeaders, DWORD dwHeadersLength, DWORD dwModifiers) {
    InetObj *o = get_obj(hRequest);
    if (o && o->is_https) {
        if (lpszHeaders) {
            DWORD len = (dwHeadersLength == (DWORD)-1) ? (DWORD)lstrlenA(lpszHeaders) : dwHeadersLength;
            append_str(&o->req_headers, &o->req_headers_len, &o->req_headers_cap, lpszHeaders, len);
        }
        return TRUE;
    }
    return HttpAddRequestHeadersA(o ? o->real_h : hRequest, lpszHeaders, dwHeadersLength, dwModifiers);
}

BOOL WINAPI W2K_HttpAddRequestHeadersW(HINTERNET hRequest, LPCWSTR lpszHeaders, DWORD dwHeadersLength, DWORD dwModifiers) {
    InetObj *o = get_obj(hRequest);
    if (o && o->is_https) {
        if (lpszHeaders) {
            int wlen = (dwHeadersLength == (DWORD)-1) ? -1 : (int)dwHeadersLength;
            char buf[2048];
            int n = WideCharToMultiByte(CP_ACP, 0, lpszHeaders, wlen, buf, sizeof(buf) - 1, NULL, NULL);
            if (n > 0) {
                if (wlen == -1 && n > 0 && buf[n - 1] == 0) n--;
                append_str(&o->req_headers, &o->req_headers_len, &o->req_headers_cap, buf, (DWORD)n);
            }
        }
        return TRUE;
    }
    return HttpAddRequestHeadersW(o ? o->real_h : hRequest, lpszHeaders, dwHeadersLength, dwModifiers);
}

BOOL WINAPI W2K_HttpSendRequestA(HINTERNET hRequest, LPCSTR lpszHeaders, DWORD dwHeadersLength, LPVOID lpOptional, DWORD dwOptionalLength) {
    InetObj *o = get_obj(hRequest);
    if (o && o->is_https) {
        DWORD hlen = (lpszHeaders && dwHeadersLength == (DWORD)-1) ? (DWORD)lstrlenA(lpszHeaders) : dwHeadersLength;
        return execute_https(o, lpszHeaders, hlen, lpOptional, dwOptionalLength, 5);
    }
    return HttpSendRequestA(o ? o->real_h : hRequest, lpszHeaders, dwHeadersLength, lpOptional, dwOptionalLength);
}

BOOL WINAPI W2K_HttpSendRequestW(HINTERNET hRequest, LPCWSTR lpszHeaders, DWORD dwHeadersLength, LPVOID lpOptional, DWORD dwOptionalLength) {
    InetObj *o = get_obj(hRequest);
    if (o && o->is_https) {
        char buf[2048];
        DWORD hlen = 0;
        if (lpszHeaders) {
            int wlen = (dwHeadersLength == (DWORD)-1) ? -1 : (int)dwHeadersLength;
            int n = WideCharToMultiByte(CP_ACP, 0, lpszHeaders, wlen, buf, sizeof(buf) - 1, NULL, NULL);
            if (n > 0) { if (wlen == -1 && buf[n - 1] == 0) n--; hlen = (DWORD)n; }
        }
        return execute_https(o, hlen ? buf : NULL, hlen, lpOptional, dwOptionalLength, 5);
    }
    return HttpSendRequestW(o ? o->real_h : hRequest, lpszHeaders, dwHeadersLength, lpOptional, dwOptionalLength);
}

HINTERNET WINAPI W2K_InternetOpenUrlW(HINTERNET hInternet, LPCWSTR lpszUrl, LPCWSTR lpszHeaders, DWORD dwHeadersLength, DWORD dwFlags, DWORD_PTR dwContext) {
    InetObj *sess = get_obj(hInternet);
    char url[1024];
    url[0] = 0;
    if (lpszUrl) WideCharToMultiByte(CP_ACP, 0, lpszUrl, -1, url, sizeof(url), NULL, NULL);
    if (ci_eq_n(url, "https://", 8)) {
        InetObj *o = NULL;
        HINTERNET th = alloc_obj(OBJ_REQUEST, &o);
        if (!th) return NULL;
        o->is_https = 1;
        o->flags = dwFlags | INTERNET_FLAG_SECURE;
        if (sess) lstrcpynA(o->ua, sess->ua, sizeof(o->ua));
        const char *hstart = url + 8;
        const char *slash = find_substr(hstart, lstrlenA(hstart), "/");
        int hlen = slash ? (int)(slash - hstart) : lstrlenA(hstart);
        if (hlen > 0 && hlen < 255) {
            memcpy(o->host, hstart, hlen);
            o->host[hlen] = 0;
        }
        // Check optional :port
        o->port = 443;
        for (int i = 0; o->host[i]; i++) {
            if (o->host[i] == ':') {
                o->host[i] = 0;
                o->port = (WORD)parse_dec(o->host + i + 1);
                break;
            }
        }
        lstrcpyA(o->method, "GET");
        lstrcpynA(o->path, slash ? slash : "/", sizeof(o->path));
        char hbuf[1024];
        DWORD hlen_b = 0;
        if (lpszHeaders) {
            int wlen = (dwHeadersLength == (DWORD)-1) ? -1 : (int)dwHeadersLength;
            int n = WideCharToMultiByte(CP_ACP, 0, lpszHeaders, wlen, hbuf, sizeof(hbuf) - 1, NULL, NULL);
            if (n > 0) { if (wlen == -1 && hbuf[n - 1] == 0) n--; hlen_b = (DWORD)n; }
        }
        if (!execute_https(o, hlen_b ? hbuf : NULL, hlen_b, NULL, 0, 5)) {
            free_obj_buffers(o);
            o->type = OBJ_FREE;
            return NULL;
        }
        return th;
    }
    return InternetOpenUrlW(sess ? sess->real_h : hInternet, lpszUrl, lpszHeaders, dwHeadersLength, dwFlags, dwContext);
}

static BOOL find_resp_header(const InetObj *o, const char *name, char *out, DWORD out_cap) {
    if (!o->resp_headers) return FALSE;
    int nlen = lstrlenA(name);
    const char *p = o->resp_headers;
    const char *end = o->resp_headers + o->resp_headers_len;
    while (p < end) {
        const char *eol = find_substr(p, (int)(end - p), "\r\n");
        if (!eol) break;
        if ((eol - p) > nlen + 1 && ci_eq_n(p, name, nlen) && p[nlen] == ':') {
            const char *val = p + nlen + 1;
            while (val < eol && (*val == ' ' || *val == '\t')) val++;
            DWORD vlen = (DWORD)(eol - val);
            if (vlen >= out_cap) vlen = out_cap - 1;
            memcpy(out, val, vlen);
            out[vlen] = 0;
            return TRUE;
        }
        p = eol + 2;
    }
    return FALSE;
}

BOOL WINAPI W2K_HttpQueryInfoA(HINTERNET hRequest, DWORD dwInfoLevel, LPVOID lpBuffer, LPDWORD lpdwBufferLength, LPDWORD lpdwIndex) {
    InetObj *o = get_obj(hRequest);
    if (!o || !o->is_https) return HttpQueryInfoA(o ? o->real_h : hRequest, dwInfoLevel, lpBuffer, lpdwBufferLength, lpdwIndex);
    if (!lpdwBufferLength) return FALSE;

    DWORD base = dwInfoLevel & 0xFFFF;
    BOOL as_num = (dwInfoLevel & HTTP_QUERY_FLAG_NUMBER) != 0;
    char val[2048];
    val[0] = 0;

    if (base == HTTP_QUERY_STATUS_CODE) {
        if (as_num) {
            if (*lpdwBufferLength < 4) { *lpdwBufferLength = 4; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            *(DWORD *)lpBuffer = o->status_code;
            *lpdwBufferLength = 4;
            return TRUE;
        }
        wsprintfA(val, "%u", o->status_code);
    } else if (base == HTTP_QUERY_CONTENT_LENGTH) {
        if (as_num) {
            if (*lpdwBufferLength < 4) { *lpdwBufferLength = 4; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            *(DWORD *)lpBuffer = o->resp_body_len;
            *lpdwBufferLength = 4;
            return TRUE;
        }
        wsprintfA(val, "%u", o->resp_body_len);
    } else if (base == HTTP_QUERY_RAW_HEADERS_CRLF || base == HTTP_QUERY_RAW_HEADERS) {
        if (!o->resp_headers) { SetLastError(ERROR_HTTP_HEADER_NOT_FOUND); return FALSE; }
        DWORD need = o->resp_headers_len + 1;
        if (!lpBuffer || *lpdwBufferLength < need) { *lpdwBufferLength = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(lpBuffer, o->resp_headers, o->resp_headers_len + 1);
        *lpdwBufferLength = o->resp_headers_len;
        return TRUE;
    } else if (base == HTTP_QUERY_CONTENT_TYPE) {
        if (!find_resp_header(o, "Content-Type", val, sizeof(val))) { SetLastError(ERROR_HTTP_HEADER_NOT_FOUND); return FALSE; }
    } else if (base == HTTP_QUERY_LOCATION) {
        if (!find_resp_header(o, "Location", val, sizeof(val))) { SetLastError(ERROR_HTTP_HEADER_NOT_FOUND); return FALSE; }
    } else if (base == HTTP_QUERY_SET_COOKIE) {
        if (!find_resp_header(o, "Set-Cookie", val, sizeof(val))) { SetLastError(ERROR_HTTP_HEADER_NOT_FOUND); return FALSE; }
    } else if (base == HTTP_QUERY_CUSTOM && lpBuffer) {
        char hname[128];
        lstrcpynA(hname, (const char *)lpBuffer, sizeof(hname));
        if (!find_resp_header(o, hname, val, sizeof(val))) { SetLastError(ERROR_HTTP_HEADER_NOT_FOUND); return FALSE; }
    } else {
        SetLastError(ERROR_HTTP_HEADER_NOT_FOUND);
        return FALSE;
    }

    DWORD len = (DWORD)lstrlenA(val);
    if (!lpBuffer || *lpdwBufferLength < len + 1) {
        *lpdwBufferLength = len + 1;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memcpy(lpBuffer, val, len + 1);
    *lpdwBufferLength = len;
    return TRUE;
}

BOOL WINAPI W2K_HttpQueryInfoW(HINTERNET hRequest, DWORD dwInfoLevel, LPVOID lpBuffer, LPDWORD lpdwBufferLength, LPDWORD lpdwIndex) {
    InetObj *o = get_obj(hRequest);
    if (!o || !o->is_https) return HttpQueryInfoW(o ? o->real_h : hRequest, dwInfoLevel, lpBuffer, lpdwBufferLength, lpdwIndex);
    if (!lpdwBufferLength) return FALSE;
    if (dwInfoLevel & HTTP_QUERY_FLAG_NUMBER) {
        return W2K_HttpQueryInfoA(hRequest, dwInfoLevel, lpBuffer, lpdwBufferLength, lpdwIndex);
    }
    char abuf[2048];
    if ((dwInfoLevel & 0xFFFF) == HTTP_QUERY_CUSTOM && lpBuffer) {
        WideCharToMultiByte(CP_ACP, 0, (LPCWSTR)lpBuffer, -1, abuf, sizeof(abuf), NULL, NULL);
    }
    DWORD alen = sizeof(abuf);
    if (!W2K_HttpQueryInfoA(hRequest, dwInfoLevel, abuf, &alen, lpdwIndex)) return FALSE;
    int wchars = MultiByteToWideChar(CP_ACP, 0, abuf, -1, NULL, 0);
    DWORD need_bytes = (DWORD)wchars * 2;
    if (!lpBuffer || *lpdwBufferLength < need_bytes) {
        *lpdwBufferLength = need_bytes;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    MultiByteToWideChar(CP_ACP, 0, abuf, -1, (LPWSTR)lpBuffer, wchars);
    *lpdwBufferLength = (DWORD)(wchars - 1) * 2;
    return TRUE;
}

BOOL WINAPI W2K_InternetReadFile(HINTERNET hFile, LPVOID lpBuffer, DWORD dwNumberOfBytesToRead, LPDWORD lpdwNumberOfBytesRead) {
    InetObj *o = get_obj(hFile);
    if (!o || !o->is_https) return InternetReadFile(o ? o->real_h : hFile, lpBuffer, dwNumberOfBytesToRead, lpdwNumberOfBytesRead);
    if (!lpdwNumberOfBytesRead) return FALSE;
    DWORD avail = (o->resp_read_pos < o->resp_body_len) ? (o->resp_body_len - o->resp_read_pos) : 0;
    DWORD n = (dwNumberOfBytesToRead < avail) ? dwNumberOfBytesToRead : avail;
    if (n > 0 && lpBuffer && o->resp_body) {
        memcpy(lpBuffer, o->resp_body + o->resp_read_pos, n);
        o->resp_read_pos += n;
    }
    *lpdwNumberOfBytesRead = n;
    return TRUE;
}

BOOL WINAPI W2K_InternetQueryDataAvailable(HINTERNET hFile, LPDWORD lpdwNumberOfBytesAvailable, DWORD dwFlags, DWORD_PTR dwContext) {
    InetObj *o = get_obj(hFile);
    if (!o || !o->is_https) return InternetQueryDataAvailable(o ? o->real_h : hFile, lpdwNumberOfBytesAvailable, dwFlags, dwContext);
    if (lpdwNumberOfBytesAvailable) {
        *lpdwNumberOfBytesAvailable = (o->resp_read_pos < o->resp_body_len) ? (o->resp_body_len - o->resp_read_pos) : 0;
    }
    return TRUE;
}

BOOL WINAPI W2K_InternetSetOptionW(HINTERNET hInternet, DWORD dwOption, LPVOID lpBuffer, DWORD dwBufferLength) {
    InetObj *o = get_obj(hInternet);
    if (o && o->is_https) return TRUE;
    return InternetSetOptionW(o ? o->real_h : hInternet, dwOption, lpBuffer, dwBufferLength);
}

BOOL WINAPI W2K_InternetQueryOptionW(HINTERNET hInternet, DWORD dwOption, LPVOID lpBuffer, LPDWORD lpdwBufferLength) {
    InetObj *o = get_obj(hInternet);
    if (o && o->is_https) {
        if (dwOption == INTERNET_OPTION_URL && lpBuffer && lpdwBufferLength) {
            char u[512];
            wsprintfA(u, "https://%s%s", o->host, o->path);
            int w = MultiByteToWideChar(CP_ACP, 0, u, -1, NULL, 0);
            if (*lpdwBufferLength < (DWORD)w * 2) { *lpdwBufferLength = (DWORD)w * 2; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
            MultiByteToWideChar(CP_ACP, 0, u, -1, (LPWSTR)lpBuffer, w);
            *lpdwBufferLength = (DWORD)(w - 1) * 2;
            return TRUE;
        }
        return FALSE;
    }
    return InternetQueryOptionW(o ? o->real_h : hInternet, dwOption, lpBuffer, lpdwBufferLength);
}

BOOL WINAPI W2K_InternetCloseHandle(HINTERNET hInternet) {
    InetObj *o = get_obj(hInternet);
    if (!o) return InternetCloseHandle(hInternet);
    HINTERNET rh = o->real_h;
    free_obj_buffers(o);
    o->type = OBJ_FREE;
    if (rh) InternetCloseHandle(rh);
    return TRUE;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE hInst, DWORD reason, LPVOID reserved) {
    (void)hInst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hInst);
        ensure_init();
    }
    return TRUE;
}
