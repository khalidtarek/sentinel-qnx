/* dashd - read-only HTTP/1.0 dashboard server for the vehicle.
 *
 *   dashd [-l 0.0.0.0:8088] [-w /mydata/sentinel/www] [-s state_dir] [-T cert.pem,key.pem -A auth-file]
 *
 * -T serves HTTPS (TLS 1.2 or 1.3, hybrid post-quantum key exchange preferred); -A requires a login (HTTP Basic against a
 * salted PBKDF2 hash, then a session cookie) and is accepted only with -T: a password must not cross the network in the clear.
 * GET/HEAD only. Serves www/ and the JSON files the daemons write into the
 * state dir. It never writes anything (requirement DASH-3, architecture
 * invariant 3). Single-threaded: one request per connection, 2 s header timeout.
 * Routing lives in dash_core.c (unit-tested). */
#include "dash_core.h"
#include "sq_common.h"
#include <arpa/inet.h>
#include "dash_auth.h"
#include <errno.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#define REQ_MAX 2048

static volatile sig_atomic_t g_stop;
static void on_sig(int s) { (void)s; g_stop = 1; }
static const char *g_www = "original/apps/dashboard/www";

typedef struct { int fd; SSL *ssl; } conn;
static SSL_CTX *g_ctx; static dash_cred g_cred; static int g_auth;
static char g_set_cookie[200];          /* sent with the next response, once */
#define SESSIONS 16
#define SESSION_MS (8ULL * 3600 * 1000)
static struct { char tok[33]; uint64_t until; } g_sess[SESSIONS]; static int g_sess_next;

static ssize_t conn_read(conn *c, void *b, size_t n) { return c->ssl ? SSL_read(c->ssl, b, (int)n) : recv(c->fd, b, n, 0); }
static void send_all(conn *c, const void *b, size_t n) {
    const char *p = b;
    while (n) { ssize_t w = c->ssl ? SSL_write(c->ssl, p, (int)n) : send(c->fd, p, n, 0); if (w <= 0) return; p += w; n -= (size_t)w; }
}
static int header_value(const char *req, const char *name, char *out, size_t n) {
    size_t ln = strlen(name);
    for (const char *l = strchr(req, '\n'); l; l = strchr(l + 1, '\n')) {
        if (strncasecmp(l + 1, name, ln) || l[1 + ln] != ':') continue;
        const char *v = l + 2 + ln; while (*v == ' ') v++;
        size_t k = strcspn(v, "\r\n"); if (k >= n) return 0;
        memcpy(out, v, k); out[k] = 0; return 1;
    }
    return 0;
}
static int session_ok(const char *cookie) {
    const char *p = strstr(cookie, "sq_session="); if (!p) return 0; p += 11;
    char t[33]; size_t k = strspn(p, "0123456789abcdef"); if (k != 32) return 0; memcpy(t, p, 32); t[32] = 0;
    uint64_t now = sq_now_ms(); int ok = 0;
    for (int i = 0; i < SESSIONS; i++) if (g_sess[i].until > now && CRYPTO_memcmp(g_sess[i].tok, t, 32) == 0) ok = 1;
    return ok;
}
static void session_new(void) {
    char t[40]; if (dash_auth_token(t, sizeof t)) return;
    int i = g_sess_next++ % SESSIONS; memcpy(g_sess[i].tok, t, 33); g_sess[i].until = sq_now_ms() + SESSION_MS;
    snprintf(g_set_cookie, sizeof g_set_cookie, "Set-Cookie: sq_session=%s; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800\r\n", t);
}

static void respond(conn *c, int head_only, int status, const char *ctype, const void *body, size_t len, int missing) {
    const char *reason = status == 200 ? "OK" : status == 400 ? "Bad Request" : status == 401 ? "Unauthorized" : status == 404 ? "Not Found"
                       : status == 405 ? "Method Not Allowed" : status == 431 ? "Request Header Fields Too Large" : "Error";
    char h[900];
    int n = snprintf(h, sizeof h,
        "HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'\r\n%s%s%s%s%sConnection: close\r\n\r\n",
        status, reason, ctype, len, status == 405 ? "Allow: GET, HEAD\r\n" : "", missing ? "X-Sq-Missing: 1\r\n" : "",
        c->ssl ? "Strict-Transport-Security: max-age=31536000\r\n" : "",
        status == 401 ? "WWW-Authenticate: Basic realm=\"Sentinel-QNX\", charset=\"UTF-8\"\r\n" : "", g_set_cookie);
    g_set_cookie[0] = 0;
    send_all(c, h, (size_t)n);
    if (!head_only && len) send_all(c, body, len);
}

static void respond_json_error(conn *c, int head, int status) {
    const char *b = status == 401 ? "{\"error\":\"login required\"}" : status == 405 ? "{\"error\":\"read-only\"}" : status == 400 ? "{\"error\":\"bad request\"}" : "{\"error\":\"not found\"}";
    respond(c, head, status, "application/json", b, strlen(b), 0);
}

/* read the last DASH_TAIL_BYTES of a file */
static char *read_tail(const char *path, size_t *len) {
    int fd = open(path, O_RDONLY); if (fd < 0) return NULL;
    struct stat st; if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { close(fd); return NULL; }
    off_t off = st.st_size > DASH_TAIL_BYTES ? st.st_size - DASH_TAIL_BYTES : 0;
    size_t want = (size_t)(st.st_size - off);
    char *b = malloc(want + 1); if (!b) { close(fd); return NULL; }
    if (lseek(fd, off, SEEK_SET) < 0) { free(b); close(fd); return NULL; }
    size_t got = 0; ssize_t r;
    while (got < want && (r = read(fd, b + got, want - got)) > 0) got += (size_t)r;
    close(fd); b[got] = 0; *len = got; return b;
}

static void handle(conn *c) {
    char req[REQ_MAX + 1]; size_t n = 0;
    uint64_t deadline = sq_now_ms() + 2000;      /* the socket has a 2 s receive timeout as well */
    while (n < REQ_MAX) {
        if ((int64_t)(deadline - sq_now_ms()) <= 0) return;
        ssize_t r = conn_read(c, req + n, REQ_MAX - n); if (r <= 0) return;
        n += (size_t)r; req[n] = 0;
        if (strstr(req, "\r\n\r\n") || strstr(req, "\n\n")) break;
    }
    if (n >= REQ_MAX && !strstr(req, "\r\n\r\n")) { respond(c, 0, 431, "text/plain", "", 0, 0); return; }

    char method[8], target[512];
    if (sscanf(req, "%7s %511s", method, target) != 2) { respond_json_error(c, 0, 400); return; }
    int head = !strcmp(method, "HEAD");
    if (g_auth) {                       /* nothing at all is served without a login */
        char v[700]; int ok = 0, fresh = 0;
        if (header_value(req, "Cookie", v, sizeof v)) ok = session_ok(v);
        if (!ok && header_value(req, "Authorization", v, sizeof v)) {
            char u[DASH_USER_MAX], pw[DASH_PASS_MAX];
            if (!dash_auth_basic(v, u, sizeof u, pw, sizeof pw) && dash_auth_check(&g_cred, u, pw)) { ok = 1; fresh = 1; }
            else LOGW("dashboard login refused");
        }
        if (!ok) { respond_json_error(c, head, 401); return; }
        if (fresh) session_new();
    }
    dash_route_t rt; dash_route(method, target, &rt);
    char path[600];
    switch (rt.kind) {
    case DASH_STATIC: {
        snprintf(path, sizeof path, "%s/%s", g_www, rt.name);
        size_t len; unsigned char *b = sq_read_file(path, &len);
        if (!b) { respond_json_error(c, head, 404); return; }
        respond(c, head, 200, dash_content_type(rt.name), b, len, 0); free(b); return;
    }
    case DASH_SNAPSHOT: {
        snprintf(path, sizeof path, "%s/%s.json", sq_state_dir(), rt.name);
        size_t len; unsigned char *b = sq_read_file(path, &len);
        if (!b) { respond(c, head, 200, "application/json", "{}", 2, 1); return; }
        respond(c, head, 200, "application/json", b, len, 0); free(b); return;
    }
    case DASH_EVENTS: {
        snprintf(path, sizeof path, "%s/%s.jsonl", sq_state_dir(), rt.name);
        size_t len = 0; char *b = read_tail(path, &len);
        char *j = dash_tail_json(b ? b : "", b ? len : 0, rt.n); free(b);
        if (!j) { respond_json_error(c, head, 404); return; }
        respond(c, head, 200, "application/json", j, strlen(j), 0); free(j); return;
    }
    default:
        respond_json_error(c, head, rt.status);
    }
}

int main(int argc, char **argv) {
    const char *listen_at = "0.0.0.0:8088", *tls = NULL, *authf = NULL; int opt;
    while ((opt = getopt(argc, argv, "l:w:s:T:A:")) != -1) {
        if (opt == 'l') listen_at = optarg;
        else if (opt == 'w') g_www = optarg;
        else if (opt == 's') sq_state_set_dir(optarg);
        else if (opt == 'T') tls = optarg; else if (opt == 'A') authf = optarg;
        else { fprintf(stderr, "usage: dashd [-l addr:port] [-w www_dir] [-s state_dir] [-T cert,key -A auth-file]\n"); return 2; }
    }
    sq_log_init("dashd");
    if (authf && !tls) { LOGE("a password over plain HTTP is no protection: -A needs -T"); return 1; }
    if (tls) {
        char cert[300], key[300]; const char *comma = strchr(tls, ',');
        if (!comma || (size_t)(comma - tls) >= sizeof cert) { LOGE("-T wants <certificate>,<key>"); return 1; }
        snprintf(cert, sizeof cert, "%.*s", (int)(comma - tls), tls); snprintf(key, sizeof key, "%s", comma + 1);
        g_ctx = SSL_CTX_new(TLS_server_method());
        if (!g_ctx || !SSL_CTX_set_min_proto_version(g_ctx, TLS1_2_VERSION) || SSL_CTX_use_certificate_chain_file(g_ctx, cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(g_ctx, key, SSL_FILETYPE_PEM) != 1 || SSL_CTX_check_private_key(g_ctx) != 1) {
            LOGE("TLS certificate or key unusable (%s, %s)", cert, key); return 1;
        }
        SSL_CTX_set_options(g_ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
        if (SSL_CTX_set1_groups_list(g_ctx, "X25519MLKEM768:X25519:P-256") != 1) LOGW("the hybrid key exchange group is not available");
    }
    if (authf) {
        size_t len; unsigned char *b = sq_read_file(authf, &len);
        if (!b || dash_auth_parse((char *)b, &g_cred)) { LOGE("password file %s missing or malformed: not starting without it", authf); return 1; }
        free(b); g_auth = 1;
    }
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig); signal(SIGPIPE, SIG_IGN);

    char host[64]; int port = 8088;
    const char *colon = strrchr(listen_at, ':');
    if (colon) { snprintf(host, sizeof host, "%.*s", (int)(colon - listen_at), listen_at); port = atoi(colon + 1); }
    else snprintf(host, sizeof host, "%s", listen_at);

    int s = socket(AF_INET, SOCK_STREAM, 0); int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) { LOGE("bad listen address %s", listen_at); return 1; }
    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0 || listen(s, 16) < 0) { LOGE("bind %s: %s", listen_at, strerror(errno)); return 1; }
    LOGI("dashd on %s://%s/  www=%s state=%s%s", tls ? "https" : "http", listen_at, g_www, sq_state_dir(), g_auth ? "  login required" : "");

    while (!g_stop) {
        struct pollfd p = { .fd = s, .events = POLLIN };
        if (poll(&p, 1, 500) <= 0) continue;
        int fd = accept(s, NULL, NULL); if (fd < 0) continue;
        /* a client that connects and says nothing must not hold the (single-threaded) server for seconds: a browser sends its
         * first bytes at once, so anything silent for 300 ms is let go */
        struct pollfd first = { .fd = fd, .events = POLLIN };
        if (poll(&first, 1, 300) <= 0) { close(fd); continue; }
        if (!g_ctx) {   /* plain HTTP: a browser that still has the https:// address open sends a TLS hello (first byte 0x16); it would hold us for the read timeout, again and again */
            unsigned char b0 = 0; if (recv(fd, &b0, 1, MSG_PEEK | MSG_DONTWAIT) == 1 && (b0 < 'A' || b0 > 'Z')) { close(fd); continue; }
        }
        struct timeval tv = { 2, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv); setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        conn c = { fd, NULL };
        if (g_ctx) { c.ssl = SSL_new(g_ctx); if (!c.ssl || SSL_set_fd(c.ssl, fd) != 1 || SSL_accept(c.ssl) != 1) { if (c.ssl) SSL_free(c.ssl); close(fd); continue; } }
        handle(&c);
        if (c.ssl) { SSL_shutdown(c.ssl); SSL_free(c.ssl); }
        shutdown(fd, SHUT_WR); close(fd);
    }
    close(s);
    return 0;
}
