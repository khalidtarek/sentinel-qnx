/* uplink-recv - laptop "backend": decrypts vehicle telemetry AND records every raw
 * byte to a capture file (the "harvest now" half of HNDL). See docs/design/uplink.md.
 *
 *   uplink-recv -k backend_kem.key [-l 0.0.0.0:7443] [-r capture.bin] [-V vehicle.pub] [-1] */
#include "uplink_core.h"
#include "sq_common.h"
#include <poll.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* off-box checks: the audit log must only grow, and alerts are shown on this machine too */
static long g_audit_n = -1, g_alerts = -1; static int g_silence_s = 10; static const char *g_cloud_out;
static long field(const char *j, const char *k) { const char *p = strstr(j, k); return p ? atol(p + strlen(k)) : -1; }
static void watch_frame(const char *j) {
    long n = field(j, "\"audit_n\":"), a = field(j, "\"alerts\":");
    if (n >= 0) { if (g_audit_n >= 0 && n < g_audit_n) printf("ALARM: the vehicle's audit log got shorter (%ld -> %ld entries)\n", g_audit_n, n); g_audit_n = n; }
    if (a >= 0 && g_alerts >= 0 && a > g_alerts) { const char *m = strstr(j, "\"last_alert\":\""); printf("ALERT from the vehicle: %.*s\n", m ? (int)strcspn(m + 14, "\"") : 0, m ? m + 14 : ""); }
    if (a >= 0) g_alerts = a;
    const char *c = strstr(j, "\"cloud_job\":");
    if (c && g_cloud_out) { FILE *f = fopen(g_cloud_out, "w"); if (f) { fprintf(f, "%s\n", c + 12); fclose(f); printf("cloud job received: %s\n", g_cloud_out); } }
}

static void serve(int c, const sq_kemkey *kk, const sq_sigkey *vpub, FILE *cap) {
    size_t cap_sz = UP_HELLO_MAX + 64 * 1024, len = 0;
    uint8_t *buf = malloc(cap_sz); up_hello h; int have_hello = 0; uint8_t key[32];
    if (!buf) return;
    for (;;) {
        struct pollfd pf = { c, POLLIN, 0 };
        if (have_hello && poll(&pf, 1, g_silence_s * 1000) == 0) { printf("ALARM: nothing from the vehicle for %d s (heartbeat lost)\n", g_silence_s); fflush(stdout); continue; }
        ssize_t r = recv(c, buf + len, cap_sz - len, 0);
        if (r <= 0) { if (have_hello) printf("link to the vehicle closed\n"); break; }
        if (cap) { fwrite(buf + len, 1, (size_t)r, cap); fflush(cap); }
        len += (size_t)r;
        size_t off = 0;
        if (!have_hello) {
            long n = up_hello_parse(buf, len, &h);
            if (n < 0) { printf("malformed HELLO, dropping connection\n"); break; }
            if (n == 0) continue;
            printf("HELLO mode=%s vehicle=%s kem_ct=%zu bytes\n", h.mode == SQ_KEM_MODE_HYBRID ? "HYBRID (X25519+ML-KEM-768)" : "LEGACY (X25519 only)", h.fp, h.ctlen);
            if (vpub) {
                uint8_t m[sizeof UP_SIG_DOMAIN + SQ_KEM_CT_MAX + UP_NONCE_PREFIX]; size_t ml = up_sig_message(&h, m, sizeof m);
                sq_verify_result vr; int ok = sq_hybrid_verify(vpub, m, ml, h.sig, h.siglen, &vr);
                printf("vehicle signature: Ed25519 %s, ML-DSA-65 %s\n", vr.ed_ok ? "OK" : "FAIL", vr.pq_ok ? "OK" : "FAIL");
                if (!ok) break;
            }
            if (sq_hybrid_decaps(kk, h.ct, h.ctlen, key)) { printf("decapsulation failed\n"); break; }
            have_hello = 1; off = (size_t)n;
        }
        for (;;) {
            uint64_t seq; char pt[UP_FRAME_MAX + 1];
            long n = up_frame_open(key, h.nonce_prefix, buf + off, len - off, &seq, pt, sizeof pt);
            if (n == 0) break;
            if (n < 0) { printf("frame authentication failed\n"); len = off = 0; goto out; }
            printf("#%llu %s\n", (unsigned long long)seq, pt); fflush(stdout);
            watch_frame(pt);
            off += (size_t)n;
        }
        memmove(buf, buf + off, len - off); len -= off;
    }
out:
    OPENSSL_cleanse(key, sizeof key); free(buf);
}

int main(int argc, char **argv) {
    const char *kf = "backend_kem.key", *listen_at = "0.0.0.0:7443", *capf = NULL, *vf = NULL; int once = 0, opt;
    while ((opt = getopt(argc, argv, "k:l:r:V:w:c:1")) != -1) {
        if (opt == 'w') { g_silence_s = atoi(optarg); continue; }
        if (opt == 'c') { g_cloud_out = optarg; continue; }
        if (opt == 'k') kf = optarg; else if (opt == 'l') listen_at = optarg; else if (opt == 'r') capf = optarg;
        else if (opt == 'V') vf = optarg; else if (opt == '1') once = 1;
        else { fprintf(stderr, "usage: uplink-recv -k backend_kem.key [-l addr:port] [-r capture.bin] [-V vehicle.pub] [-1]\n"); return 2; }
    }
    sq_log_init("uplink-recv");
    sq_kemkey kk; if (sq_kemkey_load(&kk, kf, 1)) { fprintf(stderr, "cannot load %s\n", kf); return 1; }
    sq_sigkey vk, *vp = NULL; if (vf) { if (sq_sigkey_load(&vk, vf, 0)) { fprintf(stderr, "cannot load %s\n", vf); return 1; } vp = &vk; }
    char host[64]; int port = 7443; const char *c = strrchr(listen_at, ':');
    snprintf(host, sizeof host, "%.*s", c ? (int)(c - listen_at) : (int)strlen(listen_at), listen_at); if (c) port = atoi(c + 1);
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1 || bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 4)) {
        fprintf(stderr, "listen %s: %s\n", listen_at, strerror(errno)); return 1;
    }
    printf("uplink-recv listening on %s%s%s\n", listen_at, capf ? ", recording raw bytes to " : "", capf ? capf : "");
    fflush(stdout);   /* callers (original/workflows/e2e_vm.py) wait for this line before pointing a sender at us */
    do {
        int cl = accept(s, NULL, NULL); if (cl < 0) continue;
        FILE *cap = capf ? fopen(capf, "ab") : NULL;
        serve(cl, &kk, vp, cap);
        if (cap) fclose(cap);
        close(cl);
    } while (!once);
    sq_kemkey_free(&kk); if (vp) sq_sigkey_free(vp);
    return 0;
}
