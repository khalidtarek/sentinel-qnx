/* uplinkd - vehicle telemetry uplink, hybrid (X25519+ML-KEM-768) or --legacy (X25519 only).
 * See docs/design/uplink.md.
 *
 *   uplinkd --peer 10.0.0.10:7443 --peer-kem backend_kem.pub [--legacy] [-K vehicle.key]
 *           [-n frames] [-p period_s] [-s state_dir]
 * The HELLO is signed by hsmd (key "vehicle", ability hsm/sign-uplink) unless -K is given. */
#include "uplink_core.h"
#include "hsm_client.h"
#include "sq_common.h"
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int send_all(int s, const uint8_t *b, size_t n) {
    while (n) { ssize_t w = send(s, b, n, 0); if (w <= 0) return -1; b += w; n -= (size_t)w; }
    return 0;
}

/* ,"audit_n":N,"audit_head":"..","alerts":N,"last_alert":"..","cloud_job":{..} - whatever exists */
static void offbox(char *out, size_t n) {
    size_t o = 0; out[0] = 0;
    char p[600]; snprintf(p, sizeof p, "%s/audit_head.json", sq_state_dir());
    size_t len; unsigned char *b = sq_read_file(p, &len);
    if (b) {
        const char *num = strstr((char *)b, "\"n\":"), *h = strstr((char *)b, "\"head\":\"");
        if (num && h) o += (size_t)snprintf(out + o, n - o, ",\"audit_n\":%ld,\"audit_head\":\"%.16s\"", atol(num + 4), h + 8);
        free(b);
    }
    snprintf(p, sizeof p, "%s/notify.jsonl", sq_state_dir());
    b = sq_read_file(p, &len);
    if (b) {
        long lines = 0; for (size_t i = 0; i < len; i++) if (b[i] == '\n') lines++;
        const char *m = NULL; for (char *q = (char *)b; (q = strstr(q, "\"reason\":\"")) != NULL; q += 10) m = q + 10;
        char why[48] = ""; if (m) snprintf(why, sizeof why, "%.*s", (int)strcspn(m, "\""), m);
        o += (size_t)snprintf(out + o, n - o, ",\"alerts\":%ld,\"last_alert\":\"%s\"", lines, why);
        free(b);
    }
    static long sent_cloud_size;                                 /* an approved cloud job travels once */
    snprintf(p, sizeof p, "%s/cloud_outbox.json", sq_state_dir());
    b = sq_read_file(p, &len);
    if (b && (long)len != sent_cloud_size && len < n - o - 40) { sent_cloud_size = (long)len; o += (size_t)snprintf(out + o, n - o, ",\"cloud_job\":%s", (char *)b); }
    free(b);
}
static double current_speed(void) {
    char p[512]; snprintf(p, sizeof p, "%s/sentinel.json", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL); double v = 42.0;
    cJSON *o = b ? cJSON_Parse((char *)b) : NULL; free(b);
    cJSON *sig, *it; if (o && (sig = cJSON_GetObjectItem(o, "signals")))
        cJSON_ArrayForEach(it, sig) {
            cJSON *n = cJSON_GetObjectItem(it, "name"), *val = cJSON_GetObjectItem(it, "value");
            if (cJSON_IsString(n) && !strcmp(n->valuestring, "vehicle_speed") && cJSON_IsNumber(val)) v = val->valuedouble / 10.0;
        }
    cJSON_Delete(o); return v;
}

static void publish(const char *chan, int legacy, long frames, const char *hs_ts) {
    char p[512]; snprintf(p, sizeof p, "%s/crypto.json", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL);
    cJSON *o = b ? cJSON_Parse((char *)b) : NULL; free(b);
    if (!o) o = cJSON_CreateObject();
    cJSON *arr = cJSON_GetObjectItem(o, "channels");
    if (!cJSON_IsArray(arr)) { cJSON_DeleteItemFromObject(o, "channels"); arr = cJSON_AddArrayToObject(o, "channels"); }
    int i = 0; cJSON *it;
    cJSON_ArrayForEach(it, arr) { cJSON *n = cJSON_GetObjectItem(it, "name"); if (cJSON_IsString(n) && !strcmp(n->valuestring, chan)) break; i++; }
    if (it) cJSON_DeleteItemFromArray(arr, i);
    cJSON *c = cJSON_CreateObject();
    cJSON_AddStringToObject(c, "name", chan); cJSON_AddStringToObject(c, "mode", legacy ? "legacy" : "hybrid");
    cJSON_AddStringToObject(c, "kem", legacy ? "X25519" : "X25519+ML-KEM-768");
    cJSON_AddStringToObject(c, "sig", "Ed25519+ML-DSA-65 (hsmd)");
    cJSON_AddStringToObject(c, "aead", "AES-256-GCM");
    cJSON_AddNumberToObject(c, "frames", (double)frames); cJSON_AddStringToObject(c, "last_handshake", hs_ts);
    cJSON_AddItemToArray(arr, c);
    sq_state_snapshot("crypto", o); cJSON_Delete(o);
}

int main(int argc, char **argv) {
    const char *peer = "10.0.0.10:7443", *peer_kem = "backend_kem.pub", *local_key = NULL;
    int legacy = 0, period = 1; long nframes = 30;
    static struct option lo[] = { { "peer", 1, 0, 'P' }, { "peer-kem", 1, 0, 'k' }, { "legacy", 0, 0, 'L' }, { 0, 0, 0, 0 } };
    int opt;
    while ((opt = getopt_long(argc, argv, "P:k:LK:n:p:s:", lo, NULL)) != -1) {
        switch (opt) {
        case 'P': peer = optarg; break;
        case 'k': peer_kem = optarg; break;
        case 'L': legacy = 1; break;
        case 'K': local_key = optarg; break;
        case 'n': nframes = atol(optarg); break;
        case 'p': period = atoi(optarg); break;
        case 's': sq_state_set_dir(optarg); break;
        default: fprintf(stderr, "usage: uplinkd --peer ip:port --peer-kem backend_kem.pub [--legacy] [-K vehicle.key] [-n N] [-p s] [-s state]\n"); return 2;
        }
    }
    sq_log_init("uplinkd"); signal(SIGPIPE, SIG_IGN);
    const char *chan = legacy ? "uplink (legacy run)" : "uplink";

    sq_kemkey pk; if (sq_kemkey_load(&pk, peer_kem, 0)) { LOGE("cannot load backend KEM public key %s", peer_kem); return 1; }
    /* continuous mode (-n 0, or a period): a lost backend is normal. Reconnect with a fresh handshake instead of exiting,
     * or the supervisor would take a dead backend for a broken program and stop telemetry for good. */
    long seq = 0; unsigned backoff = 1;
again:;
    up_hello h; memset(&h, 0, sizeof h);
    uint8_t key[32]; h.ctlen = sizeof h.ct;
    if (sq_hybrid_encaps(&pk, legacy, h.ct, &h.ctlen, key)) { LOGE("encapsulation failed"); return 1; }
    h.mode = h.ct[0]; sq_random(h.nonce_prefix, UP_NONCE_PREFIX);

    /* vehicle identity: fingerprint + signature over ct || nonce prefix */
    uint8_t msg[sizeof UP_SIG_DOMAIN + SQ_KEM_CT_MAX + UP_NONCE_PREFIX]; size_t ml = up_sig_message(&h, msg, sizeof msg);
    h.siglen = sizeof h.sig;
    if (local_key) {
        sq_sigkey vk; if (sq_sigkey_load(&vk, local_key, 1)) { LOGE("cannot load %s", local_key); return 1; }
        char *pem = sq_sigkey_pub_pem(&vk); sq_fingerprint(pem, h.fp); free(pem);
        int rc = sq_hybrid_sign(&vk, msg, ml, h.sig, &h.siglen); sq_sigkey_free(&vk);
        if (rc) { LOGE("local sign failed"); return 1; }
    } else {
        char pem[HSM_MAX_DATA + 1]; int rc = hsm_get_pub(HSM_KEY_VEHICLE, pem, sizeof pem);
        if (!rc) { sq_fingerprint(pem, h.fp); rc = hsm_sign(HSM_KEY_VEHICLE, msg, ml, h.sig, &h.siglen); }
        if (rc) { LOGE("hsmd vehicle key: %s%s", strerror(rc), rc == EPERM ? " (needs ability hsm/sign-uplink)" : ""); return 1; }
    }

    char host[64]; int port = 7443; const char *c = strrchr(peer, ':');
    snprintf(host, sizeof host, "%.*s", c ? (int)(c - peer) : (int)strlen(peer), peer); if (c) port = atoi(c + 1);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) { LOGE("bad peer %s", peer); return 1; }
    /* daemon mode (period > 0): the backend may come up later, so retry with backoff (1 s .. 30 s) */
    int s = -1;
    for (unsigned wait = 1;; wait = wait < 16 ? wait * 2 : 30) {
        s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) { LOGE("socket: %s", strerror(errno)); return 1; }
        if (!connect(s, (struct sockaddr *)&a, sizeof a)) break;
        LOGW("connect %s: %s%s", peer, strerror(errno), period > 0 ? "; retrying" : "");
        close(s);
        if (period <= 0) return 1;
        sleep(wait);
    }

    uint8_t hb[UP_HELLO_MAX]; size_t hl = up_hello_build(&h, hb, sizeof hb);
    if (!hl || send_all(s, hb, hl)) { LOGE("send HELLO failed"); if (nframes == 0 && period > 0) goto lost; return 1; }
    char hs_ts[40]; sq_iso8601(hs_ts, sizeof hs_ts);
    LOGI("%s handshake to %s: %s, ct %zu bytes", chan, peer, legacy ? "X25519 only (quantum-vulnerable)" : "X25519 + ML-KEM-768", h.ctlen);
    sq_wall_event("crypto", "uplinkd", legacy ? "handshake_legacy" : "handshake_hybrid", legacy ? "warn" : "info",
                  "%s to %s, KEM %s", chan, peer, legacy ? "X25519" : "X25519+ML-KEM-768");
    publish(chan, legacy, 0, hs_ts);

    /* synthetic but personal-looking telemetry: this is what HNDL would expose */
    for (; nframes == 0 || seq < nframes; seq++) {
        double t = (double)seq;
        char js[3000]; char ts[40]; sq_iso8601(ts, sizeof ts);
        /* off-box heartbeat (plan 4.9): the audit head, alert count and freeze state leave the vehicle with the telemetry,
         * so a gap or a shortened log is visible on the other side */
        char extra[2048]; offbox(extra, sizeof extra);
        int jl = snprintf(js, sizeof js,
            "{\"vin\":\"SQX0DEMO0VEHICLE1\",\"seq\":%ld,\"ts\":\"%s\",\"speed_kmh\":%.1f,\"gps\":[%.6f,%.6f],\"driver_id\":\"DRV-4471\"%s}",
            seq, ts, current_speed(), 45.4215 + 0.0004 * t, -75.6972 + 0.0006 * sin(t / 5.0), extra);
        if (jl >= (int)sizeof js) jl = (int)strlen(js);
        uint8_t fr[12 + 3000 + SQ_AEAD_TAG_LEN];
        size_t fl = up_frame_seal(key, h.nonce_prefix, (uint64_t)seq, (uint8_t *)js, (size_t)jl, fr, sizeof fr);
        if (!fl || send_all(s, fr, fl)) { LOGW("peer closed after %ld frames", seq); if (nframes == 0 && period > 0) goto lost; break; }
        backoff = 1;
        if ((seq + 1) % 5 == 0) publish(chan, legacy, seq + 1, hs_ts);
        if (period > 0) sleep((unsigned)period);
    }
    publish(chan, legacy, seq, hs_ts);
    close(s);
    sq_kemkey_free(&pk);
    return 0;
lost:
    close(s);
    publish(chan, legacy, seq, hs_ts);
    sleep(backoff); backoff = backoff < 16 ? backoff * 2 : 30;
    goto again;
}
