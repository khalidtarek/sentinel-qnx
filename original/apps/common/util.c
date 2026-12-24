#include "sq_common.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>          /* AF_INET: QNX arpa/inet.h does not pull it in */

uint64_t sq_now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
uint64_t sq_wall_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
void sq_iso8601(char *buf, size_t n) {
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm; gmtime_r(&ts.tv_sec, &tm);
    size_t k = strftime(buf, n, "%Y-%m-%dT%H:%M:%S", &tm);
    if (k + 6 < n) snprintf(buf + k, n - k, ".%03ldZ", ts.tv_nsec / 1000000L);
}
int sq_mkdirs(const char *path, int mode) {
    char tmp[512]; snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = 0; if (mkdir(tmp, mode) && errno != EEXIST) return -1; *p = '/'; }
    }
    if (mkdir(tmp, mode) && errno != EEXIST) return -1;
    return 0;
}
unsigned char *sq_read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb"); if (!f) return NULL;
    size_t cap = 4096, n = 0; unsigned char *b = malloc(cap + 1);
    if (!b) { fclose(f); return NULL; }
    for (;;) {
        if (n == cap) { cap *= 2; unsigned char *nb = realloc(b, cap + 1); if (!nb) { free(b); fclose(f); return NULL; } b = nb; }
        size_t r = fread(b + n, 1, cap - n, f); if (r == 0) break; n += r;
    }
    fclose(f); b[n] = 0; if (len) *len = n; return b;
}
static int write_atomic(const char *path, const void *buf, size_t len, int mode, int durable) {
    char tmp[600]; snprintf(tmp, sizeof tmp, "%s.tmp.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode); if (fd < 0) return -1;
    const unsigned char *p = buf; size_t left = len;
    while (left) { ssize_t w = write(fd, p, left); if (w <= 0) { close(fd); unlink(tmp); return -1; } p += w; left -= (size_t)w; }
    if (durable) fsync(fd);
    close(fd);
    if (rename(tmp, path)) { unlink(tmp); return -1; }
    return 0;
}
/* durable: signatures, baselines, OTA state. Survives a power cut. */
int sq_write_file_atomic(const char *path, const void *buf, size_t len, int mode) {
    return write_atomic(path, buf, len, mode, 1);
}
/* replace-in-place for readers, no flush: dashboard snapshots, rewritten every few hundred ms. An fsync per
 * snapshot blocked the single-threaded IDS loop for seconds on a slow disk (QEMU on an HDD) and made it drop
 * UDP frames; a snapshot lost in a power cut is simply rewritten on the next tick. */
int sq_write_file_replace(const char *path, const void *buf, size_t len, int mode) {
    return write_atomic(path, buf, len, mode, 0);
}
void sq_hex(const unsigned char *in, size_t n, char *out) {
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2*i] = h[in[i] >> 4]; out[2*i+1] = h[in[i] & 15]; }
    out[2*n] = 0;
}
static int hv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
int sq_unhex(const char *in, unsigned char *out, size_t outmax) {
    size_t n = strlen(in); if (n % 2 || n / 2 > outmax) return -1;
    for (size_t i = 0; i < n / 2; i++) { int a = hv(in[2*i]), b = hv(in[2*i+1]); if (a < 0 || b < 0) return -1; out[i] = (unsigned char)(a << 4 | b); }
    return (int)(n / 2);
}
uint32_t sq_ipv4_parse(const char *s) {
    struct in_addr a; if (inet_pton(AF_INET, s, &a) != 1) return 0; return ntohl(a.s_addr);
}
void sq_ipv4_fmt(uint32_t ip, char out[16]) {
    snprintf(out, 16, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}
const char *sq_basename(const char *p) { const char *s = strrchr(p, '/'); return s ? s + 1 : p; }
