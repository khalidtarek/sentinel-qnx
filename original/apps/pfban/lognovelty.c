#include "lognovelty.h"
#include <ctype.h>
#include <string.h>

static size_t mask(const char *in, char *out, size_t n) {
    size_t o = 0; int skip = 1;                                    /* drop the leading timestamp / process id fields */
    for (const char *p = in; *p && o + 2 < n; ) {
        if (skip && (isdigit((unsigned char)*p) || *p == ' ' || *p == ':' || *p == '.' || *p == '-' || *p == 'T' || *p == 'Z' || *p == '[')) { p++; continue; }
        skip = 0;
        if (isdigit((unsigned char)*p) || (*p == '0' && (p[1] == 'x' || p[1] == 'X'))) {
            while (isalnum((unsigned char)*p) || *p == '.') p++;   /* number, hex, dotted address */
            if (o == 0 || out[o - 1] != '#') out[o++] = '#';
        } else out[o++] = *p++;
    }
    out[o] = 0; return o;
}
static uint64_t fnv(const char *s) { uint64_t h = 1469598103934665603ull; for (; *s; s++) h = (h ^ (uint8_t)*s) * 1099511628211ull; return h; }

void lnv_init(lnv_t *l, uint64_t now_ms, int learn_s, int min_gap_s) {
    memset(l, 0, sizeof *l); l->learn_until_ms = now_ms + (uint64_t)learn_s * 1000; l->min_gap_ms = min_gap_s * 1000;
}
int lnv_observe(lnv_t *l, const char *line, uint64_t now, char *out, size_t outlen) {
    char t[256]; if (!mask(line, t, sizeof t) || strlen(t) < 8) return 0;
    uint64_t h = fnv(t);
    for (int i = 0; i < l->n; i++) if (l->h[i] == h) return 0;
    if (l->n < LNV_MAX) l->h[l->n++] = h;
    if (out && outlen) { strncpy(out, t, outlen - 1); out[outlen - 1] = 0; }
    if (now < l->learn_until_ms) return 0;                          /* still learning: remember, do not report */
    if (l->last_report_ms && now - l->last_report_ms < (uint64_t)l->min_gap_ms) return 0;   /* rate limit */
    l->last_report_ms = now; return 1;
}
