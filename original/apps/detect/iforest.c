#include "iforest.h"
#include <math.h>
#include <string.h>

static uint32_t rnd(uint32_t *s) { *s ^= *s << 13; *s ^= *s >> 17; *s ^= *s << 5; return *s; }

static int build(iforest_t *f, int t, float (*s)[IF_DIM], int n, int depth, int limit, uint32_t *seed) {
    int me = f->nnodes[t]++;
    if_node *nd = &f->node[t][me];
    nd->left = nd->right = -1; nd->size = (short)n; nd->dim = 0; nd->split = 0;
    if (depth >= limit || n <= 1) return me;
    /* pick a dimension that actually varies */
    int dims[IF_DIM], nd_ = 0; float lo[IF_DIM], hi[IF_DIM];
    for (int d = 0; d < IF_DIM; d++) {
        lo[d] = hi[d] = s[0][d];
        for (int i = 1; i < n; i++) { if (s[i][d] < lo[d]) lo[d] = s[i][d]; if (s[i][d] > hi[d]) hi[d] = s[i][d]; }
        if (hi[d] > lo[d]) dims[nd_++] = d;
    }
    if (!nd_) return me;
    int d = dims[rnd(seed) % (uint32_t)nd_];
    float split = lo[d] + (hi[d] - lo[d]) * ((float)(rnd(seed) % 1000 + 1) / 1001.0f);
    int l = 0;
    for (int i = 0; i < n; i++) if (s[i][d] < split) {          /* partition in place */
        float tmp[IF_DIM]; memcpy(tmp, s[i], sizeof tmp); memcpy(s[i], s[l], sizeof tmp); memcpy(s[l], tmp, sizeof tmp); l++;
    }
    int left = build(f, t, s, l, depth + 1, limit, seed);
    int right = build(f, t, s + l, n - l, depth + 1, limit, seed);
    nd = &f->node[t][me];
    nd->dim = (short)d; nd->split = split; nd->left = (short)left; nd->right = (short)right;
    return me;
}

static double c_norm(int n) { return n <= 1 ? 0.0 : 2.0 * (log((double)(n - 1)) + 0.5772156649) - 2.0 * (double)(n - 1) / (double)n; }

void if_train(iforest_t *f, const float (*x)[IF_DIM], int n, uint32_t seed) {
    static float sample[IF_SAMPLE][IF_DIM];
    memset(f, 0, sizeof *f);
    if (n < 2) return;
    for (int d = 0; d < IF_DIM; d++) {
        f->lo[d] = f->hi[d] = x[0][d];
        for (int i = 1; i < n; i++) { if (x[i][d] < f->lo[d]) f->lo[d] = x[i][d]; if (x[i][d] > f->hi[d]) f->hi[d] = x[i][d]; }
    }
    f->psi = n < IF_SAMPLE ? n : IF_SAMPLE;
    int limit = (int)ceil(log2((double)f->psi));
    if (!seed) seed = 1;
    for (int t = 0; t < IF_TREES; t++) {
        for (int i = 0; i < f->psi; i++) memcpy(sample[i], x[n <= IF_SAMPLE ? (unsigned)i : rnd(&seed) % (uint32_t)n], sizeof sample[i]);
        build(f, t, sample, f->psi, 0, limit, &seed);
    }
    f->trained = 1;
}

double if_score(const iforest_t *f, const float v[IF_DIM]) {
    if (!f->trained) return 0.0;
    double sum = 0;
    for (int t = 0; t < IF_TREES; t++) {
        const if_node *nd = &f->node[t][0]; int depth = 0;
        while (nd->left >= 0) { nd = &f->node[t][v[nd->dim] < nd->split ? nd->left : nd->right]; depth++; }
        sum += depth + c_norm(nd->size);
    }
    double c = c_norm(f->psi);
    double s = c > 0 ? pow(2.0, -(sum / IF_TREES) / c) : 0.0;
    double out = 0;                                             /* how far outside the learned range, in range widths */
    for (int d = 0; d < IF_DIM; d++) {
        double span = f->hi[d] - f->lo[d] + 4.0;                /* slack: small counts jitter by a few */
        double over = v[d] > f->hi[d] ? v[d] - f->hi[d] : f->lo[d] > v[d] ? f->lo[d] - v[d] : 0;
        if (over / span > out) out = over / span;
    }
    if (out > 1.0) { double e = 0.65 + 0.35 * (1.0 - 1.0 / out); if (e > s) s = e; }
    return s;
}
