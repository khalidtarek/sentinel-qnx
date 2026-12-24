#include "retrieval.h"
#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

double rt_cosine(const float *a, const float *b, int dim) {
    double ab = 0, aa = 0, bb = 0;
    for (int i = 0; i < dim; i++) { ab += (double)a[i] * b[i]; aa += (double)a[i] * a[i]; bb += (double)b[i] * b[i]; }
    return aa > 0 && bb > 0 ? ab / (sqrt(aa) * sqrt(bb)) : 0.0;
}

void rt_free(rt_vec *v) { free(v->v); v->v = NULL; v->dim = 0; }

int rt_parse_embeddings(const char *reply, int n, rt_vec *out) {
    out->v = NULL; out->dim = 0;
    cJSON *o = reply ? cJSON_Parse(reply) : NULL;
    const cJSON *data = cJSON_GetObjectItemCaseSensitive(o, "data");
    if (!cJSON_IsArray(data) || cJSON_GetArraySize(data) != n || n < 1) { cJSON_Delete(o); return -1; }
    int row = 0; const cJSON *d;
    cJSON_ArrayForEach(d, data) {
        const cJSON *e = cJSON_GetObjectItemCaseSensitive(d, "embedding"), *x;
        int dim = cJSON_GetArraySize(e);
        if (!cJSON_IsArray(e) || dim < 1 || dim > RT_DIM || (out->dim && dim != out->dim)) { rt_free(out); cJSON_Delete(o); return -1; }
        if (!out->dim) { out->dim = dim; out->v = malloc(sizeof(float) * (size_t)dim * (size_t)n); if (!out->v) { cJSON_Delete(o); return -1; } }
        int i = 0;
        cJSON_ArrayForEach(x, e) out->v[(size_t)row * (size_t)dim + (size_t)i++] = (float)(cJSON_IsNumber(x) ? x->valuedouble : 0);
        row++;
    }
    cJSON_Delete(o); return 0;
}

int rt_topk(const float *q, const rt_vec *kb, int n, int k, int *idx, double *score) {
    int got = 0;
    for (int i = 0; i < n; i++) {
        double s = rt_cosine(q, kb->v + (size_t)i * (size_t)kb->dim, kb->dim);
        int p = got < k ? got : k - 1;
        if (got >= k && s <= score[k - 1]) continue;
        while (p > 0 && score[p - 1] < s) { score[p] = score[p - 1]; idx[p] = idx[p - 1]; p--; }
        score[p] = s; idx[p] = i;
        if (got < k) got++;
    }
    return got;
}

int rt_guard_verdict(double inj, double benign, double threshold) { return inj >= threshold && inj > benign + 0.02; }

/* the "names" in a text: paths, addresses, hex ids, and the number after "port" or "uid". Other numbers are
 * measurements (a score, a time, a pid) and may differ between two reports of one thing. */
static int next_name(const char *start, const char **p, char *out, size_t n) {
    while (**p) {
        while (**p && isspace((unsigned char)**p)) (*p)++;
        const char *s = *p; while (**p && !isspace((unsigned char)**p) && **p != ',' && **p != ';') (*p)++;
        size_t len = (size_t)(*p - s); if (**p) (*p)++;
        while (len && strchr(".:)('\"", s[len - 1])) len--;
        int dots = 0, digits = 0, slash = 0;
        for (size_t i = 0; i < len; i++) { slash |= s[i] == '/'; dots += s[i] == '.' && i && isdigit((unsigned char)s[i - 1]) && i + 1 < len && isdigit((unsigned char)s[i + 1]); digits += isdigit((unsigned char)s[i]) != 0; }
        int id = len > 2 && s[0] == '0' && s[1] == 'x';
        if (len && digits == (int)len) {      /* a bare number names something when the word before says so */
            const char *q = s; while (q > start && (isspace((unsigned char)q[-1]) || q[-1] == '(')) q--;
            id = (q - start >= 4 && !strncmp(q - 4, "port", 4)) || (q - start >= 3 && !strncmp(q - 3, "uid", 3));
        }
        if ((slash && len > 2) || (dots >= 3 && digits >= 4) || id) { snprintf(out, n, "%.*s", (int)len, s); return 1; }
    }
    return 0;
}
static int contains_all(const char *a, const char *b) {
    const char *p = a; char x[256];
    while (next_name(a, &p, x, sizeof x)) {
        const char *q = b; char y[256]; int found = 0;
        while (!found && next_name(b, &q, y, sizeof y)) found = !strcmp(x, y);
        if (!found) return 0;
    }
    return 1;
}
int rt_same_names(const char *a, const char *b) { return contains_all(a ? a : "", b ? b : "") && contains_all(b ? b : "", a ? a : ""); }

/* "reason: text": two different kinds of alert are never one, however alike they read */
static int same_kind(const char *a, const char *b) {
    size_t x = strcspn(a, ":"), y = strcspn(b, ":");
    return x == y && !strncmp(a, b, x);
}
void rt_group(const rt_vec *v, int n, const char *const *texts, double threshold, int *leader) {
    for (int i = 0; i < n; i++) {
        leader[i] = i;
        for (int j = 0; j < i; j++)
            if (leader[j] == j && rt_cosine(v->v + (size_t)i * (size_t)v->dim, v->v + (size_t)j * (size_t)v->dim, v->dim) >= threshold && same_kind(texts[i], texts[j]) && rt_same_names(texts[i], texts[j])) { leader[i] = j; break; }
    }
}
