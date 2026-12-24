#include "drain.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>

static int tokenize(const char *s, char tok[DR_TOK][DR_LEN]) {
    int n = 0;
    while (*s && n < DR_TOK) {
        while (*s && (isspace((unsigned char)*s) || strchr("[](),=\"'", *s))) s++;
        if (!*s) break;
        int l = 0, digit = 0;
        while (*s && !isspace((unsigned char)*s) && !strchr("[](),=\"'", *s)) {
            if (isdigit((unsigned char)*s)) digit = 1;
            if (l < DR_LEN - 1) tok[n][l++] = *s;
            s++;
        }
        tok[n][l] = 0;
        if (digit) strcpy(tok[n], "<*>");
        n++;
    }
    return n;
}

int drain_add(drain_t *d, const char *line, int *is_new) {
    char tok[DR_TOK][DR_LEN]; int n = tokenize(line, tok);
    if (is_new) *is_new = 0;
    if (n < 2) return 0;
    /* skip the leading timestamp/pid fields: they are all <*> or month names */
    int best = -1, bs = 0;
    for (int i = 0; i < d->n; i++) {
        dr_tmpl *t = &d->t[i];
        if (t->ntok != n) continue;
        int same = 0, fixed = 0;
        for (int k = 0; k < n; k++) {
            if (!strcmp(t->tok[k], "<*>")) continue;
            fixed++;
            if (!strcmp(t->tok[k], tok[k])) same++;
        }
        if (fixed && same * 10 >= fixed * 6 && same > bs) { best = i; bs = same; }
    }
    if (best >= 0) {
        dr_tmpl *t = &d->t[best];
        for (int k = 0; k < n; k++) if (strcmp(t->tok[k], tok[k])) strcpy(t->tok[k], "<*>");
        t->count++;
        return best + 1;
    }
    if (d->n >= DR_MAX) return 0;
    dr_tmpl *t = &d->t[d->n++];
    t->ntok = n; t->count = 1; memcpy(t->tok, tok, sizeof tok);
    if (is_new) *is_new = 1;
    return d->n;
}

void drain_text(const drain_t *d, int id, char *out, int n) {
    int o = 0; if (n > 0) out[0] = 0;
    if (id < 1 || id > d->n) return;
    const dr_tmpl *t = &d->t[id - 1];
    for (int k = 0; k < t->ntok && o < n - 1; k++) o += snprintf(out + o, (size_t)(n - o), "%s%s", k ? " " : "", t->tok[k]);
}
