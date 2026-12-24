#include "intcheck_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_hex64(const char *s) {
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

int ic_parse_line(const char *line, ic_entry *e) {
    while (*line == ' ' || *line == '\t') line++;
    if (!*line || *line == '\n' || *line == '#') return 1;
    memset(e, 0, sizeof *e);
    char hex[80], path[IC_PATH_MAX + 2]; int consumed = 0;
    if (sscanf(line, "%79s %o %lld %u %n", hex, &e->mode, &e->size, &e->uid, &consumed) != 4 || !consumed) return -1;
    if (strlen(hex) != 64 || !is_hex64(hex)) return -1;
    const char *p = line + consumed;
    size_t pl = strcspn(p, "\r\n");
    if (pl == 0 || pl >= IC_PATH_MAX || p[0] != '/' || memchr(p, ' ', pl)) return -1;
    memcpy(path, p, pl); path[pl] = 0;
    memcpy(e->sha256, hex, 65); memcpy(e->path, path, pl + 1);
    if (e->size < 0 || e->mode > 07777) return -1;
    return 0;
}

int ic_format_line(const ic_entry *e, char *out, size_t n) {
    int w = snprintf(out, n, "%s %04o %lld %u %s\n", e->sha256, e->mode & 07777, e->size, e->uid, e->path);
    return (w < 0 || (size_t)w >= n) ? -1 : w;
}

void ic_sig_message(const uint8_t digest[32], uint8_t out[IC_SIG_MSG_LEN]) {
    memcpy(out, IC_SIG_DOMAIN, sizeof IC_SIG_DOMAIN);        /* includes the NUL separator */
    memcpy(out + sizeof IC_SIG_DOMAIN, digest, 32);
}

int ic_cmp_path(const void *a, const void *b) {
    return strcmp(((const ic_entry *)a)->path, ((const ic_entry *)b)->path);
}

static int push(ic_report *r, int kind, const char *path, int cap) {
    if (!r->paths[kind]) { r->paths[kind] = calloc((size_t)(cap > 0 ? cap : 1), sizeof(char *)); if (!r->paths[kind]) return -1; }
    r->paths[kind][r->n[kind]++] = path;
    return 0;
}

int ic_compare(const ic_entry *b, int nb, const ic_entry *c, int nc, ic_report *r) {
    memset(r, 0, sizeof *r);
    int cap = nb + nc, i = 0, j = 0;
    while (i < nb || j < nc) {
        int d = i >= nb ? 1 : j >= nc ? -1 : strcmp(b[i].path, c[j].path);
        if (d < 0) { if (push(r, IC_MISSING, b[i].path, cap)) return -1; i++; }
        else if (d > 0) { if (push(r, IC_NEW, c[j].path, cap)) return -1; j++; }
        else {
            if (strcmp(b[i].sha256, c[j].sha256) || b[i].mode != c[j].mode || b[i].size != c[j].size || b[i].uid != c[j].uid)
                if (push(r, IC_MODIFIED, c[j].path, cap)) return -1;
            i++; j++;
        }
    }
    return r->n[0] + r->n[1] + r->n[2];
}

void ic_report_free(ic_report *r) {
    for (int k = 0; k < 3; k++) free(r->paths[k]);
    memset(r, 0, sizeof *r);
}
