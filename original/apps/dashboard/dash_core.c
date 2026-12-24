/* dashd routing and event-tail core. No I/O here; see dashd.c. */
#include "dash_core.h"
#include "cJSON.h"
#include <stdlib.h>
#include <string.h>

int dash_valid_name(const char *s, size_t len) {
    if (len < 1 || len > 32) return 0;
    for (size_t i = 0; i < len; i++) if (!((s[i] >= 'a' && s[i] <= 'z') || s[i] == '_')) return 0;
    return 1;
}

/* [a-z0-9_-]+\.(html|js|css|svg|ico) */
static int valid_file(const char *s, size_t len) {
    const char *dot = memchr(s, '.', len);
    if (!dot || dot == s || len >= DASH_NAME_MAX) return 0;
    for (const char *p = s; p < dot; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) return 0;
    size_t el = len - (size_t)(dot + 1 - s);
    static const char *ext[] = { "html", "js", "css", "svg", "ico", NULL };
    for (int i = 0; ext[i]; i++) if (strlen(ext[i]) == el && !memcmp(dot + 1, ext[i], el)) return 1;
    return 0;
}

const char *dash_content_type(const char *f) {
    const char *d = strrchr(f, '.'); if (!d) return "application/octet-stream";
    if (!strcmp(d, ".html")) return "text/html; charset=utf-8";
    if (!strcmp(d, ".js"))   return "text/javascript; charset=utf-8";
    if (!strcmp(d, ".css"))  return "text/css; charset=utf-8";
    if (!strcmp(d, ".svg"))  return "image/svg+xml";
    if (!strcmp(d, ".ico"))  return "image/x-icon";
    return "application/octet-stream";
}

static void err(dash_route_t *o, int st) { o->kind = DASH_ERROR; o->status = st; }

void dash_route(const char *method, const char *target, dash_route_t *o) {
    memset(o, 0, sizeof *o); o->status = 200;
    if (strcmp(method, "GET") && strcmp(method, "HEAD")) { err(o, 405); return; }
    if (!target || target[0] != '/') { err(o, 400); return; }
    const char *q = strchr(target, '?');
    size_t plen = q ? (size_t)(q - target) : strlen(target);
    const char *p = target;

    if (plen == 1) { o->kind = DASH_STATIC; strcpy(o->name, "index.html"); return; }

    static const char EV[] = "/api/events/", API[] = "/api/";
    if (plen > sizeof EV - 1 && !strncmp(p, EV, sizeof EV - 1)) {
        const char *nm = p + sizeof EV - 1; size_t nl = plen - (sizeof EV - 1);
        if (!dash_valid_name(nm, nl)) { err(o, 404); return; }
        memcpy(o->name, nm, nl); o->name[nl] = 0;
        o->kind = DASH_EVENTS; o->n = DASH_N_DEFAULT;
        if (q && !strncmp(q + 1, "n=", 2) && q[3] && q[3] != '&') {   /* other params ignored, like devserver */
            const char *d = q + 3; long v = 0;
            for (; *d && *d != '&'; d++) {
                if (*d < '0' || *d > '9') { err(o, 400); return; }
                if (v < 100000) v = v * 10 + (*d - '0');
            }
            o->n = v < 1 ? 1 : v > DASH_N_MAX ? DASH_N_MAX : (int)v;
        }
        return;
    }
    if (plen > sizeof API - 1 && !strncmp(p, API, sizeof API - 1)) {
        const char *nm = p + sizeof API - 1; size_t nl = plen - (sizeof API - 1);
        if (!dash_valid_name(nm, nl)) { err(o, 404); return; }
        memcpy(o->name, nm, nl); o->name[nl] = 0; o->kind = DASH_SNAPSHOT; return;
    }
    if (!valid_file(p + 1, plen - 1)) { err(o, 404); return; }
    memcpy(o->name, p + 1, plen - 1); o->name[plen - 1] = 0; o->kind = DASH_STATIC;
}

char *dash_tail_json(const char *buf, size_t len, int n) {
    if (n < 1) n = 1;
    if (n > DASH_N_MAX) n = DASH_N_MAX;
    /* walk backwards collecting up to n parseable lines */
    cJSON **items = calloc((size_t)n, sizeof *items); int got = 0;
    size_t end = len;
    while (end > 0 && got < n) {
        size_t start = end;
        while (start > 0 && buf[start - 1] != '\n') start--;
        size_t ll = end - start;
        if (ll > 0) {
            char *line = malloc(ll + 1);
            if (line) {
                memcpy(line, buf + start, ll); line[ll] = 0;
                if (line[ll - 1] == '\r') line[ll - 1] = 0;
                cJSON *j = cJSON_Parse(line);
                if (j) items[got++] = j;
                free(line);
            }
        }
        end = start > 0 ? start - 1 : 0;
    }
    cJSON *arr = cJSON_CreateArray();
    for (int i = got - 1; i >= 0; i--) cJSON_AddItemToArray(arr, items[i]);   /* oldest first */
    free(items);
    char *s = cJSON_PrintUnformatted(arr); cJSON_Delete(arr);
    return s;
}
