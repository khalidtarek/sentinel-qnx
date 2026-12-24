#include "audit.h"
#include "sq_crypto.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void link_hash(const char *prev, const char *entry, char out[65]) {
    size_t a = strlen(prev), b = strlen(entry); char *buf = malloc(a + b + 1); uint8_t h[32];
    if (!buf) { out[0] = 0; return; }
    memcpy(buf, prev, a); memcpy(buf + a, entry, b);
    sq_sha256(buf, a + b, h); free(buf);
    for (int i = 0; i < 32; i++) sprintf(out + 2 * i, "%02x", h[i]);
}

long audit_verify(const char *path, char head[65], long *count) {
    char prev[65]; memset(prev, '0', 64); prev[64] = 0;
    long n = 0, bad = 0;
    FILE *f = fopen(path, "r");
    if (f) {
        static char line[8192];
        while (fgets(line, sizeof line, f)) {
            cJSON *o = cJSON_Parse(line); n++;
            const cJSON *num = cJSON_GetObjectItemCaseSensitive(o, "n"), *p = cJSON_GetObjectItemCaseSensitive(o, "prev"),
                        *h = cJSON_GetObjectItemCaseSensitive(o, "h"), *e = cJSON_GetObjectItemCaseSensitive(o, "entry");
            char *es = e ? cJSON_PrintUnformatted(e) : NULL; char calc[65] = "";
            if (es && cJSON_IsString(p)) link_hash(p->valuestring, es, calc);
            int ok = es && cJSON_IsNumber(num) && (long)num->valuedouble == n && cJSON_IsString(p) && !strcmp(p->valuestring, prev) && cJSON_IsString(h) && !strcmp(h->valuestring, calc);
            if (ok) memcpy(prev, calc, 65);
            free(es); cJSON_Delete(o);
            if (!ok) { bad = n; break; }
        }
        fclose(f);
    }
    if (head) memcpy(head, prev, 65);
    if (count) *count = bad ? bad - 1 : n;
    return bad;
}

void audit_open(audit_t *a, const char *path) { long c = 0; audit_verify(path, a->head, &c); a->n = c; }

int audit_append(audit_t *a, const char *path, const cJSON *entry) {
    char *es = cJSON_PrintUnformatted(entry); if (!es) return -1;
    char h[65]; link_hash(a->head, es, h);
    size_t cap = strlen(es) + 220; char *line = malloc(cap); if (!line) { free(es); return -1; }
    int len = snprintf(line, cap, "{\"n\":%ld,\"prev\":\"%s\",\"entry\":%s,\"h\":\"%s\"}\n", a->n + 1, a->head, es, h);
    free(es);
    /* one write, and nothing half-written is left behind: a full disk must not look like tampering */
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0640); struct stat st;
    if (fd < 0 || fstat(fd, &st)) { if (fd >= 0) close(fd); free(line); return -1; }
    int ok = write(fd, line, (size_t)len) == len && (fsync(fd) == 0 || errno == EINVAL);
    if (!ok && ftruncate(fd, st.st_size)) { /* the next verify reports the damaged line */ }
    if (close(fd)) ok = 0;
    free(line);
    if (!ok) return -1;
    a->n++; memcpy(a->head, h, 65);
    return 0;
}
