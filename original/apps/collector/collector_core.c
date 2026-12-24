#include "collector_core.h"
#include "cJSON.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int col_score(const col_factors *f) {
    int s = 100 - 10 * f->incidents_60s - 20 * (f->throttled ? 1 : 0)
          - 15 * (f->unexpected_listener ? 1 : 0) - 25 * (f->integrity_fail ? 1 : 0);
    return s < 0 ? 0 : s > 100 ? 100 : s;
}

/* days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant's algorithm) */
static int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

int64_t col_iso8601_ms(const char *ts) {
    int y, mo, d, h, mi, s, ms = 0, n = 0;
    if (!ts || sscanf(ts, "%4d-%2d-%2dT%2d:%2d:%2d%n", &y, &mo, &d, &h, &mi, &s, &n) != 6) return -1;
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return -1;
    const char *p = ts + n;
    if (*p == '.') { int k = 0; p++; while (isdigit((unsigned char)*p)) { if (k < 3) { ms = ms * 10 + (*p - '0'); k++; } p++; } while (k++ < 3) ms *= 10; }
    if (*p != 'Z' && *p != 0) return -1;
    return ((days_from_civil(y, (unsigned)mo, (unsigned)d) * 24 + h) * 60 + mi) * 60000LL + s * 1000LL + ms;
}

int col_count_recent(const char *buf, size_t len, int64_t now, int64_t window) {
    int count = 0; size_t i = 0;
    while (i < len) {
        size_t j = i; while (j < len && buf[j] != '\n') j++;
        if (j > i) {
            char *line = malloc(j - i + 1);
            if (line) {
                memcpy(line, buf + i, j - i); line[j - i] = 0;
                cJSON *o = cJSON_Parse(line);
                if (o) {
                    cJSON *ts = cJSON_GetObjectItem(o, "ts"), *sev = cJSON_GetObjectItem(o, "sev");
                    int64_t t = cJSON_IsString(ts) ? col_iso8601_ms(ts->valuestring) : -1;
                    int info = cJSON_IsString(sev) && !strcmp(sev->valuestring, "info");
                    if (t >= 0 && now - t <= window && now - t >= -5000 && !info) count++;
                    cJSON_Delete(o);
                }
                free(line);
            }
        }
        i = j + 1;
    }
    return count;
}

/* split "addr.port" (BSD) at the last dot */
static int split_bsd(const char *s, col_listener *l) {
    const char *dot = strrchr(s, '.'); if (!dot || !isdigit((unsigned char)dot[1])) return -1;
    size_t al = (size_t)(dot - s); if (al >= sizeof l->addr) return -1;
    memcpy(l->addr, s, al); l->addr[al] = 0; l->port = atoi(dot + 1);
    return l->port > 0 && l->port < 65536 ? 0 : -1;
}

int col_parse_netstat(const char *line, col_listener *l) {
    char proto[16], local[64], foreign[64], state[32] = ""; int rq, sq;
    memset(l, 0, sizeof *l);
    int n = sscanf(line, "%15s %d %d %63s %63s %31s", proto, &rq, &sq, local, foreign, state);
    if (n < 5) return 0;
    int tcp = !strncmp(proto, "tcp", 3), udp = !strncmp(proto, "udp", 3);
    if (!tcp && !udp) return 0;
    if (tcp && strcmp(state, "LISTEN")) return 0;
    if (udp && strcmp(foreign, "*.*")) return 0;                 /* connected udp socket, not a server */
    if (split_bsd(local, l)) return 0;
    snprintf(l->proto, sizeof l->proto, "%s", tcp ? "tcp" : "udp");
    return 1;
}

int col_parse_proc_net(const char *line, int is_udp, col_listener *l) {
    unsigned idx, a, port, ra, rp, st;
    memset(l, 0, sizeof *l);
    if (sscanf(line, " %u: %8X:%4X %8X:%4X %2X", &idx, &a, &port, &ra, &rp, &st) != 6) return 0;
    if (is_udp ? st != 0x07 : st != 0x0A) return 0;
    /* /proc stores the address in host (little-endian) byte order */
    snprintf(l->addr, sizeof l->addr, "%u.%u.%u.%u", a & 255, (a >> 8) & 255, (a >> 16) & 255, a >> 24);
    snprintf(l->proto, sizeof l->proto, "%s", is_udp ? "udp" : "tcp");
    l->port = (int)port;
    return 1;
}

int col_parse_number(const char *t, double *v) {
    if (!t) return -1;
    for (const char *p = t; *p; p++) {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && isxdigit((unsigned char)p[2])) { *v = (double)strtoul(p, NULL, 16); return 0; }
        if (isdigit((unsigned char)*p) || (*p == '-' && isdigit((unsigned char)p[1]))) { *v = strtod(p, NULL); return 0; }
    }
    return -1;
}

double col_temp_c(double raw) { return raw > 1000 ? raw / 1000.0 : raw; }

int col_writable_exe(const char *p) {
    static const char *w[] = { "/tmp/", "/data/var/tmp/", "/dev/shmem/", "/mydata/ota/", "/data/ota/", "/data/home/", "/home/", "/var/tmp/", NULL };
    if (!p || *p != '/') return 0;
    for (int i = 0; w[i]; i++) if (!strncmp(p, w[i], strlen(w[i]))) return 1;
    return 0;
}
int col_parse_passwd(const char *line, col_user *u) {
    const char *c1 = strchr(line, ':'); if (!c1 || c1 == line) return 0;
    const char *c2 = strchr(c1 + 1, ':'); if (!c2) return 0;
    char *end = NULL; long uid = strtol(c2 + 1, &end, 10); if (end == c2 + 1 || *end != ':') return 0;
    snprintf(u->name, sizeof u->name, "%.*s", (int)(c1 - line), line); u->uid = (int)uid; return 1;
}

static void v4(char *out, size_t n, unsigned a) { snprintf(out, n, "%u.%u.%u.%u", a & 255, (a >> 8) & 255, (a >> 16) & 255, a >> 24); }

int col_parse_conn(const char *line, col_conn *c) {
    char proto[16], local[64], foreign[64], state[32] = ""; int rq, sq; col_listener l, r;
    memset(c, 0, sizeof *c);
    if (sscanf(line, "%15s %d %d %63s %63s %31s", proto, &rq, &sq, local, foreign, state) != 6) return 0;
    if (strncmp(proto, "tcp", 3) || strcmp(state, "ESTABLISHED")) return 0;
    if (split_bsd(local, &l) || split_bsd(foreign, &r)) return 0;
    memcpy(c->laddr, l.addr, sizeof c->laddr); c->lport = l.port;
    memcpy(c->raddr, r.addr, sizeof c->raddr); c->rport = r.port;
    return 1;
}

int col_parse_proc_conn(const char *line, col_conn *c) {
    unsigned idx, a, port, ra, rp, st;
    memset(c, 0, sizeof *c);
    if (sscanf(line, " %u: %8X:%4X %8X:%4X %2X", &idx, &a, &port, &ra, &rp, &st) != 6 || st != 0x01) return 0;
    v4(c->laddr, sizeof c->laddr, a); c->lport = (int)port; v4(c->raddr, sizeof c->raddr, ra); c->rport = (int)rp;
    return 1;
}

int col_outbound(const col_conn *c, const col_listener *ls, int nl) {
    if (!strncmp(c->raddr, "127.", 4) || !strcmp(c->raddr, "::1") || !strcmp(c->raddr, c->laddr)) return 0;
    for (int i = 0; i < nl; i++) if (!strcmp(ls[i].proto, "tcp") && ls[i].port == c->lport) return 0;
    return 1;
}

int col_cpu_percent(uint64_t prev_ns, uint64_t now_ns, uint64_t wall_ns) {
    if (!wall_ns || now_ns < prev_ns) return 0;
    return (int)((now_ns - prev_ns) * 100 / wall_ns);
}

int col_trusted_exe(const char *path, const char *const *extra, int nextra) {
    static const char *sys[] = { "/system/", "/usr/", "/proc/boot/", "/sbin/", "/bin/", NULL };
    if (!path[0] || strstr(path, "/../")) return !path[0];      /* no path known (kernel): nothing to judge */
    for (int i = 0; sys[i]; i++) if (!strncmp(path, sys[i], strlen(sys[i]))) return 1;
    for (int i = 0; i < nextra; i++) if (extra[i][0] && !strncmp(path, extra[i], strlen(extra[i]))) return 1;
    return 0;
}
