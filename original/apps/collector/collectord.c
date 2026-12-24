/* collectord - osquery-lite health collector. See docs/design/collectord.md.
 *
 *   collectord [-c original/config/collector.json] [-i 5] [-s state_dir] [-1]
 *
 * Writes health.json every interval and raises an incident the first time an
 * unexpected port starts listening. -1 = one pass and exit (tests). */
#include "collector_core.h"
#include "sq_common.h"
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_L 128
static int g_expected[64], g_nexp;
static int g_seen_bad[MAX_L], g_nseen;

static const char *g_peer[16]; static int g_npeer;           /* -a: addresses we are meant to talk to */
static const char *g_trust[8]; static int g_ntrust;           /* -t: where our own programs live */
static int g_hog_pct = 80, g_hog_s = 30;

static void load_config(const char *path, int *interval) {
    unsigned char *b = path ? sq_read_file(path, NULL) : NULL;
    cJSON *o = b ? cJSON_Parse((char *)b) : NULL; free(b);
    static const int defaults[] = { 22, 8088, 30509, 8080 };
    if (!o) { for (int i = 0; i < 4; i++) g_expected[g_nexp++] = defaults[i]; if (path) LOGW("no config %s, using defaults", path); return; }
    cJSON *a = cJSON_GetObjectItem(o, "expected_ports"), *it;
    cJSON_ArrayForEach(it, a) if (cJSON_IsNumber(it) && g_nexp < 64) g_expected[g_nexp++] = it->valueint;
    cJSON *hp = cJSON_GetObjectItem(o, "cpu_hog_percent"); if (cJSON_IsNumber(hp)) g_hog_pct = hp->valueint;
    cJSON *hs = cJSON_GetObjectItem(o, "cpu_hog_seconds"); if (cJSON_IsNumber(hs)) g_hog_s = hs->valueint;
    cJSON *iv = cJSON_GetObjectItem(o, "interval_s"); if (cJSON_IsNumber(iv) && *interval <= 0) *interval = iv->valueint;
    cJSON_Delete(o);
}
static int expected(int port) { for (int i = 0; i < g_nexp; i++) if (g_expected[i] == port) return 1; return 0; }

static int listeners(col_listener *out, int max) {
    int n = 0; char line[512];
#ifdef __QNXNTO__
    /* VERIFY-ON-TARGET: io-sock netstat -an column layout */
    FILE *p = popen("netstat -an 2>/dev/null", "r");
    if (!p) return 0;
    while (n < max && fgets(line, sizeof line, p)) if (col_parse_netstat(line, &out[n])) n++;
    pclose(p);
#else
    static const char *files[2] = { "/proc/net/tcp", "/proc/net/udp" };
    for (int k = 0; k < 2; k++) {
        FILE *f = fopen(files[k], "r"); if (!f) continue;
        while (n < max && fgets(line, sizeof line, f)) if (col_parse_proc_net(line, k, &out[n])) n++;
        fclose(f);
    }
#endif
    return n;
}

static int read_cmd_number(const char *cmd, double *v) {
    FILE *p = popen(cmd, "r"); if (!p) return -1;
    char buf[256]; size_t n = fread(buf, 1, sizeof buf - 1, p); buf[n] = 0; pclose(p);
    return col_parse_number(buf, v);
}

static void temp_throttle(double *temp, int *throttled) {
    double v; *temp = -1; *throttled = 0;
    const char *drill = getenv("SQ_MBOX_THROTTLED_CMD");     /* drill/test override: a command that prints the throttle word */
    if (drill) { if (!read_cmd_number(drill, &v)) *throttled = v != 0; return; }
#ifdef __QNXNTO__
    /* The Pi image runs QNX's rpi_thermal service: /dev/thermal reads as degrees Celsius (seen 2026-12-13, while
     * `mbox-bcm` times out on the same board). A device has no size, so it is read, not slurped by size. */
    { FILE *f = fopen("/dev/thermal", "r"); char t[32] = ""; size_t n = f ? fread(t, 1, sizeof t - 1, f) : 0; if (f) fclose(f);
      if (n && !col_parse_number(t, &v)) *temp = col_temp_c(v); }
    /* The firmware mailbox has one reader when the temperature service runs: asking it too, every few seconds, is
     * suspected of wedging it (the service crashed three times on 12-14, and then every mailbox request timed out). No
     * throttle flag was ever readable on the Pi, so nothing is lost. mbox-bcm is only for an image without the service. */
    static int has_service;
    if (*temp >= 0) has_service = 1;
    if (has_service) return;
    if (*temp < 0 && !read_cmd_number("mbox-bcm temperature 2>/dev/null", &v)) *temp = col_temp_c(v);
    /* VERIFY-ON-TARGET: no throttle flag has been readable on the Pi; heat is judged by the temperature */
    if (!read_cmd_number("mbox-bcm throttled 2>/dev/null", &v)) *throttled = v != 0;
#else
    unsigned char *b = sq_read_file("/sys/class/thermal/thermal_zone0/temp", NULL);
    if (b && !col_parse_number((char *)b, &v)) *temp = col_temp_c(v);
    free(b);
#endif
}

static long free_mb(void) {
#ifdef __QNXNTO__
    struct stat st; return stat("/proc", &st) == 0 ? (long)(st.st_size / (1024 * 1024)) : -1;
#else
    FILE *f = fopen("/proc/meminfo", "r"); char l[128]; long kb = -1;
    if (!f) return -1;
    while (fgets(l, sizeof l, f)) if (sscanf(l, "MemAvailable: %ld kB", &kb) == 1) break;
    fclose(f); return kb < 0 ? -1 : kb / 1024;
#endif
}

static int recent_incidents(int64_t now) {
    int total = 0; static const char *streams[2] = { "incidents", "containment" };
    for (int k = 0; k < 2; k++) {
        char p[512]; snprintf(p, sizeof p, "%s/%s.jsonl", sq_state_dir(), streams[k]);
        size_t len; unsigned char *b = sq_read_file(p, &len); if (!b) continue;
        size_t off = len > 64 * 1024 ? len - 64 * 1024 : 0;       /* only the recent tail matters */
        total += col_count_recent((char *)b + off, len - off, now, 60000); free(b);
    }
    return total;
}

static int integrity_failed(void) {
    char p[512]; snprintf(p, sizeof p, "%s/integrity.json", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL); if (!b) return 0;        /* no intcheck yet: not a failure */
    cJSON *o = cJSON_Parse((char *)b); free(b); if (!o) return 0;
    cJSON *sig = cJSON_GetObjectItem(o, "baseline_sig");
    int bad = cJSON_IsString(sig) && strcmp(sig->valuestring, "ok") && strcmp(sig->valuestring, "missing");
    bad |= cJSON_GetArraySize(cJSON_GetObjectItem(o, "modified")) > 0 || cJSON_GetArraySize(cJSON_GetObjectItem(o, "missing")) > 0;
    cJSON_Delete(o); return bad;
}

/* D2 and D7: a connection we opened to somewhere we are not meant to talk to; said once per destination */
static void connections(const col_listener *ls, int nl, cJSON *out) {
    static char seen[64][64]; static int nseen;
    cJSON *list = cJSON_AddArrayToObject(out, "outbound");
    char line[512]; col_conn c;
#ifdef __QNXNTO__
    FILE *f = popen("netstat -an 2>/dev/null", "r");
#else
    FILE *f = fopen("/proc/net/tcp", "r");
#endif
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
#ifdef __QNXNTO__
        if (!col_parse_conn(line, &c)) continue;
#else
        if (!col_parse_proc_conn(line, &c)) continue;
#endif
        if (!col_outbound(&c, ls, nl)) continue;
        char key[64]; snprintf(key, sizeof key, "%.48s:%d", c.raddr, c.rport);
        int ok = 0; for (int i = 0; i < g_npeer; i++) if (!strcmp(c.raddr, g_peer[i])) ok = 1;
        if (cJSON_GetArraySize(list) < 20) cJSON_AddItemToArray(list, cJSON_CreateString(key));
        int old = 0; for (int i = 0; i < nseen && i < 64; i++) if (!strcmp(seen[i], key)) old = 1;
        if (ok || old) continue;
        snprintf(seen[nseen++ % 64], sizeof seen[0], "%s", key);
        sq_wall_event("incidents", "collectord", "new_outbound", "high", "the vehicle opened a connection to %s, which is not one of its peers", key);
    }
#ifdef __QNXNTO__
    pclose(f);
#else
    fclose(f);
#endif
}

/* D5: an unknown program that keeps a core busy */
static void cpu_watch(int pid, const char *exe) {
    static struct { int pid, hot, told; uint64_t ns, at; } t[128];
    clockid_t id; struct timespec ts, mono;
    if (clock_getcpuclockid((pid_t)pid, &id) || clock_gettime(id, &ts)) return;
    clock_gettime(CLOCK_MONOTONIC, &mono);
    uint64_t ns = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec, at = (uint64_t)mono.tv_sec * 1000000000u + (uint64_t)mono.tv_nsec;
    int i = 0; while (i < 128 && t[i].pid != pid) i++;
    if (i == 128) {         /* a new process takes the slot that has gone unseen longest (an empty one, or a process that ended), never a live one in turn */
        int old = 0; for (int k = 1; k < 128; k++) if (t[k].at < t[old].at) old = k;
        i = old; t[i].pid = pid; t[i].hot = t[i].told = 0; t[i].ns = ns; t[i].at = at; return;
    }
    int pct = col_cpu_percent(t[i].ns, ns, at - t[i].at);
    int step = (int)((at - t[i].at) / 1000000000u);
    t[i].ns = ns; t[i].at = at;
    t[i].hot = pct >= g_hog_pct ? t[i].hot + (step > 0 ? step : 1) : 0;
    if (t[i].hot >= g_hog_s && !t[i].told && !col_trusted_exe(exe, g_trust, g_ntrust)) {
        t[i].told = 1;
        sq_wall_event("incidents", "collectord", "cpu_abuse", "high", "an unknown program has kept the CPU busy for %d s: %.200s (pid %d, %d %%)", t[i].hot, exe, pid, pct);
    }
}

/* processes from /proc: the directory owner is the process uid; the executable path says where it runs from */
static void processes(cJSON *out) {
    DIR *d = opendir("/proc"); if (!d) return;
    struct dirent *de; int total = 0, root = 0;
    static int alerted[64], nalerted;
    cJSON *list = cJSON_AddArrayToObject(out, "root_processes");
    while ((de = readdir(d))) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        int pid = atoi(de->d_name); char p[64], exe[400] = ""; struct stat st;
        snprintf(p, sizeof p, "/proc/%d", pid); if (stat(p, &st)) continue;
        total++;
#ifdef __QNXNTO__
        snprintf(p, sizeof p, "/proc/%d/exefile", pid);
        int fd = open(p, O_RDONLY); if (fd >= 0) { ssize_t n = read(fd, exe, sizeof exe - 1); if (n > 0) exe[n] = 0; close(fd); }
#else
        snprintf(p, sizeof p, "/proc/%d/exe", pid);
        ssize_t n = readlink(p, exe, sizeof exe - 1); if (n > 0) exe[n] = 0;
#endif
        if (exe[0] && exe[0] != '/') { char t[400]; snprintf(t, sizeof t, "/%.398s", exe); snprintf(exe, sizeof exe, "%s", t); }
        cpu_watch(pid, exe);
        if (st.st_uid != 0) continue;
        root++;
        if (cJSON_GetArraySize(list) < 40 && exe[0]) cJSON_AddItemToArray(list, cJSON_CreateString(exe));
        if (col_writable_exe(exe)) {
            int seen = 0; for (int i = 0; i < nalerted; i++) if (alerted[i] == pid) seen = 1;
            if (!seen) { alerted[nalerted++ % 64] = pid; if (nalerted > 64) nalerted = 64;
                         sq_wall_event("incidents", "collectord", "new_root_process", "high", "a root process runs from a writable place: %.200s (pid %d)", exe, pid); }
        }
    }
    closedir(d);
    cJSON_AddNumberToObject(out, "total", total); cJSON_AddNumberToObject(out, "root", root);
}

/* accounts: a second uid-0 account, or an account that appears after start, is an alarm */
static void users(cJSON *out) {
    static col_user first[64]; static int nfirst = -1; static int warned;
    size_t n; unsigned char *b = sq_read_file("/etc/passwd", &n); if (!b) return;
    col_user now[64]; int c = 0; char *save = NULL;
    for (char *l = strtok_r((char *)b, "\n", &save); l && c < 64; l = strtok_r(NULL, "\n", &save)) if (col_parse_passwd(l, &now[c])) c++;
    free(b);
    cJSON *a = cJSON_AddArrayToObject(out, "accounts");
    for (int i = 0; i < c; i++) {
        cJSON *u = cJSON_CreateObject(); cJSON_AddStringToObject(u, "name", now[i].name); cJSON_AddNumberToObject(u, "uid", now[i].uid); cJSON_AddItemToArray(a, u);
        int known = nfirst < 0; for (int j = 0; j < nfirst; j++) if (!strcmp(first[j].name, now[i].name) && first[j].uid == now[i].uid) known = 1;
        if (!known && !(warned & 1)) { warned |= 1; sq_wall_event("incidents", "collectord", "new_user", "high", "account %s (uid %d) appeared after start", now[i].name, now[i].uid); }
        if (now[i].uid == 0 && strcmp(now[i].name, "root") && !(warned & 2)) { warned |= 2; sq_wall_event("incidents", "collectord", "new_user", "high", "second account with uid 0: %s", now[i].name); }
    }
    if (nfirst < 0) { memcpy(first, now, sizeof(col_user) * (size_t)c); nfirst = c; }
}

static void pass(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now = (int64_t)sq_wall_ms();
    col_listener ls[MAX_L]; int nl = listeners(ls, MAX_L);
    col_factors f = {0};
    cJSON *o = cJSON_CreateObject(), *la = cJSON_CreateArray();
    for (int i = 0; i < nl; i++) {
        int ok = expected(ls[i].port);
        if (!ok) {
            f.unexpected_listener = 1;
            int seen = 0; for (int j = 0; j < g_nseen; j++) if (g_seen_bad[j] == ls[i].port) seen = 1;
            if (!seen && g_nseen < MAX_L) {
                g_seen_bad[g_nseen++] = ls[i].port;
                sq_wall_event("incidents", "collectord", "unexpected_listener", "high", "%s port %d listening on %s (not in allowlist)",
                              ls[i].proto, ls[i].port, ls[i].addr);
            }
        }
        cJSON *e = cJSON_CreateObject();
        cJSON_AddStringToObject(e, "proto", ls[i].proto); cJSON_AddStringToObject(e, "addr", ls[i].addr);
        cJSON_AddNumberToObject(e, "port", ls[i].port); cJSON_AddBoolToObject(e, "expected", ok);
        cJSON_AddItemToArray(la, e);
    }
    double temp; temp_throttle(&temp, &f.throttled);
#ifdef __QNXNTO__
    {   /* the thermal service can end on its own (seen 2026-12-14): without it nothing slows the models when hot */
        static int seen, told;
        if (!access("/dev/thermal", F_OK)) { seen = 1; told = 0; }
        else if (seen && !told) { told = 1; sq_wall_event("incidents", "collectord", "thermal_missing", "high", "the temperature service has stopped: /dev/thermal is gone, so the models are no longer slowed when the board is hot"); }
    }
#endif
    /* R14: say so once when throttling or overheating starts, and again when it ends */
    { static int was; int hot = f.throttled || temp >= 80.0;
      char tc[32] = ""; if (temp >= 0) snprintf(tc, sizeof tc, " (%.0f C)", temp);
      if (hot && !was) sq_wall_event("incidents", "collectord", "throttled", "high", "the CPU is throttling or too hot%s: AI answers will be slower", tc);
      else if (!hot && was) sq_wall_event("incidents", "collectord", "throttle_cleared", "info", "temperature and throttle back to normal");
      was = hot; }
    f.incidents_60s = recent_incidents(now);
    f.integrity_fail = integrity_failed();
    cJSON_AddNumberToObject(o, "score", col_score(&f));
    cJSON_AddNumberToObject(o, "uptime_s", (double)ts.tv_sec);
    cJSON_AddNumberToObject(o, "free_mb", (double)free_mb());
    if (temp >= 0) cJSON_AddNumberToObject(o, "temp_c", temp);
    cJSON_AddBoolToObject(o, "throttled", f.throttled);
    cJSON *fa = cJSON_AddObjectToObject(o, "factors");
    cJSON_AddNumberToObject(fa, "incidents_60s", f.incidents_60s); cJSON_AddNumberToObject(fa, "throttled", f.throttled);
    cJSON_AddNumberToObject(fa, "unexpected_listener", f.unexpected_listener); cJSON_AddNumberToObject(fa, "integrity_fail", f.integrity_fail);
    cJSON_AddItemToObject(o, "listeners", la);
    connections(ls, nl, o);
    cJSON *ps = cJSON_AddObjectToObject(o, "processes"); processes(ps); users(o);
    { const cJSON *t = cJSON_GetObjectItem(ps, "total"); cJSON_AddNumberToObject(o, "procs", cJSON_IsNumber(t) ? t->valueint : 0); }
    sq_state_snapshot("health", o); cJSON_Delete(o);
}

int main(int argc, char **argv) {
    const char *cfg = "original/config/collector.json"; int interval = 0, once = 0, opt;
    while ((opt = getopt(argc, argv, "c:i:s:a:t:1")) != -1) {
        if (opt == 'c') cfg = optarg;
        else if (opt == 'i') interval = atoi(optarg);
        else if (opt == 's') sq_state_set_dir(optarg);
        else if (opt == '1') once = 1;
        else if (opt == 'a') { if (g_npeer < 16) g_peer[g_npeer++] = optarg; }
        else if (opt == 't') { if (g_ntrust < 8) g_trust[g_ntrust++] = optarg; }
        else { fprintf(stderr, "usage: collectord [-c config] [-i seconds] [-s state_dir] [-1]\n"); return 2; }
    }
    sq_log_init("collectord");
    load_config(cfg, &interval);
    if (interval <= 0) interval = 5;
    LOGI("collectord every %d s, %d expected ports", interval, g_nexp);
    for (;;) { pass(); if (once) return 0; sleep((unsigned)interval); }
}
