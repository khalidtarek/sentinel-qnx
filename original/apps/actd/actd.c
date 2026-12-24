/* actd - the only root part of the response path. The gate (gated) decides, signs and keeps the audit chain as its own
 * unprivileged user; these three responses need root, so it asks this program to do them:
 *     stop_service <name>        SIGTERM to the service named in <run>/<name>.pid, and forget its pid file
 *     quarantine_file <path>     move a regular file into <run>/quarantine (mode 0), keep its hash in the name, never delete
 *     revoke_ssh_key <match>     remove matching lines from authorized_keys (a backup is kept; the deploy key is never removed)
 *   actd -f request_fifo -u gate_uid [-r run_dir] [-s state_dir]
 * The pipe is created here, owned by the gate's user and writable by nobody else (mode 0200). Anything else on a line is
 * ignored. What was done goes to <state>/actd_results.jsonl (only root writes it); the gate reads it into its audit chain. */
#include "sq_common.h"
#include "sq_crypto.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_run[300], g_res[420];

static void result(const char *action, const char *text) {
    sq_wall_event("incidents", "actd", "response", "warn", "%s: %s", action, text);
    cJSON *o = cJSON_CreateObject(); cJSON_AddStringToObject(o, "action", action); cJSON_AddStringToObject(o, "text", text);
    char *s = cJSON_PrintUnformatted(o); FILE *f = s ? fopen(g_res, "a") : NULL;
    if (f) { fprintf(f, "%s\n", s); fclose(f); chmod(g_res, 0644); }
    free(s); cJSON_Delete(o);
}

static void stop_service(const char *name) {
    const char *act = "respond.stop_service";
    if (!*name || strlen(name) > 40) { result(act, "refused: bad name"); return; }
    for (const char *p = name; *p; p++) if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_') { result(act, "refused: bad name"); return; }
    char p[400]; snprintf(p, sizeof p, "%s/%s.pid", g_run, name);
    unsigned char *b = sq_read_file(p, NULL); long pid = b ? atol((char *)b) : 0; free(b);
    if (pid <= 1) { result(act, "no such service is running"); return; }
    unlink(p);
    int rc = kill((pid_t)pid, SIGTERM);
    char m[200]; snprintf(m, sizeof m, "%s (pid %ld) %s", name, pid, rc ? strerror(errno) : "stopped"); result(act, m);
}

static void quarantine(const char *path) {
    const char *act = "respond.quarantine_file";
    struct stat st; uint8_t h[32];
    if (path[0] != '/' || strstr(path, "..") || lstat(path, &st) || !S_ISREG(st.st_mode) || sq_sha256_file(path, h)) { result(act, "not a regular readable file"); return; }
    char dir[400], dst[560]; snprintf(dir, sizeof dir, "%s/quarantine", g_run); mkdir(dir, 0700);
    const char *base = strrchr(path, '/'); base = base ? base + 1 : path;
    snprintf(dst, sizeof dst, "%s/%.80s.%02x%02x%02x%02x", dir, base, h[0], h[1], h[2], h[3]);
    int rc = rename(path, dst);
    if (rc && errno == EXDEV) { size_t n; unsigned char *b = sq_read_file(path, &n); rc = b ? sq_write_file_replace(dst, b, n, 0600) : -1; free(b); if (!rc) rc = unlink(path); }
    if (!rc) chmod(dst, 0);
    char m[760]; snprintf(m, sizeof m, "%s -> %s%s%s", path, dst, rc ? " FAILED: " : "", rc ? strerror(errno) : ""); result(act, m);
}

static void revoke_key(const char *match) {
    const char *act = "respond.revoke_ssh_key";
    const char *path = getenv("SQ_AUTH_KEYS"); if (!path) path = "/data/home/root/.ssh/authorized_keys";
    size_t n; unsigned char *b = sq_read_file(path, &n);
    if (!b) { result(act, "no authorized_keys file"); return; }
    char bak[460]; snprintf(bak, sizeof bak, "%s.revoked.bak", path); sq_write_file_replace(bak, b, n, 0600);
    char *out = calloc(1, n + 2); int removed = 0; char *save = NULL;
    for (char *l = strtok_r((char *)b, "\n", &save); out && l; l = strtok_r(NULL, "\n", &save)) {
        if (strlen(match) >= 12 && strstr(l, match) && !strstr(l, "sentinel-pi") && !strstr(l, "sq-vm")) { removed++; continue; }
        strcat(out, l); strcat(out, "\n");
    }
    if (out && removed) sq_write_file_replace(path, out, strlen(out), 0600);
    char m[200]; snprintf(m, sizeof m, "%d key(s) matching %.24s... removed (backup kept)", removed, match); result(act, m);
    free(out); free(b);
}

static volatile sig_atomic_t g_stop;
static void on_term(int s) { (void)s; g_stop = 1; }

int main(int argc, char **argv) {
    const char *fifo = NULL; long uid = -1; int opt;
    while ((opt = getopt(argc, argv, "f:u:r:s:")) != -1) {
        if (opt == 'f') fifo = optarg; else if (opt == 'u') uid = atol(optarg); else if (opt == 'r') snprintf(g_run, sizeof g_run, "%s", optarg);
        else if (opt == 's') sq_state_set_dir(optarg);
        else { fprintf(stderr, "usage: actd -f fifo -u gate_uid [-r run_dir] [-s state_dir]\n"); return 2; }
    }
    if (!fifo || uid < 0) { fprintf(stderr, "usage: actd -f fifo -u gate_uid [-r run_dir] [-s state_dir]\n"); return 2; }
    sq_log_init("actd"); signal(SIGTERM, on_term); signal(SIGINT, on_term); signal(SIGPIPE, SIG_IGN);
    if (!g_run[0]) snprintf(g_run, sizeof g_run, "%s/..", sq_state_dir());
    snprintf(g_res, sizeof g_res, "%s/actd_results.jsonl", sq_state_dir());
    unlink(fifo);
    if (mkfifo(fifo, 0600)) { LOGE("mkfifo %s: %s", fifo, strerror(errno)); return 1; }
    /* restricted BEFORE it is opened: on QNX the pipe manager keeps the owner and mode it saw when the first end was opened
     * (seen 2026-12-21: opened first, the gate's user got EACCES although the file showed it as the owner) */
    if (chown(fifo, (uid_t)uid, (gid_t)-1) || chmod(fifo, 0200)) { LOGE("cannot restrict %s to user %ld: %s", fifo, uid, strerror(errno)); return 1; }
    int ff = open(fifo, O_RDWR | O_NONBLOCK);               /* O_RDWR keeps it open with no writers; root may read a mode-0200 pipe */
    if (ff < 0 && errno == EACCES) { chmod(fifo, 0600); ff = open(fifo, O_RDWR | O_NONBLOCK); chmod(fifo, 0200); }   /* a test as a plain user */
    if (ff < 0) { LOGE("open %s: %s", fifo, strerror(errno)); return 1; }
    LOGI("waiting for the gate (user %ld) on %s", uid, fifo);
    char buf[4096]; size_t have = 0;
    while (!g_stop) {
        struct pollfd p = { ff, POLLIN, 0 };
        if (poll(&p, 1, 1000) <= 0) continue;
        ssize_t r = read(ff, buf + have, sizeof buf - 1 - have); if (r <= 0) continue;
        have += (size_t)r; buf[have] = 0;
        char *nl;
        while ((nl = strchr(buf, '\n'))) {
            *nl = 0; char *arg = strchr(buf, ' '); if (arg) *arg++ = 0;
            if (arg && !strcmp(buf, "stop_service")) stop_service(arg);
            else if (arg && !strcmp(buf, "quarantine_file")) quarantine(arg);
            else if (arg && !strcmp(buf, "revoke_ssh_key")) revoke_key(arg);
            else LOGW("ignored a line that is not one of the three requests");
            size_t used = (size_t)(nl - buf) + 1; memmove(buf, buf + used, have - used + 1); have -= used;
        }
        if (have >= sizeof buf - 1) have = 0;                  /* a line that never ends: drop it */
    }
    unlink(fifo);
    return 0;
}
