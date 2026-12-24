/* modeld - loads and unloads llama-server instances. Every server runs under sandbox-run
 * (unprivileged uid, memory limit, no spawn, low priority) and only after its file matches the pinned SHA-256.
 * CPU isolation comes from sandbox-run -C 1-3 and needs that cluster in the boot image; modeld cannot pin another
 * process itself (ThreadCtlExt returns ENOTSUP/EPERM for it on QNX 8.0, seen 2026-12-13).
 *
 *   modeld -c modeld.json -b <bin dir> -s <state> [-r <run dir>]
 *   commands on <run>/modeld.fifo: "wake analyst", "wake specialist" [critical], "sleep"
 *
 * modeld.json: {"manifest":"models.sha256","uid":1110,"min_free_mb":1500,"idle_unload_s":600,"min_swap_gap_s":300,
 *   "threads":3,"threads_hot":2,"models":{"watcher":{"file":"...","port":8080,"mem_mb":8192,"need_mb":3600,"ctx":4096},
 *   "analyst":{...},"specialist":{...},"embed":{...,"embedding":true}}} */
#include "modeld_core.h"
#include "sq_common.h"
#include "sq_crypto.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
static const char *NAMES[M_COUNT] = { "watcher", "analyst", "specialist", "embed" };
typedef struct { char file[512]; int port, mem_mb, need_mb, ctx, embedding, threads; pid_t pid; int healthy, verifying; uint64_t started_ms; off_t ok_size; time_t ok_mtime; pid_t server; long long cpu_ms; } model;
static model g_m[M_COUNT]; static m_policy g_p = { 1500, 600, 300, 3, 2 }; static m_state g_s;
static char g_bin[400] = "/mydata/sentinel/bin", g_run[400] = "/tmp", g_manifest[512]; static int g_uid = 1110, g_throttled;
static int g_analyst_bg;    /* modeld.json "analyst_background":1 (watcher + analyst line-up): the analyst yields like the specialist */
static char g_last[200] = "starting";

static void publish(void) {
    cJSON *o = cJSON_CreateObject(), *a = cJSON_AddArrayToObject(o, "models");
    for (int i = 0; i < M_COUNT; i++) {
        if (!g_m[i].file[0]) continue;
        cJSON *m = cJSON_CreateObject(); const char *f = strrchr(g_m[i].file, '/');
        cJSON_AddStringToObject(m, "role", NAMES[i]); cJSON_AddStringToObject(m, "file", f ? f + 1 : g_m[i].file);
        cJSON_AddStringToObject(m, "state", g_m[i].verifying ? "verifying" : !g_m[i].pid ? "unloaded" : g_m[i].healthy ? "ready" : "loading");
        cJSON_AddNumberToObject(m, "threads", g_m[i].threads);
        cJSON_AddItemToArray(a, m);
    }
    cJSON_AddNumberToObject(o, "swaps", g_s.swaps); cJSON_AddStringToObject(o, "last", g_last);
    cJSON_AddBoolToObject(o, "throttled", g_throttled);
    sq_state_snapshot("models", o); cJSON_Delete(o);
}
static void note(const char *kind, const char *sev, const char *msg) {
    snprintf(g_last, sizeof g_last, "%s", msg); LOGI("%s", msg);
    sq_wall_event("incidents", "modeld", kind, sev, "%s", msg);
}

/* free memory in MB: QNX reports it as the size of /proc; Linux: MemAvailable */
static int free_mb(void) {
#ifdef __QNXNTO__
    struct stat st; return stat("/proc", &st) == 0 ? (int)(st.st_size / (1024 * 1024)) : 0;
#else
    FILE *f = fopen("/proc/meminfo", "r"); char l[128]; long kb = 0;
    while (f && fgets(l, sizeof l, f)) if (sscanf(l, "MemAvailable: %ld", &kb) == 1) break;
    if (f) fclose(f);
    return (int)(kb / 1024);
#endif
}

/* 1 = matches the pinned hash (or there is no manifest), 0 = differs, -1 = not listed */
static int verify(const char *file) {
    if (!g_manifest[0]) return 1;
    unsigned char *b = sq_read_file(g_manifest, NULL); if (!b) { LOGW("no model manifest (%s): model not verified", g_manifest); return 1; }
    const char *base = strrchr(file, '/'); base = base ? base + 1 : file;
    char *line = strstr((char *)b, base); int ok = -1;
    if (line) {
        ok = 0;
        while (line > (char *)b && line[-1] != '\n') line--;
        uint8_t h[32]; char hex[65];
        if (!sq_sha256_file(file, h)) { for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", h[i]); ok = !strncmp(line, hex, 64); }
    }
    free(b); return ok;
}

static void stop_model(m_role r) {
    model *m = &g_m[r];
    if (!m->pid) return;
    kill(m->pid, SIGTERM);
    int i; for (i = 0; i < 40; i++) { if (waitpid(m->pid, NULL, WNOHANG) == m->pid) break; usleep(500000); }
    if (i == 40) { kill(m->pid, SIGKILL); waitpid(m->pid, NULL, 0); }
    m->pid = 0; m->healthy = 0; g_s.loaded[r] = 0;
}

static int start_model(m_role r) {
    model *m = &g_m[r];
    if (!m->file[0]) return -1;
    if (access(m->file, R_OK)) { note("model_missing", "warn", "model file is not there"); return -1; }
    /* hashing gigabytes takes a while: say so (the pipeline must not read "unloaded" as a refusal), and do it once per
     * file version instead of at every load */
    struct stat st; if (stat(m->file, &st)) return -1;
    int v = 1;
    if (st.st_size != m->ok_size || st.st_mtime != m->ok_mtime) {
        m->verifying = 1; publish(); v = verify(m->file); m->verifying = 0;
        if (v == 1) { m->ok_size = st.st_size; m->ok_mtime = st.st_mtime; }
    }
    if (v == 0) { note("model_hash_mismatch", "high", "a model file does not match the pinned SHA-256: not loaded"); return -1; }
    if (v < 0) { note("model_not_listed", "warn", "a model file is not in the pinned manifest: not loaded"); return -1; }
    char sb[460], ls[460], mem[16], uid[16], port[16], ctx[16], thr[16], log[460];
    snprintf(sb, sizeof sb, "%s/sandbox-run", g_bin); snprintf(ls, sizeof ls, "%s/llama-server", g_bin);
    snprintf(mem, sizeof mem, "%d", m->mem_mb); snprintf(uid, sizeof uid, "%d", g_uid); snprintf(port, sizeof port, "%d", m->port);
    snprintf(ctx, sizeof ctx, "%d", m->ctx); m->threads = m_threads(&g_p, g_throttled); snprintf(thr, sizeof thr, "%d", m->threads);
    snprintf(log, sizeof log, "%s/llama-%s.log", g_run, NAMES[r]);
    char *argv[32]; int n = 0;
    argv[n++] = sb; argv[n++] = "-C"; argv[n++] = "1-3"; argv[n++] = "-p"; /* The model that does background work runs one priority below the watcher. Equal priority is not an option: these
     * servers busy-wait between their threads, and two of them on the same three cores each drop about twentyfold. */
    argv[n++] = r == M_SPECIALIST || (r == M_ANALYST && g_analyst_bg) ? "3" : "5";
    argv[n++] = "-m"; argv[n++] = mem;
    argv[n++] = "-S"; argv[n++] = "-u"; argv[n++] = uid; argv[n++] = "--";
    argv[n++] = ls; argv[n++] = "-m"; argv[n++] = m->file; argv[n++] = "-lm"; argv[n++] = "none"; argv[n++] = "-fit"; argv[n++] = "off";
    argv[n++] = "-np"; argv[n++] = "1"; argv[n++] = "-t"; argv[n++] = thr; argv[n++] = "-c"; argv[n++] = ctx;
    argv[n++] = "--host"; argv[n++] = "127.0.0.1"; argv[n++] = "--port"; argv[n++] = port;
    if (m->embedding) argv[n++] = "--embedding";
    argv[n] = NULL;
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 1, log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_adddup2(&fa, 1, 2);
    int rc = posix_spawn(&m->pid, sb, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc) { LOGE("spawn %s: %s", sb, strerror(rc)); m->pid = 0; return -1; }
    m->healthy = 0; m->started_ms = sq_now_ms(); g_s.loaded[r] = 1;
    char msg[200]; snprintf(msg, sizeof msg, "loading the %s model (%d threads, %d MB free)", NAMES[r], m->threads, free_mb()); note("model_loading", "info", msg);
    return 0;
}

static int healthy(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (s < 0) return 0;
    struct timeval tv = { 2, 0 }; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(s, (struct sockaddr *)&a, sizeof a)) { close(s); return 0; }
    const char *q = "GET /health HTTP/1.0\r\n\r\n"; char buf[512]; ssize_t n = -1;
    if (write(s, q, strlen(q)) > 0) n = read(s, buf, sizeof buf - 1);
    close(s);
    if (n <= 0) return 0;
    buf[n] = 0; return strstr(buf, "\"ok\"") != NULL;
}

/* The server is the sandbox wrapper's child: its CPU time is what shows whether it is working. */
static pid_t server_pid(pid_t wrapper) {
#ifdef __QNXNTO__
    FILE *p = popen("pidin -F \"%a %e\" 2>/dev/null", "r"); long a, e, child = 0; char l[96];
    while (p && fgets(l, sizeof l, p)) if (sscanf(l, "%ld %ld", &a, &e) == 2 && e == (long)wrapper) child = a;
    if (p) pclose(p);
    if (child) return (pid_t)child;
#endif
    return wrapper;
}
/* VERIFY-ON-TARGET: reading another process's CPU clock was checked on QNX 8.0 x86_64, not on the Pi */
static long long cpu_ms(pid_t pid) {
    clockid_t c; struct timespec t;
    if (clock_getcpuclockid(pid, &c) || clock_gettime(c, &t)) return -1;
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void wake(m_role want, int critical) {
    int freeable = g_m[want == M_ANALYST ? M_SPECIALIST : M_ANALYST].need_mb;
    enum m_decision d = m_wake(&g_s, &g_p, want, g_m[want].need_mb, free_mb(), freeable, critical, sq_now_ms());
    if (d == M_ALREADY) { g_s.last_wake_ms = sq_now_ms(); return; }
    char msg[200];
    if (d == M_REFUSE_RATE) { snprintf(msg, sizeof msg, "%s not loaded: a swap happened less than %d s ago", NAMES[want], g_p.min_swap_gap_s); note("model_refused", "info", msg); return; }
    if (d == M_REFUSE_MEMORY) { snprintf(msg, sizeof msg, "%s not loaded: needs %d MB, %d MB free, %d MB must stay free", NAMES[want], g_m[want].need_mb, free_mb(), g_p.min_free_mb); note("model_refused", "warn", msg); return; }
    if (d == M_SWAP) { stop_model(want == M_ANALYST ? M_SPECIALIST : M_ANALYST); g_s.swaps++; g_s.last_swap_ms = sq_now_ms(); }
    g_s.last_wake_ms = sq_now_ms();
    if (start_model(want)) g_s.loaded[want] = 0;
}

static int throttled_now(void) {
    char p[600]; snprintf(p, sizeof p, "%s/health.json", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL); if (!b) return g_throttled;
    cJSON *o = cJSON_Parse((char *)b); free(b); if (!o) return g_throttled;
    const cJSON *c = cJSON_GetObjectItemCaseSensitive(o, "temp_c");
    int t = m_hot(g_throttled, cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(o, "throttled")), cJSON_IsNumber(c) ? c->valuedouble : -1);
    cJSON_Delete(o); return t;
}

static volatile sig_atomic_t g_stop;
static void on_term(int s) { (void)s; g_stop = 1; }

static int load_config(const char *path) {
    unsigned char *b = sq_read_file(path, NULL); if (!b) return -1;
    cJSON *o = cJSON_Parse((char *)b); free(b); if (!o) return -1;
#define NUM(k, v) do { const cJSON *x = cJSON_GetObjectItemCaseSensitive(o, k); if (cJSON_IsNumber(x)) v = x->valueint; } while (0)
    NUM("uid", g_uid); NUM("min_free_mb", g_p.min_free_mb); NUM("idle_unload_s", g_p.idle_unload_s); NUM("min_swap_gap_s", g_p.min_swap_gap_s);
    NUM("threads", g_p.threads); NUM("threads_hot", g_p.threads_hot); NUM("analyst_background", g_analyst_bg);
#undef NUM
    const cJSON *mf = cJSON_GetObjectItemCaseSensitive(o, "manifest");
    if (cJSON_IsString(mf)) { const char *sl = strrchr(path, '/'); if (mf->valuestring[0] == '/' || !sl) snprintf(g_manifest, sizeof g_manifest, "%s", mf->valuestring); else snprintf(g_manifest, sizeof g_manifest, "%.*s/%s", (int)(sl - path), path, mf->valuestring); }
    const cJSON *ms = cJSON_GetObjectItemCaseSensitive(o, "models");
    for (int i = 0; i < M_COUNT; i++) {
        const cJSON *m = cJSON_GetObjectItemCaseSensitive(ms, NAMES[i]), *f = cJSON_GetObjectItemCaseSensitive(m, "file");
        if (!cJSON_IsString(f)) continue;
        snprintf(g_m[i].file, sizeof g_m[i].file, "%s", f->valuestring);
#define MN(k, v, d) do { const cJSON *x = cJSON_GetObjectItemCaseSensitive(m, k); v = cJSON_IsNumber(x) ? x->valueint : d; } while (0)
        MN("port", g_m[i].port, 8080 + i); MN("mem_mb", g_m[i].mem_mb, 8192); MN("need_mb", g_m[i].need_mb, 4000); MN("ctx", g_m[i].ctx, 4096);
#undef MN
        g_m[i].embedding = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(m, "embedding"));
    }
    cJSON_Delete(o); return 0;
}

int main(int argc, char **argv) {
    const char *cfg = "/mydata/sentinel/etc/modeld.json"; int opt;
    while ((opt = getopt(argc, argv, "c:b:s:r:")) != -1) {
        switch (opt) {
        case 'c': cfg = optarg; break; case 'b': snprintf(g_bin, sizeof g_bin, "%s", optarg); break;
        case 's': sq_state_set_dir(optarg); break; case 'r': snprintf(g_run, sizeof g_run, "%s", optarg); break;
        default: fprintf(stderr, "usage: modeld [-c modeld.json] [-b bin] [-s state] [-r run]\n"); return 2;
        }
    }
    sq_log_init("modeld"); signal(SIGPIPE, SIG_IGN); signal(SIGTERM, on_term); signal(SIGINT, on_term);
    if (load_config(cfg)) { LOGE("cannot load %s", cfg); return 1; }
    char fifo[440]; snprintf(fifo, sizeof fifo, "%s/modeld.fifo", g_run);
    /* the run folder belongs to root: as an unprivileged user the pipe is made by the start script and only opened here */
    unlink(fifo);
    if (mkfifo(fifo, 0600) && errno != EEXIST) { LOGE("mkfifo %s: %s", fifo, strerror(errno)); return 1; }
    { struct stat fst; if (stat(fifo, &fst) || !S_ISFIFO(fst.st_mode)) { LOGE("%s is not a pipe", fifo); return 1; } }
    int ff = open(fifo, O_RDWR | O_NONBLOCK);
    start_model(M_EMBED); start_model(M_WATCHER);                /* resident */
    publish();
    char buf[256];
    while (!g_stop) {
        struct pollfd p = { ff, POLLIN, 0 };
        poll(&p, 1, 1000);
        if (p.revents & POLLIN) {
            ssize_t r = read(ff, buf, sizeof buf - 1);
            if (r > 0) {
                buf[r] = 0; int critical = strstr(buf, "critical") != NULL;
                if (strstr(buf, "wake analyst")) wake(M_ANALYST, critical);
                else if (strstr(buf, "wake specialist")) wake(M_SPECIALIST, critical);
                else if (strstr(buf, "sleep")) { stop_model(M_ANALYST); stop_model(M_SPECIALIST); note("model_unloaded", "info", "deeper models unloaded on request"); }
            }
        }
        for (int i = 0; i < M_COUNT; i++) {
            model *m = &g_m[i]; if (!m->pid) continue;
            int st;
            if (waitpid(m->pid, &st, WNOHANG) == m->pid) {
                m->pid = 0; m->healthy = 0; g_s.loaded[i] = 0;
                char msg[120]; snprintf(msg, sizeof msg, "the %s model server exited", NAMES[i]); note("service_restarted", "high", msg);
                if (i == M_WATCHER || i == M_EMBED) start_model((m_role)i);
                continue;
            }
            if (!m->healthy && healthy(m->port)) {
                m->healthy = 1;
                if (i == M_ANALYST || i == M_SPECIALIST) {
                    g_s.last_wake_ms = sq_now_ms();                        /* idle time counts from ready, not from the wake */
                    m->server = server_pid(m->pid); m->cpu_ms = cpu_ms(m->server);
                }
                char msg[160]; snprintf(msg, sizeof msg, "%s model ready after %llu s", NAMES[i], (unsigned long long)((sq_now_ms() - m->started_ms) / 1000)); note("model_ready", "info", msg);
            }
            /* a deeper model that does not become ready in time is given up: the job falls back to the watcher */
            if (!m->healthy && (i == M_ANALYST || i == M_SPECIALIST) && sq_now_ms() - m->started_ms > 900000) { stop_model((m_role)i); note("model_refused", "warn", "the deeper model did not load in time"); }
        }
        /* A model that is writing its answer is not idle, however long ago it was woken. Seen on QNX 2026-12-13: this
         * llama-server's /slots and /metrics read "idle" during generation and its log is buffered; its CPU time does not lie
         * (seconds of it per 5 s while working, about nothing when idle). */
        static uint64_t looked;
        if (sq_now_ms() - looked > 5000) {
            looked = sq_now_ms();
            for (int i = M_ANALYST; i <= M_SPECIALIST; i++) {
                if (!g_m[i].pid || !g_m[i].healthy) continue;
                long long v = cpu_ms(g_m[i].server);
                if (v < 0 || v - g_m[i].cpu_ms > 500) g_s.last_wake_ms = sq_now_ms();   /* cannot tell counts as busy */
                g_m[i].cpu_ms = v;
            }
        }
        int loading = (g_m[M_ANALYST].pid && !g_m[M_ANALYST].healthy) || (g_m[M_SPECIALIST].pid && !g_m[M_SPECIALIST].healthy);
        if (!loading && m_idle(&g_s, &g_p, sq_now_ms())) { stop_model(M_ANALYST); stop_model(M_SPECIALIST); note("model_unloaded", "info", "deeper model unloaded after being idle"); }
        int hot = throttled_now();
        if (hot != g_throttled) {
            /* plan thermal policy: fewer threads while hot, for models loaded from now on. A loaded model is not restarted:
             * on the Pi that took the resident watcher away for 15 s each time, and the soak runs showed the thread count
             * does not decide the heat. */
            g_throttled = hot;
            note("model_threads", "warn", hot ? "the board is hot: models loaded from now use fewer threads" : "temperature normal again");
        }
        static uint64_t last; if (sq_now_ms() - last > 2000) { last = sq_now_ms(); publish(); }
    }
    for (int i = 0; i < M_COUNT; i++) stop_model((m_role)i);
    return 0;
}
