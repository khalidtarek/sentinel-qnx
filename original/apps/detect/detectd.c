/* detectd - event queue, log templates and anomaly score. No model is involved.
 *
 *   detectd [-s state] [-L "slog2info -w"] [-t template_learn_s] [-v vector_s] [-n learn_vectors] [-a threshold] [-k file] [-1]
 * -k keeps the learned samples, so that the anomaly baseline can be collected over days and survives a restart.
 *
 * reads  incidents.jsonl, containment.jsonl (what the other daemons report), sentinel.json, health.json, the log
 * writes queue.jsonl / queue.json (ID, severity, template, count), notify.jsonl (severity >= 70, immediately),
 *        detect.json, and new_template / anomaly incidents. */
#include "drain.h"
#include "eventq.h"
#include "iforest.h"
#include "sq_common.h"
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAXV 720
static eq_t g_q; static drain_t g_d; static iforest_t g_f;
static float g_samples[MAXV][IF_DIM]; static int g_nsamples;

/* the kept samples are raw float vectors; a half-written last one is ignored */
static void samples_load(const char *path) {
    FILE *f = fopen(path, "rb"); if (!f) return;
    while (g_nsamples < MAXV && fread(g_samples[g_nsamples], sizeof g_samples[0], 1, f) == 1) g_nsamples++;
    fclose(f);
}
static void samples_add(const char *path, const float *v) {
    FILE *f = fopen(path, "ab"); if (!f) return;
    if (fwrite(v, sizeof g_samples[0], 1, f) != 1) LOGW("cannot keep a baseline sample in %s", path);
    fclose(f);
}
static long g_notified, g_anomalies, g_templates_new;
static double g_last_score;

typedef struct { const char *name; long off; } tail_t;

static int publish_queue(void) {
    cJSON *o = cJSON_CreateObject(), *a = cJSON_AddArrayToObject(o, "records");
    int from = g_q.n > 50 ? g_q.n - 50 : 0;
    for (int i = from; i < g_q.n; i++) cJSON_AddItemToArray(a, eq_record_json(&g_q.r[i], NULL));
    cJSON_AddNumberToObject(o, "merged_repeats", (double)g_q.merged);
    cJSON_AddNumberToObject(o, "counted_only", (double)g_q.counted_only);
    int rc = sq_state_snapshot("queue", o); cJSON_Delete(o); return rc;
}

static void handle(const cJSON *inc, uint64_t now) {
    const cJSON *m = cJSON_GetObjectItemCaseSensitive(inc, "msg");
    if (!cJSON_IsString(m)) m = cJSON_GetObjectItemCaseSensitive(inc, "detail");
    int isnew = 0, tmpl = cJSON_IsString(m) ? drain_add(&g_d, m->valuestring, &isnew) : 0;
    eq_rec *r = NULL;
    int rc = eq_push(&g_q, inc, tmpl, now, &r);
    if ((rc == EQ_NEW || rc == EQ_FLOOD) && r) {
        char ts[40]; sq_iso8601(ts, sizeof ts);
        cJSON *o = eq_record_json(r, ts);
        sq_state_event("queue", o);
        if (r->severity >= EQ_NOTIFY_MIN) {                     /* operator hears about it without waiting for a model */
            cJSON *n = cJSON_CreateObject();
            cJSON_AddStringToObject(n, "src", "detectd"); cJSON_AddStringToObject(n, "kind", "notify");
            cJSON_AddStringToObject(n, "event_id", r->id); cJSON_AddStringToObject(n, "reason", r->reason);
            cJSON_AddNumberToObject(n, "severity", r->severity); cJSON_AddStringToObject(n, "msg", r->text);
            sq_state_event("notify", n); cJSON_Delete(n); g_notified++;
        }
        cJSON_Delete(o);
    }
}

static int follow_file(tail_t *t, uint64_t now) {
    char p[512]; snprintf(p, sizeof p, "%s/%s.jsonl", sq_state_dir(), t->name);
    struct stat st; if (stat(p, &st)) return 0;
    if (st.st_size < t->off) t->off = 0;                        /* rotated */
    if (st.st_size == t->off) return 0;
    FILE *f = fopen(p, "r"); if (!f) return 0;
    fseek(f, t->off, SEEK_SET);
    char line[2048]; int n = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strchr(line, '\n')) break;                          /* half-written line: read it next time */
        t->off = ftell(f);
        cJSON *o = cJSON_Parse(line);
        /* the advisor's own log is written by the AI's user: only its report that triage failed is taken from it (the queue
         * merges repeats and has an hourly budget, so a hostile advisor cannot flood the operator with it) */
        const cJSON *k = cJSON_GetObjectItemCaseSensitive(o, "kind");
        if (o && (strcmp(t->name, "advisor_wall") || (cJSON_IsString(k) && (!strcmp(k->valuestring, "triage_failed") || !strcmp(k->valuestring, "audit_concern"))))) { handle(o, now); n++; }
        cJSON_Delete(o);
    }
    fclose(f); return n;
}

static double num(const char *snap, const char *key) {
    char p[512]; snprintf(p, sizeof p, "%s/%s.json", sq_state_dir(), snap);
    unsigned char *b = sq_read_file(p, NULL); if (!b) return 0;
    cJSON *o = cJSON_Parse((char *)b); free(b);
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    double d = cJSON_IsNumber(v) ? v->valuedouble : cJSON_IsArray(v) ? cJSON_GetArraySize(v) : 0;
    cJSON_Delete(o); return d;
}

int main(int argc, char **argv) {
    const char *follow =
#ifdef __QNXNTO__
        "slog2info -w";
#else
        NULL;
#endif
    int learn_t = 300, vec_s = 10, learn_n = 30, once = 0, opt; double th = 0.65; const char *keep = NULL;
    while ((opt = getopt(argc, argv, "s:L:t:v:n:a:1k:")) != -1) {
        switch (opt) {
        case 's': sq_state_set_dir(optarg); break; case 'L': follow = *optarg ? optarg : NULL; break;
        case 't': learn_t = atoi(optarg); break; case 'v': vec_s = atoi(optarg); break;
        case 'n': learn_n = atoi(optarg); break; case 'k': keep = optarg; break; case 'a': th = atof(optarg); break; case '1': once = 1; break;
        default: fprintf(stderr, "usage: detectd [-s state] [-L cmd] [-t s] [-v s] [-n vectors] [-a score] [-1]\n"); return 2;
        }
    }
    if (learn_n > MAXV) learn_n = MAXV;
    if (learn_n < 8) learn_n = 8;
    if (vec_s < 1) vec_s = 1;
    sq_log_init("detectd"); signal(SIGPIPE, SIG_IGN);
    eq_init(&g_q);
    tail_t tails[3] = { { "incidents", 0 }, { "containment", 0 }, { "advisor_wall", 0 } };
    FILE *lf = follow ? popen(follow, "r") : NULL;
    uint64_t start = sq_now_ms(), last_vec = start, last_anom = 0, last_pub = 0;
    double prev_drop = num("sentinel", "dropped"); long prev_new = 0; int high_in_window = 0;
    char lbuf[4096]; size_t llen = 0;
    LOGI("templates learn %d s; anomaly baseline %d vectors of %d s, threshold %.2f; log: %s", learn_t, learn_n, vec_s, th, follow ? follow : "(none)");
    if (keep) {
        samples_load(keep);
        if (g_nsamples >= learn_n) { if_train(&g_f, (const float (*)[IF_DIM])g_samples, g_nsamples, 1); LOGI("anomaly baseline restored from %d kept samples", g_nsamples); }
        else if (g_nsamples) LOGI("%d of %d baseline samples kept from before", g_nsamples, learn_n);
    }
    for (;;) {
        struct pollfd pf = { lf ? fileno(lf) : -1, POLLIN, 0 };
        poll(&pf, 1, once ? 0 : 500);
        uint64_t now = sq_now_ms();
        int got = follow_file(&tails[0], now) + follow_file(&tails[1], now) + follow_file(&tails[2], now);
        if (lf && (pf.revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(fileno(lf), lbuf + llen, sizeof lbuf - 1 - llen);
            if (r <= 0) { pclose(lf); lf = NULL; }
            else {
                llen += (size_t)r; lbuf[llen] = 0; char *nl;
                while ((nl = strchr(lbuf, '\n'))) {
                    *nl = 0;
                    int isnew = 0, id = strstr(lbuf, "detectd") ? 0 : drain_add(&g_d, lbuf, &isnew);   /* not our own lines */
                    if (isnew && now - start > (uint64_t)learn_t * 1000) {
                        static uint64_t last_new; char t[256]; drain_text(&g_d, id, t, sizeof t);
                        if (now - last_new > 30000) { last_new = now; g_templates_new++; sq_wall_event("incidents", "detectd", "new_template", "low", "new log template T%d: %.160s", id, t); }
                    }
                    memmove(lbuf, nl + 1, llen - (size_t)(nl + 1 - lbuf) + 1); llen = strlen(lbuf);
                }
                if (llen >= sizeof lbuf - 1) llen = 0;
            }
        }
        for (int i = g_q.n - 1; i >= 0 && now - g_q.r[i].last_ms < 600; i--) if (g_q.r[i].severity >= 45) high_in_window = 1;
        if (now - last_vec >= (uint64_t)vec_s * 1000) {
            last_vec = now;
            double drop = num("sentinel", "dropped"), listeners = num("health", "listeners"), freemb = num("health", "free_mb"), procs = num("health", "procs");
            long fresh = (long)g_q.next_id - 1 - prev_new; prev_new = (long)g_q.next_id - 1;
            float v[IF_DIM] = { (float)fresh, (float)(drop - prev_drop), (float)listeners, (float)procs, (float)(freemb / 100.0), (float)g_q.merged };
            static double prev_merged; v[5] = (float)(g_q.merged - prev_merged); prev_merged = (double)g_q.merged;
            prev_drop = drop;
            if (!g_f.trained) {
                if (!high_in_window) { if (keep) samples_add(keep, v); memcpy(g_samples[g_nsamples++], v, sizeof v); }   /* never learn from a flagged period */
                if (g_nsamples >= learn_n) { if_train(&g_f, (const float (*)[IF_DIM])g_samples, g_nsamples, 1); sq_wall_event("incidents", "detectd", "start", "info", "anomaly baseline learned from %d quiet samples and frozen", g_nsamples); }
            } else {
                g_last_score = if_score(&g_f, v);
                if (g_last_score > th && (!last_anom || now - last_anom > 600000)) {   /* a lasting oddity is one alert, not one a minute */
                    last_anom = now; g_anomalies++;
                    sq_wall_event("incidents", "detectd", "anomaly", "medium", "metrics unlike the learned baseline (score %.2f): events %.0f, dropped %.0f, listeners %.0f, processes %.0f", g_last_score, v[0], v[1], v[2], v[3]);
                }
            }
            high_in_window = 0;
        }
        if (got || now - last_pub >= 2000) {
            last_pub = now; publish_queue();
            cJSON *o = cJSON_CreateObject();
            cJSON_AddNumberToObject(o, "templates", g_d.n); cJSON_AddNumberToObject(o, "new_templates", (double)g_templates_new);
            cJSON_AddBoolToObject(o, "baseline_trained", g_f.trained); cJSON_AddNumberToObject(o, "baseline_samples", g_nsamples);
            cJSON_AddNumberToObject(o, "anomaly_score", g_last_score); cJSON_AddNumberToObject(o, "anomalies", (double)g_anomalies);
            cJSON_AddNumberToObject(o, "queued", (double)(g_q.next_id - 1)); cJSON_AddNumberToObject(o, "notified", (double)g_notified);
            sq_state_snapshot("detect", o); cJSON_Delete(o);
        }
        if (once) break;
    }
    return 0;
}
