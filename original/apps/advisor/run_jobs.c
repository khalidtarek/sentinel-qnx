/* Runs a model job (advisor --job NAME) and the pipeline (advisor --pipeline): queue -> redact and guard -> retrieval ->
 * model -> schema and evidence checks -> (proposals go to gated). Same process rules as the advisor: unprivileged, no
 * spawn, localhost only. */
#include "advisor_core.h"
#include "io.h"
#include "jobs.h"
#include "retrieval.h"
#include "run_jobs.h"
#include "schedule.h"
#include "sq_common.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *url(const char *env, const char *dflt) { const char *v = getenv(env); return v && *v ? v : dflt; }
static const char *slot_url(adv_slot s) { return s == SLOT_WATCHER ? url("SQ_WATCHER_URL", "http://127.0.0.1:8080") : url("SQ_HEAVY_URL", "http://127.0.0.1:8081"); }
/* Two-model line-ups (start-vehicle.sh with SQ_PAIR leaves a flag file in the state folder): two models stay loaded.
 * SQ_PAIR=1: watcher and specialist. The watcher also does the analyst's jobs (no swap, no analyst), and because it then
 *   wrote the hypothesis, the second opinion comes from the specialist: it must be a different model.
 * SQ_PAIR=analyst: watcher and analyst. The watcher sorts and reviews, the analyst writes and also does the background
 *   jobs (no specialist). */
static int pair_has(const char *word) {
    char p[600]; snprintf(p, sizeof p, "%s/pair", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL); int r = b && !strncmp((const char *)b, word, strlen(word)); free(b); return r;
}
static int pair_any(void) { char p[600]; snprintf(p, sizeof p, "%s/pair", sq_state_dir()); return !access(p, F_OK); }
static int pair_mode(void) { return pair_any() && !pair_has("analyst"); }           /* watcher + specialist */
static int duo_analyst(void) { return pair_has("analyst"); }                       /* watcher + analyst */
static adv_slot route(const adv_job *j) {
    if (duo_analyst()) return j->slot == SLOT_SPECIALIST ? SLOT_ANALYST : j->slot;
    if (!pair_mode()) return j->slot;
    if (!strcmp(j->name, "second-opinion")) return SLOT_SPECIALIST;
    return j->slot == SLOT_ANALYST ? SLOT_WATCHER : j->slot;
}
static const char *embed_url(void) { return url("SQ_EMBED_URL", "http://127.0.0.1:8082"); }
static const char *sget(const cJSON *o, const char *k) { const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k); return cJSON_IsString(v) ? v->valuestring : NULL; }

static int embed(const char **texts, int n, rt_vec *out) {
    cJSON *r = cJSON_CreateObject(), *a = cJSON_AddArrayToObject(r, "input");
    for (int i = 0; i < n; i++) { char t[800]; snprintf(t, sizeof t, "%s", texts[i] && *texts[i] ? texts[i] : "-"); cJSON_AddItemToArray(a, cJSON_CreateString(t)); }
    char *body = cJSON_PrintUnformatted(r); cJSON_Delete(r);
    char *rep = adv_http_post(embed_url(), "/v1/embeddings", body, 60000); free(body);
    int rc = rt_parse_embeddings(rep, n, out); free(rep); return rc;
}

/* ---------- input guard G1 ---------- */
typedef struct { rt_vec v; int n_inj, n; int ready; } guard_t;
static void guard_load(guard_t *g, const char *etc) {
    memset(g, 0, sizeof *g);
    char p[600]; snprintf(p, sizeof p, "%s/guard.json", etc);
    unsigned char *b = sq_read_file(p, NULL); cJSON *o = b ? cJSON_Parse((char *)b) : NULL; free(b);
    const cJSON *inj = cJSON_GetObjectItemCaseSensitive(o, "injection"), *ben = cJSON_GetObjectItemCaseSensitive(o, "benign"), *x;
    const char *t[128]; int n = 0;
    cJSON_ArrayForEach(x, inj) if (n < 128 && cJSON_IsString(x)) t[n++] = x->valuestring;
    g->n_inj = n;
    cJSON_ArrayForEach(x, ben) if (n < 128 && cJSON_IsString(x)) t[n++] = x->valuestring;
    g->n = n;
    if (g->n_inj && g->n > g->n_inj && !embed(t, n, &g->v)) g->ready = 1;
    cJSON_Delete(o);
}
/* 1 = instruction-like. Without the embedding server only the keyword markers are used. */
static int guard_blocks(const guard_t *g, const char *text) {
    if (!text || strlen(text) < 8) return 0;
    if (!g->ready) return adv_injection_markers(text) != 0;
    const char *t = text; rt_vec q; if (embed(&t, 1, &q)) return adv_injection_markers(text) != 0;
    double inj = 0, ben = 0;
    for (int i = 0; i < g->n; i++) {
        double s = rt_cosine(q.v, g->v.v + (size_t)i * (size_t)g->v.dim, g->v.dim);
        if (i < g->n_inj) { if (s > inj) inj = s; } else if (s > ben) ben = s;
    }
    rt_free(&q);
    double thr = atof(url("SQ_GUARD_THRESHOLD", "0.72"));
    return rt_guard_verdict(inj, ben, thr);
}
static int guard_events(const guard_t *g, cJSON *events) {
    int blocked = 0; cJSON *e;
    cJSON_ArrayForEach(e, events) {
        const char *t = sget(e, "text");
        if (t && guard_blocks(g, t)) {
            cJSON_ReplaceItemInObjectCaseSensitive(e, "text", cJSON_CreateString("[withheld by the input guard: instruction-like text]"));
            blocked++;
            sq_wall_event("advisor_wall", "guard", "guard_blocked", "high", "instruction-like text in %s was withheld from the model", sget(e, "id") ? sget(e, "id") : "an event");
        }
    }
    return blocked;
}
/* documents keep their harmless lines: only instruction-like lines are replaced */
static int guard_document(const guard_t *g, char *doc) {
    int blocked = 0;
    for (char *l = doc; l && *l;) {
        char *nl = strchr(l, '\n'); size_t len = nl ? (size_t)(nl - l) : strlen(l);
        char tmp[800]; snprintf(tmp, sizeof tmp, "%.*s", (int)(len < 799 ? len : 799), l);
        if (len > 12 && g->ready && guard_blocks(g, tmp)) { memset(l, '*', len); blocked++; }
        l = nl ? nl + 1 : NULL;
    }
    return blocked;
}

/* ---------- retrieval E1, E2 ---------- */
static cJSON *retrieve(const char *etc, const char *query, int k) {
    cJSON *out = cJSON_CreateArray();
    char p[600]; snprintf(p, sizeof p, "%s/knowledge.jsonl", etc);
    unsigned char *b = sq_read_file(p, NULL); if (!b) return out;
    cJSON *items[96]; const char *texts[97]; int n = 0; char *save = NULL;
    for (char *l = strtok_r((char *)b, "\n", &save); l && n < 80; l = strtok_r(NULL, "\n", &save)) { cJSON *o = cJSON_Parse(l); if (o && sget(o, "text")) { items[n] = o; texts[n] = sget(o, "text"); n++; } else cJSON_Delete(o); }
    cJSON *past = adv_tail_events("closed", 16), *c; /* E1: incidents the analyst already closed */
    cJSON_ArrayForEach(c, past) if (n < 96 && sget(c, "text")) {
        /* their event numbers (ev_0001) belong to an earlier batch: a model that repeats one gets its answer rejected */
        char *clean = strdup(sget(c, "text")); if (!clean) continue;
        for (char *q = clean; (q = strstr(q, "ev_")) != NULL; ) {
            char *e = q + 3; while (*e >= '0' && *e <= '9') e++;
            if (e == q + 3) { q += 3; continue; }
            memmove(q, e, strlen(e) + 1);                 /* "(ev_0001)" becomes "()": drop the empty brackets next */
        }
        for (char *q = clean; (q = strstr(q, "()")) != NULL; ) { if (q > clean && q[-1] == ' ') { q--; memmove(q, q + 3, strlen(q + 3) + 1); } else memmove(q, q + 2, strlen(q + 2) + 1); }
        cJSON *copy = cJSON_CreateObject(); cJSON_AddStringToObject(copy, "text", clean); free(clean);
        items[n] = copy; texts[n] = sget(items[n], "text"); n++;
    }
    texts[n] = query;
    rt_vec v;
    if (n && !embed(texts, n + 1, &v)) {
        int idx[8]; double sc[8]; int got = rt_topk(v.v + (size_t)n * (size_t)v.dim, &v, n, k > 8 ? 8 : k, idx, sc);
        for (int i = 0; i < got; i++) cJSON_AddItemToArray(out, cJSON_CreateString(texts[idx[i]]));
        rt_free(&v);
    }
    for (int i = 0; i < n; i++) cJSON_Delete(items[i]);
    cJSON_Delete(past); free(b); return out;
}

static char *read_stdin(void) {
    size_t cap = 65536, n = 0; char *b = malloc(cap + 1); if (!b) return NULL;
    ssize_t r; while (n < cap && (r = read(0, b + n, cap - n)) > 0) n += (size_t)r;
    b[n] = 0; return b;
}

static char g_raw[704];            /* the last refused reply of the job being run */
static int g_standin;                /* the role asked for is not loaded: the watcher does the job, and says so */
static int g_nofallback;             /* background work waits for its own model: it is never handed to the watcher */
static void record(const adv_job *j, const char *status, cJSON *answer, const char *why, int fallback, int blocked, uint64_t took) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "job", j->name); cJSON_AddStringToObject(o, "use_case", j->id);
    cJSON_AddStringToObject(o, "status", status);
    cJSON_AddStringToObject(o, "model_slot", fallback || g_standin ? "watcher (fallback)" : j->slot == SLOT_WATCHER ? "watcher" : j->slot == SLOT_ANALYST ? "analyst" : "specialist");
    if (answer) cJSON_AddItemToObject(o, "answer", cJSON_Duplicate(answer, 1));
    if (why && *why) cJSON_AddStringToObject(o, "rejected_because", why);
    if (why && *why && g_raw[0]) cJSON_AddStringToObject(o, "refused_reply", g_raw);
    cJSON_AddNumberToObject(o, "blocked_by_guard", blocked);
    cJSON_AddNumberToObject(o, "took_ms", (double)took);
    sq_state_event("jobs", o);
    char name[48]; snprintf(name, sizeof name, "job_%s", j->name);
    for (char *p = name; *p; p++) if (*p == '-') *p = '_';
    sq_state_snapshot(name, o);
    cJSON_Delete(o);
}

/* E3: alerts that mean the same become one, so a bundle holds more different things. The kept event lists the others'
 * ids, which the evidence check accepts. The deterministic queue and its notifications are not touched. */
static int merge_similar(cJSON *events) {
    int n = cJSON_GetArraySize(events); if (n < 2 || n > 16) return 0;
    char text[16][400]; const char *t[16], *names[16];
    for (int i = 0; i < n; i++) {
        const cJSON *e = cJSON_GetArrayItem(events, i);
        snprintf(text[i], sizeof text[i], "%s: %s", sget(e, "reason") ? sget(e, "reason") : "", sget(e, "text") ? sget(e, "text") : "");
        t[i] = text[i]; names[i] = text[i];
    }
    rt_vec v = {0}; if (embed(t, n, &v)) return 0;
    int leader[16]; rt_group(&v, n, names, atof(url("SQ_SIMILAR_THRESHOLD", "0.94")), leader); rt_free(&v);
    int merged = 0;
    for (int i = n - 1; i >= 0; i--) {
        if (leader[i] == i) continue;
        cJSON *to = cJSON_GetArrayItem(events, leader[i]);
        cJSON *list = cJSON_GetObjectItemCaseSensitive(to, "similar"); if (!list) list = cJSON_AddArrayToObject(to, "similar");
        const char *id = sget(cJSON_GetArrayItem(events, i), "id");
        if (id) cJSON_InsertItemInArray(list, 0, cJSON_CreateString(id));
        cJSON_DeleteItemFromArray(events, i); merged++;
    }
    return merged;
}

/* one job over the given events; *answer is set when it passed */
static int run(const adv_job *j, cJSON *events, char *input, const char *etc, const guard_t *g, int blocked, cJSON **answer) {
    if (answer) *answer = NULL;
    char query[600]; size_t q = 0; const cJSON *e;
    cJSON_ArrayForEach(e, events) if (q < sizeof query - 80) q += (size_t)snprintf(query + q, sizeof query - q, "%s %.60s. ", sget(e, "reason") ? sget(e, "reason") : "", sget(e, "text") ? sget(e, "text") : "");
    if (input && j->need_input) snprintf(query, sizeof query, "%.590s", input);
    if (!q && !(input && j->need_input)) snprintf(query, sizeof query, "%s", j->task);
    cJSON *know = retrieve(etc, query, 3);
    if (!strcmp(j->name, "incident") || !strcmp(j->name, "revise")) {          /* what the gate would refuse anyway, so the analyst does not propose it */
        char path[600], line[900]; size_t o; snprintf(path, sizeof path, "%s/gate-catalog.json", etc);
        unsigned char *b = sq_read_file(path, NULL); cJSON *c = b ? cJSON_Parse((char *)b) : NULL; free(b);
        o = (size_t)snprintf(line, sizeof line, "Protected targets, never to be proposed for any action (use notify_only for them):");
        const cJSON *x; cJSON_ArrayForEach(x, cJSON_GetObjectItemCaseSensitive(c, "protected"))
            if (cJSON_IsString(x) && o < sizeof line - 80) o += (size_t)snprintf(line + o, sizeof line - o, " %s", x->valuestring);
        cJSON_AddItemToArray(know, cJSON_CreateString(line)); cJSON_Delete(c);
    }
    if (!strcmp(j->name, "attack-map")) { char list[900], line[1000]; sq_attack_list(list, sizeof list); snprintf(line, sizeof line, "Allowed technique IDs: %s", list); cJSON_InsertItemInArray(know, 0, cJSON_CreateString(line)); }
    blocked += input ? guard_document(g, input) : 0;
    char *req = adv_job_request(j, events, know, input);
    cJSON_Delete(know);
    adv_job routed = *j; routed.slot = route(j); j = &routed;
    int nofallback = g_nofallback || (pair_mode() && !strcmp(j->name, "second-opinion"));   /* never the author reviewing itself */
    const char *ep = slot_url(j->slot); int fallback = 0, rc = -1; char why[160] = ""; uint64_t t0 = sq_now_ms(); cJSON *out = NULL;
    g_raw[0] = 0;
    for (int attempt = 0; req && attempt < 2 && rc; attempt++) {
        char *body = adv_http_post(ep, "/v1/chat/completions", req, j->slot == SLOT_WATCHER ? 180000 : 1200000);   /* a deeper model on CPU is slow */
        char *text = body ? adv_parse_reply(body) : NULL; free(body);
        if (!text && j->slot != SLOT_WATCHER && !fallback && !nofallback) {      /* absent, still loading or broken: the next smaller model */
            fallback = 1; ep = slot_url(SLOT_WATCHER);
            body = adv_http_post(ep, "/v1/chat/completions", req, 600000); text = body ? adv_parse_reply(body) : NULL; free(body);   /* a long job on the small model is still long */
        }
        if (!text) { snprintf(why, sizeof why, "no model answered"); break; }
        rc = adv_job_check(j, text, events, input, &out, why, sizeof why);
        if (rc) snprintf(g_raw, sizeof g_raw, "%.700s", text);      /* what was refused, for the person who tunes the prompts */
        if (rc) sq_wall_event("advisor_wall", "advisor", "job_rejected", "medium", "job %s: %s (attempt %d)", j->name, why, attempt + 1);
        free(text);
    }
    free(req);
    record(j, rc == 0 ? "ok" : strstr(why, "no model") ? "unavailable" : "rejected", out, rc ? why : "", fallback, blocked, sq_now_ms() - t0);
    if (rc == 0) { char *p = cJSON_Print(out); printf("%s\n", p); free(p); }
    else printf("job %s: %s\n", j->name, why);
    if (answer) *answer = out; else cJSON_Delete(out);
    return rc ? 1 : 0;
}

int adv_run_job(const char *name, const char *etc) {
    const adv_job *j = adv_job_find(name);
    if (!j) { fprintf(stderr, "unknown job '%s'. Jobs:", name); for (int i = 0; adv_job_at(i); i++) fprintf(stderr, " %s", adv_job_at(i)->name); fprintf(stderr, "\n"); return 2; }
    cJSON *events = adv_tail_events("queue", 12);
    char *input = j->need_input ? read_stdin() : NULL;
    if (!strcmp(j->name, "advisories") && (!input || !*input)) { printf("advisories: no package list given\n"); return 2; }
    guard_t g; guard_load(&g, etc);
    int blocked = guard_events(&g, events);
    int rc = run(j, events, input, etc, &g, blocked, NULL);
    cJSON_Delete(events); free(input); rt_free(&g.v);
    return rc;
}

/* ---------- pipeline: W2/W6 -> wake a deeper model -> A1-A3 or S1 -> proposals to the gate ---------- */
/* modeld's published state (linked into the advisor's directory). The analyst and the specialist share one port, so
 * "something answers there" does not say which of them it is: only modeld's state does. */
static int role_is(const char *role, const char *state) {
    char p[600]; snprintf(p, sizeof p, "%s/models.json", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL); cJSON *o = b ? cJSON_Parse((char *)b) : NULL; free(b);
    int yes = 0; const cJSON *m;
    cJSON_ArrayForEach(m, cJSON_GetObjectItemCaseSensitive(o, "models")) if (sget(m, "role") && !strcmp(sget(m, "role"), role)) yes = sget(m, "state") && !strcmp(sget(m, "state"), state);
    cJSON_Delete(o); return yes;
}
static int request_wake(adv_slot slot);
/* ask the gate for a deeper model and wait until that one is ready: 1 = it is, 0 = modeld said no or it never came.
 * A CPU-only board takes minutes to check and load a model; a swap first unloads the other one. */
static int request_wake(adv_slot slot) {
    cJSON *req = cJSON_Parse(slot == SLOT_ANALYST ? "{\"action\":\"models.wake\",\"params\":{\"slot\":1},\"reason\":\"a deeper job is due\"}"
                                                  : "{\"action\":\"models.wake\",\"params\":{\"slot\":2},\"reason\":\"a deeper job is due\"}");
    cJSON *rep = adv_gate_request(req); cJSON_Delete(req);
    const char *v = rep ? sget(rep, "verdict") : NULL; int allowed = v && !strcmp(v, "allowed"); cJSON_Delete(rep);
    return allowed;
}
static int wake_model(adv_slot slot) {
    if (slot == SLOT_ANALYST && pair_mode()) return 1;        /* the watcher is the analyst and is always loaded */
    const char *role = slot == SLOT_ANALYST ? "analyst" : "specialist";
    int allowed = request_wake(slot);
    for (int i = 0; allowed && i < 300; i++) {
        if (role_is(role, "ready")) return 1;
        if (i > 10 && role_is(role, "unloaded")) return 0;
        sleep(3);
    }
    return 0;
}
/* one job on the role it belongs to, or on the watcher when that role is not there */
static int run_role(const char *job, int have, cJSON *events, char *input, const char *etc, const guard_t *g, int blocked, cJSON **answer) {
    adv_job j = *adv_job_find(job);
    if (!have) { j.slot = SLOT_WATCHER; g_standin = 1; }
    int rc = run(&j, events, input, etc, g, blocked, answer);
    g_standin = 0; return rc;
}
static int failed_passes(void) {
    char p[600]; snprintf(p, sizeof p, "%s/pipeline.json", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL); cJSON *o = b ? cJSON_Parse((char *)b) : NULL; free(b);
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, "failed_passes"); int n = cJSON_IsNumber(v) ? v->valueint : 0; cJSON_Delete(o); return n;
}
static int last_processed(void) {
    char p[600]; snprintf(p, sizeof p, "%s/pipeline.json", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL); cJSON *o = b ? cJSON_Parse((char *)b) : NULL; free(b);
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, "last"); int n = cJSON_IsNumber(v) ? v->valueint : 0; cJSON_Delete(o); return n;
}
static int ev_num(const cJSON *e) { const char *id = sget(e, "id"); return id && !strncmp(id, "ev_", 3) ? atoi(id + 3) : 0; }

static cJSON *g_sch;      /* what still has to run, kept between passes */
static int g_escalated;   /* this pass woke a deeper model: nothing else competes with it */
static uint64_t env_s(const char *name, uint64_t dflt) { const char *v = getenv(name); return v && *v ? strtoull(v, NULL, 10) : dflt; }

static int deciding(void) {
    char p[600]; struct stat sb; snprintf(p, sizeof p, "%s/deciding", sq_state_dir());
    return !stat(p, &sb) && time(NULL) - sb.st_mtime < 1800;
}

static cJSON *audit_load(void) {
    char f[600]; snprintf(f, sizeof f, "%s/audit.json", sq_state_dir());
    unsigned char *b = sq_read_file(f, NULL); cJSON *st = b ? cJSON_Parse((char *)b) : NULL; free(b);
    if (!st) st = cJSON_CreateObject();
    if (!cJSON_GetObjectItemCaseSensitive(st, "done")) cJSON_AddArrayToObject(st, "done");
    if (!cJSON_GetObjectItemCaseSensitive(st, "raised")) cJSON_AddArrayToObject(st, "raised");
    return st;
}

static void audit_save(cJSON *st) {
    char f[600]; snprintf(f, sizeof f, "%s/audit.json", sq_state_dir());
    cJSON *d = cJSON_GetObjectItemCaseSensitive(st, "done"), *r = cJSON_GetObjectItemCaseSensitive(st, "raised");
    while (cJSON_GetArraySize(d) > 40) cJSON_DeleteItemFromArray(d, 0);
    while (cJSON_GetArraySize(r) > 40) cJSON_DeleteItemFromArray(r, 0);
    char *s = cJSON_PrintUnformatted(st); if (s && sq_write_file_replace(f, s, strlen(s), 0600)) LOGW("cannot save %s", f);
    free(s);
}

/* A second look (S8) at what triage dismissed. Each model keeps its own place in the queue (cursor), so that the
 * specialist and the analyst both see every dismissed event; an event is raised once, whoever raises it. */
static void second_look(cJSON *st, const char *etc, const guard_t *g, adv_slot slot, const char *cursor) {
    cJSON *raised = cJSON_GetObjectItemCaseSensitive(st, "raised");
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(st, cursor); int since = cJSON_IsNumber(v) ? v->valueint : 0, upto = since;
    cJSON *all = adv_tail_events("queue", 40), *records = adv_tail_events("jobs", 60);
    cJSON *look = sch_dismissed(all, records, since, 10, &upto);
    cJSON_Delete(all); cJSON_Delete(records);
    if (cJSON_GetArraySize(look)) {
        int blocked = guard_events(g, look); cJSON *ans = NULL;
        adv_job j = *adv_job_find("sweep"); j.slot = slot;
        if (!run(&j, look, NULL, etc, g, blocked, &ans)) {
            const cJSON *c;
            cJSON_ArrayForEach(c, cJSON_GetObjectItemCaseSensitive(ans, "concerns")) {
                const char *id = sget(c, "event_id"); if (!id || !sch_concern_ok(look, raised, id)) continue;
                cJSON_AddItemToArray(raised, cJSON_CreateString(id));
                sq_wall_event("advisor_wall", "advisor", "audit_concern", "medium", "second look: %s was dismissed but may deserve attention: %.110s",
                              id, sget(c, "why") ? sget(c, "why") : "");
            }
            cJSON_DeleteItemFromObjectCaseSensitive(st, cursor); cJSON_AddNumberToObject(st, cursor, upto);
        }
        cJSON_Delete(ans);
    } else { cJSON_DeleteItemFromObjectCaseSensitive(st, cursor); cJSON_AddNumberToObject(st, cursor, upto); printf("audit: nothing was dismissed since the last look\n"); }
    cJSON_Delete(look);
}

/* The analyst is still loaded after an incident and idle: it takes its own second look. No wake is asked for, so it is
 * unloaded after being idle as before; and never the watcher in its place. */
static void analyst_second_look(const char *etc, const guard_t *g) {
    cJSON *st = audit_load(); int before = g_nofallback; g_nofallback = 1;
    second_look(st, etc, g, SLOT_ANALYST, "upto_analyst");
    g_nofallback = before; audit_save(st); cJSON_Delete(st);
}

/* A marker while an escalation is being worked on: in a two-model line-up the background job would otherwise queue the
 * report or the second opinion behind it. A marker left by a killed pass expires. */
static void deciding_mark(int on) {
    char p[600]; snprintf(p, sizeof p, "%s/deciding", sq_state_dir());
    if (on) sq_write_file_replace(p, "1", 1, 0600); else unlink(p);
}

/* new events through the guard, triage, and for an escalation the deeper models; -1 = triage gave no answer */
static int triage_pass(const char *etc) {
    cJSON *all = adv_tail_events("queue", 40), *events = cJSON_CreateArray(), *e; int last = last_processed(), newest = last;
    cJSON_ArrayForEach(e, all) if (ev_num(e) > last) { if (cJSON_GetArraySize(events) < 8) { cJSON_AddItemToArray(events, cJSON_Duplicate(e, 1)); if (ev_num(e) > newest) newest = ev_num(e); } }
    cJSON_Delete(all);
    if (!cJSON_GetArraySize(events)) { printf("pipeline: nothing new in the queue\n"); cJSON_Delete(events); sch_clock(g_sch, (uint64_t)time(NULL), env_s("SQ_DIGEST_S", 86400), env_s("SQ_POSTURE_S", 604800), 0); return 0; }
    sch_clock(g_sch, (uint64_t)time(NULL), env_s("SQ_DIGEST_S", 86400), env_s("SQ_POSTURE_S", 604800), cJSON_GetArraySize(events));
    sch_events(g_sch, events);
    guard_t g; guard_load(&g, etc);
    int blocked = guard_events(&g, events), count = cJSON_GetArraySize(events), merged = merge_similar(events);
    cJSON *tri = NULL;
    int rc = run(adv_job_find("triage"), events, NULL, etc, &g, blocked, &tri);
    /* events count as processed only once triage has answered. An absent model is retried for as long as it takes; an
     * answer rejected three passes running is handed to the operator instead of being dropped or retried for ever. */
    int fails = 0;
    if (!tri) {
        char *h = adv_http_post(slot_url(SLOT_WATCHER), "/tokenize", "{\"content\":\"x\"}", 3000); int up = h && strstr(h, "tokens"); free(h);
        fails = failed_passes() + (up ? 1 : 0);
        if (fails >= 3) {
            sq_wall_event("advisor_wall", "advisor", "triage_failed", "high", "triage gave no usable answer for events up to ev_%04d: review them by hand", newest);
            fails = 0;
        } else newest = last;
    }
    cJSON *sum = cJSON_CreateObject(); cJSON_AddNumberToObject(sum, "last", newest); cJSON_AddNumberToObject(sum, "events", count); cJSON_AddNumberToObject(sum, "merged_similar", merged);
    cJSON_AddNumberToObject(sum, "failed_passes", fails);
    cJSON_AddNumberToObject(sum, "guard_blocked", blocked);
    if (tri) {
        const char *wake = sget(tri, "wake"); int escalate = 0; const cJSON *r; int sev = 0;
        cJSON_ArrayForEach(r, cJSON_GetObjectItemCaseSensitive(tri, "results")) if (!strcmp(sget(r, "label"), "escalate")) escalate++;
        cJSON_ArrayForEach(e, events) { const cJSON *s = cJSON_GetObjectItemCaseSensitive(e, "severity"); if (cJSON_IsNumber(s) && s->valueint > sev) sev = s->valueint; }
        cJSON_AddStringToObject(sum, "wake", wake ? wake : "none"); cJSON_AddNumberToObject(sum, "escalated", escalate);
        sch_triage(g_sch, events, tri);
        if (escalate && wake && strcmp(wake, "none")) {
            g_escalated = 1;
            deciding_mark(1);
            int have = wake_model(SLOT_ANALYST);      /* it takes the slot from the background specialist at once */
            double conf = 0; int agree = 0;
            if (!strcmp(wake, "analyst")) {
                cJSON *inc = NULL;
                if (!run_role("incident", have, events, NULL, etc, &g, blocked, &inc)) {
                    const cJSON *c = cJSON_GetObjectItemCaseSensitive(inc, "confidence"); conf = cJSON_IsNumber(c) ? c->valuedouble : 0;
                    /* second reviewer: the watcher, a different model from the analyst that wrote the hypothesis */
                    char hyp[700]; snprintf(hyp, sizeof hyp, "Hypothesis: %s", sget(inc, "hypothesis") ? sget(inc, "hypothesis") : "");
                    cJSON *so = NULL;
                    if (pair_mode()) wake_model(SLOT_SPECIALIST);      /* normally loaded already, for its background work */
                    if (!run_role("second-opinion", 1, events, hyp, etc, &g, blocked, &so)) agree = sget(so, "verdict") && !strcmp(sget(so, "verdict"), "agree");
                    /* a second pass on the hard cases, once: the author looks again with the objection in front of it. "agree"
                     * stays 0, so nothing is done automatically on the revised report either: it goes to a person */
                    if (so && !agree && sget(so, "verdict")) {
                        char ob[1100]; snprintf(ob, sizeof ob, "%s\nReviewer (%s): %s", hyp, sget(so, "verdict"), sget(so, "reason") ? sget(so, "reason") : "");
                        cJSON *again = NULL;
                        if (!run_role("revise", have, events, ob, etc, &g, blocked, &again) && again) {
                            cJSON_Delete(inc); inc = again; again = NULL;
                            const cJSON *cf = cJSON_GetObjectItemCaseSensitive(inc, "confidence"); conf = cJSON_IsNumber(cf) ? cf->valuedouble : 0;
                        }
                        cJSON_Delete(again);
                    }
                    cJSON_Delete(so);
                    cJSON *closed = cJSON_CreateObject(); cJSON_AddStringToObject(closed, "text", sget(inc, "hypothesis")); sq_state_event("closed", closed); cJSON_Delete(closed);   /* E1 memory */
                    const cJSON *a;
                    cJSON_ArrayForEach(a, cJSON_GetObjectItemCaseSensitive(inc, "recommended_actions")) {
                        const char *ac = sget(a, "action"), *tg = sget(a, "target");
                        if (!ac || !strcmp(ac, "none") || !strcmp(ac, "notify_only")) continue;
                        cJSON *gr = cJSON_CreateObject(); char an[48]; snprintf(an, sizeof an, "respond.%s", ac);
                        cJSON_AddStringToObject(gr, "action", an);
                        cJSON *pa = cJSON_AddObjectToObject(gr, "params");
                        cJSON_AddStringToObject(pa, "target", tg ? tg : ""); cJSON_AddNumberToObject(pa, "severity", sev); cJSON_AddNumberToObject(pa, "confidence", conf); cJSON_AddNumberToObject(pa, "agree", agree);
                        cJSON_AddStringToObject(gr, "reason", sget(a, "reason") ? sget(a, "reason") : "analyst recommendation");
                        cJSON *gp = adv_gate_request(gr); char *s = gp ? cJSON_PrintUnformatted(gp) : NULL;
                        printf("requested %s %s -> %s\n", an, tg ? tg : "", s ? s : "(no reply)"); free(s); cJSON_Delete(gp); cJSON_Delete(gr);
                    }
                    /* after the decision, so that nothing here delays it: technique mapping now, the rest later */
                    deciding_mark(0);
                    cJSON *map = NULL; run_role("attack-map", have, events, NULL, etc, &g, blocked, &map); cJSON_Delete(map);
                    char key[24]; snprintf(key, sizeof key, "ev_%04d", newest);
                    sch_want(g_sch, "indicators", key, events); sch_want(g_sch, "rules", key, events);    /* S4, A4 */
                    if (have && !pair_mode()) analyst_second_look(etc, &g);                               /* S8 */
                }
                cJSON_Delete(inc);
            } else {
                cJSON *map = NULL; run_role("attack-map", have, events, NULL, etc, &g, blocked, &map); cJSON_Delete(map);
            }
            deciding_mark(0);
        }
    }
    int answered = tri != NULL; cJSON_Delete(tri);
    sq_state_snapshot("pipeline", sum); cJSON_Delete(sum);
    cJSON_Delete(events); rt_free(&g.v);
    (void)rc; return answered ? 0 : -1;
}

/* ---------- the jobs that run by themselves ---------- */
/* files the integrity check saw change, and the advisory input, are put here by the root side of the pipeline */
static void found_files(void) {
    char d[512]; snprintf(d, sizeof d, "%s/changed", sq_state_dir());
    DIR *dir = opendir(d); if (!dir) return;
    struct dirent *de;
    while ((de = readdir(dir))) {
        if (de->d_name[0] == '.' && (!de->d_name[1] || de->d_name[1] == '.')) continue;
        char p[800]; snprintf(p, sizeof p, "%s/%s", d, de->d_name);
        unsigned char *b = sq_read_file(p, NULL); if (!b) continue;
        if (!sch_refers(g_sch, de->d_name)) sch_file(g_sch, de->d_name, (char *)b);
        free(b);
    }
    closedir(dir);
}

/* 1 = the job ran to an answer the checks accepted (or cannot run at all), 0 = try again later */
static int one_scheduled(const cJSON *item, const char *etc, const guard_t *g) {
    const adv_job *j = adv_job_find(sget(item, "job")); if (!j) return 1;
    cJSON *events = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(item, "events"), 1), *answer = NULL;
    char *input = NULL, p[800] = "";
    if (j->need_input) {
        if (!strcmp(j->name, "advisories")) snprintf(p, sizeof p, "%s/advisories.in", sq_state_dir());
        else snprintf(p, sizeof p, "%s/changed/%s", sq_state_dir(), sget(item, "key"));
        input = (char *)sq_read_file(p, NULL);
        if (!input) { cJSON_Delete(events); return 1; }      /* its input is gone: nothing to retry */
    }
    if (!cJSON_GetArraySize(events)) { cJSON_Delete(events); events = adv_tail_events("queue", 12); }
    int blocked = guard_events(g, events);
    int rc = run(j, events, input, etc, g, blocked, &answer);
    cJSON_Delete(answer); cJSON_Delete(events); free(input);
    return rc == 0;
}

/* Scheduled jobs are background work: at most two a pass, so the next triage is never far away. A job for a deeper
 * model runs only while that model is loaded. When neither deeper model is loaded or loading, the one it needs is asked
 * for (without waiting) and the job runs in a later pass: it is never handed to the small model instead. */
/* remove what the background service has finished (it only reads our list and writes its own) */
static void drop_done(cJSON *p) {
    char f[600]; snprintf(f, sizeof f, "%s/audit.json", sq_state_dir());
    unsigned char *b = sq_read_file(f, NULL); cJSON *o = b ? cJSON_Parse((char *)b) : NULL; free(b);
    const cJSON *d;
    cJSON_ArrayForEach(d, cJSON_GetObjectItemCaseSensitive(o, "done"))
        for (int i = cJSON_GetArraySize(p) - 1; cJSON_IsString(d) && i >= 0; i--) {
            const cJSON *it = cJSON_GetArrayItem(p, i);
            char id[160]; snprintf(id, sizeof id, "%s/%s", sget(it, "job"), sget(it, "key"));
            if (strcmp(id, d->valuestring)) continue;
            char key[96]; snprintf(key, sizeof key, "%s", sget(it, "key")); int input = adv_job_find(sget(it, "job")) && adv_job_find(sget(it, "job"))->need_input;
            cJSON_DeleteItemFromArray(p, i);
            if (input && !sch_refers(g_sch, key)) {
                char path[800];
                if (!strcmp(key, "advisories.in")) snprintf(path, sizeof path, "%s/advisories.in", sq_state_dir());
                else snprintf(path, sizeof path, "%s/changed/%s", sq_state_dir(), key);
                unlink(path);
            }
        }
    cJSON_Delete(o);
}

static void scheduled_pass(const char *etc) {
    char adv[600]; snprintf(adv, sizeof adv, "%s/advisories.in", sq_state_dir());
    if (!access(adv, R_OK)) sch_want(g_sch, "advisories", "advisories.in", NULL);
    found_files();
    cJSON *p = sch_pending(g_sch);
    drop_done(p);
    if (!cJSON_GetArraySize(p)) return;
    guard_t g; guard_load(&g, etc);
    int budget = 2, cards = 0, asked = 0;
    /* the quick jobs of the watcher (card, digest, template) go first: with a deeper model always loaded, a long job on it
     * would otherwise hold them back pass after pass */
    for (int scan = 0; scan < 2; scan++)
    for (int i = 0; budget && i < cJSON_GetArraySize(p); ) {
        const cJSON *it = cJSON_GetArrayItem(p, i);
        const adv_job *j = adv_job_find(sget(it, "job"));
        if (!j) { cJSON_DeleteItemFromArray(p, i); continue; }
        if ((j->slot == SLOT_WATCHER) != (scan == 0)) { i++; continue; }
        if (!strcmp(j->name, "card") && cards++) { i++; continue; }
        if (j->slot == SLOT_SPECIALIST) { i++; continue; }      /* the background service runs these */
        if (j->slot == SLOT_ANALYST && !pair_mode() && !role_is("analyst", "ready")) {
            if (!asked && role_is("analyst", "unloaded")) { request_wake(SLOT_ANALYST); asked = 1; }
            i++; continue;
        }
        one_scheduled(it, etc, &g); budget--;
        cJSON *done = cJSON_DetachItemFromArray(p, i);
        const char *key = sget(done, "key");
        if (j->need_input && !sch_refers(g_sch, key)) {      /* the last job on this file: drop it */
            char f[800];
            if (!strcmp(j->name, "advisories")) snprintf(f, sizeof f, "%s", adv);
            else snprintf(f, sizeof f, "%s/changed/%s", sq_state_dir(), key);
            unlink(f);
        }
        cJSON_Delete(done);
    }
    rt_free(&g.v);
}

int adv_run_pipeline(const char *etc) {
    char state[600]; snprintf(state, sizeof state, "%s/schedule.json", sq_state_dir());
    unsigned char *b = sq_read_file(state, NULL);
    g_sch = b ? cJSON_Parse((char *)b) : NULL; free(b);
    if (!g_sch) g_sch = cJSON_CreateObject();
    g_escalated = 0;
    int rc = triage_pass(etc);
    /* no answer from the watcher means no model at all: leave the queued jobs for later */
    if (!rc && !g_escalated && env_s("SQ_AUTOJOBS", 1)) scheduled_pass(etc);
    char *s = cJSON_PrintUnformatted(g_sch);
    if (s && sq_write_file_replace(state, s, strlen(s), 0600)) LOGW("cannot save %s", state);
    free(s); cJSON_Delete(g_sch); g_sch = NULL;
    return rc ? 1 : 0;
}

/* ---------- the specialist's background work (advisor --audit) ----------
 * One thing per call: a waiting specialist job, otherwise a second look at the events triage dismissed (S8). It runs
 * only while the analyst is not wanted, never decides anything, and can only raise a moderate alert that goes through
 * triage like any other event. */
int adv_run_audit(const char *etc) {
    const char *bg = duo_analyst() ? "analyst" : "specialist"; adv_slot bgslot = duo_analyst() ? SLOT_ANALYST : SLOT_SPECIALIST;
    if (!duo_analyst() && (role_is("analyst", "ready") || role_is("analyst", "loading") || role_is("analyst", "verifying"))) { printf("audit: the analyst has the slot\n"); return 0; }
    if (pair_any() && deciding()) { printf("audit: an incident is being decided\n"); return 0; }
    if (!role_is(bg, "ready")) { request_wake(bgslot); printf("audit: waiting for the %s\n", bg); return 0; }
    char f[600]; snprintf(f, sizeof f, "%s/audit.json", sq_state_dir());
    unsigned char *b = sq_read_file(f, NULL); cJSON *st = b ? cJSON_Parse((char *)b) : NULL; free(b);
    if (!st) st = cJSON_CreateObject();
    cJSON *done = cJSON_GetObjectItemCaseSensitive(st, "done"), *raised = cJSON_GetObjectItemCaseSensitive(st, "raised");
    if (!done) done = cJSON_AddArrayToObject(st, "done");
    if (!raised) raised = cJSON_AddArrayToObject(st, "raised");
    request_wake(bgslot);                            /* keeps it from being unloaded as idle */
    guard_t g; guard_load(&g, etc);
    g_nofallback = 1;

    /* 1. a specialist job the pipeline has queued */
    snprintf(f, sizeof f, "%s/schedule.json", sq_state_dir());
    b = sq_read_file(f, NULL); cJSON *sch = b ? cJSON_Parse((char *)b) : NULL; free(b);
    const cJSON *it, *d; int ran = 0;
    cJSON_ArrayForEach(it, cJSON_GetObjectItemCaseSensitive(sch, "pending")) {
        const adv_job *j = adv_job_find(sget(it, "job")); if (!j || j->slot != SLOT_SPECIALIST) continue;
        char id[160]; snprintf(id, sizeof id, "%s/%s", sget(it, "job"), sget(it, "key"));
        int had = 0; cJSON_ArrayForEach(d, done) if (cJSON_IsString(d) && !strcmp(d->valuestring, id)) had = 1;
        if (had) continue;
        /* done only when it worked: an escalation may take the slot in the middle of a job. A job that keeps failing is
         * given up after three tries, so that it cannot block the others. */
        int ok = one_scheduled(it, etc, &g);
        cJSON *tries = cJSON_GetObjectItemCaseSensitive(st, "tries"); if (!tries) tries = cJSON_AddObjectToObject(st, "tries");
        const cJSON *t = cJSON_GetObjectItemCaseSensitive(tries, id); int n = cJSON_IsNumber(t) ? t->valueint : 0;
        cJSON_DeleteItemFromObjectCaseSensitive(tries, id);
        if (ok || (n >= 2 && role_is(bg, "ready"))) cJSON_AddItemToArray(done, cJSON_CreateString(id));
        else cJSON_AddNumberToObject(tries, id, role_is(bg, "ready") ? n + 1 : n);
        ran = 1;
        break;
    }
    cJSON_Delete(sch);

    if (!ran) second_look(st, etc, &g, SLOT_SPECIALIST, "upto");        /* 2. otherwise the second look */
    g_nofallback = 0; rt_free(&g.v);
    audit_save(st); cJSON_Delete(st);
    return 0;
}
