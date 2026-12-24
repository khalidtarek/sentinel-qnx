#include "schedule.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *sget(const cJSON *o, const char *k) { const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k); return cJSON_IsString(v) ? v->valuestring : ""; }
static double nget(const cJSON *o, const char *k) { const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k); return cJSON_IsNumber(v) ? v->valuedouble : 0; }
static void nset(cJSON *o, const char *k, double v) { cJSON_DeleteItemFromObjectCaseSensitive(o, k); cJSON_AddNumberToObject(o, k, v); }

cJSON *sch_pending(cJSON *st) {
    cJSON *p = cJSON_GetObjectItemCaseSensitive(st, "pending");
    return p ? p : cJSON_AddArrayToObject(st, "pending");
}

int sch_refers(cJSON *st, const char *key) {
    const cJSON *i; cJSON_ArrayForEach(i, sch_pending(st)) if (!strcmp(sget(i, "key"), key)) return 1;
    return 0;
}

int sch_want(cJSON *st, const char *job, const char *key, const cJSON *events) {
    cJSON *p = sch_pending(st); const cJSON *i;
    cJSON_ArrayForEach(i, p) if (!strcmp(sget(i, "job"), job) && !strcmp(sget(i, "key"), key)) return 0;
    if (cJSON_GetArraySize(p) >= SCH_MAX) return 0;
    cJSON *it = cJSON_CreateObject();
    cJSON_AddStringToObject(it, "job", job); cJSON_AddStringToObject(it, "key", key);
    cJSON_AddItemToObject(it, "events", events ? cJSON_Duplicate(events, 1) : cJSON_CreateArray());
    cJSON_AddItemToArray(p, it);
    return 1;
}

static cJSON *one(const cJSON *e) { cJSON *a = cJSON_CreateArray(); cJSON_AddItemToArray(a, cJSON_Duplicate(e, 1)); return a; }

static int waiting(cJSON *st, const char *job) {
    int n = 0; const cJSON *i; cJSON_ArrayForEach(i, sch_pending(st)) n += !strcmp(sget(i, "job"), job);
    return n;
}

void sch_events(cJSON *st, const cJSON *events) {
    /* the most severe first: they are the ones that get the few card places */
    for (int sev = 100; sev >= SCH_CARD_SEV; sev -= 10) {
        const cJSON *e;
        cJSON_ArrayForEach(e, events) {
            int s = (int)nget(e, "severity");
            if (s < sev || (sev < 100 && s >= sev + 10) || waiting(st, "card") >= SCH_CARDS) continue;
            cJSON *a = one(e); sch_want(st, "card", sget(e, "id"), a); cJSON_Delete(a);
        }
    }
    const cJSON *e;
    cJSON_ArrayForEach(e, events) if ((!strcmp(sget(e, "reason"), "log_novelty") || !strcmp(sget(e, "reason"), "new_template")) && !waiting(st, "template")) {
        cJSON *a = one(e); sch_want(st, "template", sget(e, "id"), a); cJSON_Delete(a);
    }
}

void sch_triage(cJSON *st, const cJSON *events, const cJSON *triage) {
    cJSON *counts = cJSON_GetObjectItemCaseSensitive(st, "benign");
    if (!counts) counts = cJSON_AddObjectToObject(st, "benign");
    const cJSON *r, *e;
    cJSON_ArrayForEach(r, cJSON_GetObjectItemCaseSensitive(triage, "results")) {
        if (strcmp(sget(r, "label"), "benign")) continue;
        cJSON_ArrayForEach(e, events) {
            if (strcmp(sget(e, "id"), sget(r, "event_id"))) continue;
            const char *why = sget(e, "reason"); if (!*why) continue;
            int n = (int)nget(counts, why) + 1;
            if (n >= SCH_BENIGN) { cJSON *a = one(e); sch_want(st, "tune", why, a); cJSON_Delete(a); n = 0; }
            nset(counts, why, n);
        }
    }
}

static void periodic(cJSON *st, const char *job, const char *last_k, const char *seen_k, uint64_t now, uint64_t period, int new_events) {
    if (new_events) nset(st, seen_k, nget(st, seen_k) + new_events);
    double last = nget(st, last_k);
    if (last <= 0 || (double)now < last) { nset(st, last_k, (double)now); return; }   /* first pass, or the clock went back */
    if (!period || (double)now - last < (double)period) return;
    if (nget(st, seen_k) > 0) sch_want(st, job, "", NULL);
    nset(st, last_k, (double)now); nset(st, seen_k, 0);
}

void sch_clock(cJSON *st, uint64_t now_s, uint64_t digest_s, uint64_t posture_s, int new_events) {
    periodic(st, "digest", "digest_at", "digest_seen", now_s, digest_s, new_events);
    periodic(st, "posture", "posture_at", "posture_seen", now_s, posture_s, new_events);
}

void sch_file(cJSON *st, const char *name, const char *text) {
    size_t n = strlen(name);
    int script = (text && !strncmp(text, "#!", 2)) || (n > 3 && !strcmp(name + n - 3, ".sh")) || strstr(name, "profile") || strstr(name, "kshrc");
    if (script) { sch_want(st, "script-review", name, NULL); sch_want(st, "script-triage", name, NULL); }
    else sch_want(st, "config-review", name, NULL);
}

static int evnum(const cJSON *e) { const char *id = sget(e, "id"); return !strncmp(id, "ev_", 3) ? atoi(id + 3) : 0; }

static int labelled_benign(const cJSON *triage, const char *id) {
    int benign = 0; const cJSON *j, *r;
    cJSON_ArrayForEach(j, triage) {                       /* the latest answer about an event counts */
        if (strcmp(sget(j, "job"), "triage")) continue;
        cJSON_ArrayForEach(r, cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(j, "answer"), "results"))
            if (!strcmp(sget(r, "event_id"), id)) benign = !strcmp(sget(r, "label"), "benign");
    }
    return benign;
}

cJSON *sch_dismissed(const cJSON *events, const cJSON *triage, int since, int max, int *upto) {
    cJSON *out = cJSON_CreateArray(); const cJSON *e; *upto = since;
    cJSON_ArrayForEach(e, events) {
        int n = evnum(e); if (n <= since) continue;
        if (n > *upto) *upto = n;
        if (!strcmp(sget(e, "reason"), "audit_concern") || !labelled_benign(triage, sget(e, "id"))) continue;
        cJSON *c = cJSON_CreateObject();       /* short: the specialist reads slowly on the Pi */
        cJSON_AddStringToObject(c, "id", sget(e, "id")); cJSON_AddStringToObject(c, "reason", sget(e, "reason"));
        cJSON_AddStringToObject(c, "source", sget(e, "source")); cJSON_AddStringToObject(c, "label", "benign");
        char t[101]; snprintf(t, sizeof t, "%s", sget(e, "text")); cJSON_AddStringToObject(c, "text", t);
        cJSON_AddItemToArray(out, c);
    }
    while (cJSON_GetArraySize(out) > max) cJSON_DeleteItemFromArray(out, 0);
    return out;
}

int sch_concern_ok(const cJSON *looked_at, const cJSON *raised, const char *event_id) {
    const cJSON *x; int seen = 0;
    cJSON_ArrayForEach(x, looked_at) if (!strcmp(sget(x, "id"), event_id)) seen = 1;
    cJSON_ArrayForEach(x, raised) if (cJSON_IsString(x) && !strcmp(x->valuestring, event_id)) return 0;
    return seen;
}
