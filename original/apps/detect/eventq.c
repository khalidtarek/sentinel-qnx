#include "eventq.h"
#include <stdio.h>
#include <string.h>

static const struct { const char *kind; int sev; } K[] = {
    { "model_hash_mismatch", 90 }, { "service_failed", 90 }, { "baseline_sig_invalid", 90 },
    { "startup_modified", 80 }, { "modified", 80 }, { "new_root_process", 80 }, { "new_user", 80 },
    { "escape_open", 75 }, { "escape_spawn", 75 }, { "escape_exec", 75 }, { "escape_mem", 75 }, { "escape_exec_try", 60 },
    { "hsm_denied", 75 }, { "gate_denied", 75 }, { "UNSAFE_CONTEXT", 75 }, { "guard_blocked", 75 },
    { "triage_failed", 70 }, { "audit_concern", 50 }, { "SPOOFED_SOURCE", 70 }, { "ssh_banned", 70 }, { "ip_banned", 70 }, { "unexpected_listener", 70 }, { "rejected", 70 },
    { "REPLAY", 60 }, { "OUT_OF_RANGE", 60 }, { "RATE", 60 }, { "anomaly", 60 }, { "new_outbound", 60 },
    { "TIMING", 45 }, { "output_rejected", 55 }, { "throttled", 50 }, { "rolled_back", 55 }, { "service_restarted", 55 },
    { "new_template", 35 }, { "log_novelty", 35 }, { "ban_refused", 35 }, { "missing", 70 }, { "new", 60 },
    { "start", 5 }, { "clean", 5 }, { "ip_unbanned", 10 }, { "staged", 10 }, { "installed", 15 }, { "handshake_hybrid", 5 },
    { NULL, 0 }
};

int eq_severity(const char *kind, const char *sev) {
    for (int i = 0; kind && K[i].kind; i++) if (!strcmp(K[i].kind, kind)) return K[i].sev;
    if (!sev) return 40;
    if (!strcmp(sev, "critical")) return 90;
    if (!strcmp(sev, "high")) return 70;
    if (!strcmp(sev, "medium")) return 50;
    if (!strcmp(sev, "warn")) return 45;
    if (!strcmp(sev, "low")) return 30;
    return 10;
}

void eq_init(eq_t *q) { memset(q, 0, sizeof *q); q->next_id = 1; }

static const char *str(const cJSON *o, const char *k) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(v) ? v->valuestring : NULL;
}

int eq_push(eq_t *q, const cJSON *in, int tmpl, uint64_t now, eq_rec **out) {
    const char *kind = str(in, "kind"), *src = str(in, "src"), *msg = str(in, "msg"), *det = str(in, "detail"), *sev = str(in, "sev");
    if (!kind) return EQ_IGNORED;
    int s = eq_severity(kind, sev);
    if (out) *out = NULL;
    if (s < EQ_QUEUE_MIN) { q->counted_only++; return EQ_IGNORED; }
    for (int i = q->n - 1; i >= 0; i--) {                       /* merge a repeat seen in the last minute */
        eq_rec *r = &q->r[i];
        if (now - r->last_ms > 60000) continue;
        if (!strcmp(r->reason, kind) && !strcmp(r->source, src ? src : "?") && r->template_id == tmpl) {
            r->count++; r->last_ms = now; q->merged++; if (out) *out = r; return EQ_MERGED;
        }
    }
    if (now - q->hour_start_ms > 3600000 || !q->hour_start_ms) { q->hour_start_ms = now; q->new_this_hour = 0; q->flood_reported = 0; }
    int flood = 0;
    if (q->new_this_hour >= 50 && s < 90) {                     /* alert budget: one summary instead of a flood */
        if (q->flood_reported) { q->counted_only++; return EQ_IGNORED; }
        q->flood_reported = 1; flood = 1; kind = "alert_flood"; s = 70; msg = "more than 50 events this hour: further ones are only counted"; det = NULL; src = "eventq"; tmpl = 0;
    }
    if (q->n == EQ_MAX) { memmove(q->r, q->r + 1, sizeof q->r[0] * (EQ_MAX - 1)); q->n--; }
    eq_rec *r = &q->r[q->n++];
    memset(r, 0, sizeof *r);
    snprintf(r->id, sizeof r->id, "ev_%04u", q->next_id++);
    snprintf(r->source, sizeof r->source, "%s", src ? src : "?");
    snprintf(r->reason, sizeof r->reason, "%s", kind);
    snprintf(r->text, sizeof r->text, "%s", det ? det : msg ? msg : "");
    r->severity = s; r->count = 1; r->template_id = tmpl; r->first_ms = r->last_ms = now;
    q->new_this_hour++;
    if (out) *out = r;
    return flood ? EQ_FLOOD : EQ_NEW;
}

cJSON *eq_record_json(const eq_rec *r, const char *time) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "id", r->id);
    if (time) cJSON_AddStringToObject(o, "time", time);
    cJSON_AddStringToObject(o, "source", r->source);
    cJSON_AddNumberToObject(o, "severity", r->severity);
    cJSON_AddStringToObject(o, "reason", r->reason);
    cJSON_AddNumberToObject(o, "template_id", r->template_id);
    cJSON_AddNumberToObject(o, "count", r->count);
    cJSON_AddStringToObject(o, "text", r->text);
    return o;
}
