#include "gate_core.h"
#include "sq_common.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>

const char *gate_verdict_name(int v) { return v == GATE_ALLOW ? "allowed" : v == GATE_PENDING ? "pending_approval" : "denied"; }

int gate_load_json(gate_t *g, cJSON *root) {
    memset(g, 0, sizeof *g); g->next_id = 1;
    cJSON *arr = cJSON_GetObjectItem(root, "actions"), *it;
    if (!cJSON_IsArray(arr)) return -1;
    cJSON_ArrayForEach(it, arr) {
        if (g->n >= GATE_MAX_ACTIONS) break;
        gate_action *a = &g->a[g->n]; memset(a, 0, sizeof *a);
        cJSON *nm = cJSON_GetObjectItem(it, "name"), *t = cJSON_GetObjectItem(it, "tier"), *ds = cJSON_GetObjectItem(it, "desc");
        if (!cJSON_IsString(nm) || !cJSON_IsNumber(t)) return -1;
        snprintf(a->name, sizeof a->name, "%s", nm->valuestring); a->tier = t->valueint;
        if (cJSON_IsString(ds)) snprintf(a->desc, sizeof a->desc, "%s", ds->valuestring);
        cJSON *ps = cJSON_GetObjectItem(it, "params"), *p;
        cJSON_ArrayForEach(p, ps) {
            if (a->np >= GATE_MAX_PARAMS) break;
            gate_param *gp = &a->p[a->np++];
            cJSON *pn = cJSON_GetObjectItem(p, "name"); if (!cJSON_IsString(pn)) return -1;
            snprintf(gp->name, sizeof gp->name, "%s", pn->valuestring);
            cJSON *ty = cJSON_GetObjectItem(p, "type"); gp->is_ip = cJSON_IsString(ty) && !strcmp(ty->valuestring, "ipv4");
            gp->is_str = cJSON_IsString(ty) && !strcmp(ty->valuestring, "string");
            cJSON *mn = cJSON_GetObjectItem(p, "min"), *mx = cJSON_GetObjectItem(p, "max");
            gp->min = cJSON_IsNumber(mn) ? mn->valuedouble : -INFINITY; gp->max = cJSON_IsNumber(mx) ? mx->valuedouble : INFINITY;
        }
        cJSON *au = cJSON_GetObjectItem(it, "auto");
        if (cJSON_IsObject(au)) {
            cJSON *x = cJSON_GetObjectItem(au, "min_severity"), *y = cJSON_GetObjectItem(au, "min_confidence"), *z = cJSON_GetObjectItem(au, "max_per_hour");
            a->has_auto = 1; a->min_severity = cJSON_IsNumber(x) ? x->valuedouble : 70; a->min_confidence = cJSON_IsNumber(y) ? y->valuedouble : 0.8;
            a->max_per_hour = cJSON_IsNumber(z) ? z->valueint : 5;
        }
        g->n++;
    }
    cJSON *pr = cJSON_GetObjectItem(root, "protected"), *x;
    cJSON_ArrayForEach(x, pr) if (cJSON_IsString(x) && g->nprot < GATE_MAX_PROTECTED) snprintf(g->protected_[g->nprot++], sizeof g->protected_[0], "%s", x->valuestring);
    cJSON *to = cJSON_GetObjectItem(root, "approval_timeout_s"); g->approval_timeout_s = cJSON_IsNumber(to) ? to->valueint : 300;
    cJSON *dr = cJSON_GetObjectItem(root, "dry_run"); g->dry_run = !cJSON_IsFalse(dr);     /* dry run unless the catalog says otherwise */
    return 0;
}

int gate_is_protected(const gate_t *g, const char *target) {
    if (!target || !*target) return 0;
    for (int i = 0; i < g->nprot; i++) {
        const char *p = g->protected_[i]; size_t l = strlen(p);
        if (!strcmp(p, target)) return 1;
        if (l && p[l - 1] == '*' && !strncmp(p, target, l - 1)) return 1;       /* prefix, e.g. /usr/bin/ followed by a star */
    }
    return 0;
}

int gate_expire(gate_t *g, uint64_t now, int *out, int max) {
    int n = 0;
    for (int i = 0; i < GATE_MAX_PENDING; i++)
        if (g->q[i].live && g->approval_timeout_s && now - g->q[i].at_ms > (uint64_t)g->approval_timeout_s * 1000) {
            g->q[i].live = 0; if (n < max) out[n] = g->q[i].id; n++;
        }
    return n;
}
int gate_load_file(gate_t *g, const char *path) {
    unsigned char *b = sq_read_file(path, NULL); if (!b) return -1;
    cJSON *r = cJSON_Parse((char *)b); free(b); if (!r) return -1;
    int rc = gate_load_json(g, r); cJSON_Delete(r); return rc;
}

#define DENY(...) do { d->verdict = GATE_DENY; snprintf(d->reason, sizeof d->reason, __VA_ARGS__); g->denied++; return; } while (0)

void gate_decide(gate_t *g, const cJSON *req, const char *caller, gate_decision *d) {
    memset(d, 0, sizeof *d); d->tier = -1;
    cJSON *an = cJSON_GetObjectItem(req, "action");
    if (!cJSON_IsString(an)) DENY("malformed request: no action");
    gate_action *a = NULL;
    for (int i = 0; i < g->n; i++) if (!strcmp(g->a[i].name, an->valuestring)) a = &g->a[i];
    if (!a) DENY("'%.60s' is not in the action catalog", an->valuestring);
    d->tier = a->tier;
    if (a->tier >= 3) DENY("'%s' is tier 3: never allowed from the advisor", a->name);
    cJSON *params = cJSON_GetObjectItem(req, "params");
    /* reject unknown parameters, check each declared one */
    cJSON *p;
    cJSON_ArrayForEach(p, params) {
        int known = 0; for (int i = 0; i < a->np; i++) if (!strcmp(a->p[i].name, p->string)) known = 1;
        if (!known) DENY("'%s' has no parameter '%.32s'", a->name, p->string);
    }
    for (int i = 0; i < a->np; i++) {
        cJSON *v = cJSON_GetObjectItem(params, a->p[i].name);
        if (!v) DENY("'%s' needs parameter '%s'", a->name, a->p[i].name);
        if (a->p[i].is_str) {
            if (!cJSON_IsString(v) || !*v->valuestring || strlen(v->valuestring) > 128 || strstr(v->valuestring, "..") || strpbrk(v->valuestring, ";|&$`\n\r"))
                DENY("'%s.%s' must be a plain name or path", a->name, a->p[i].name);
        } else if (a->p[i].is_ip) {
            if (!cJSON_IsString(v) || !sq_ipv4_parse(v->valuestring)) DENY("'%s.%s' must be an IPv4 address", a->name, a->p[i].name);
        } else {
            if (!cJSON_IsNumber(v)) DENY("'%s.%s' must be a number", a->name, a->p[i].name);
            if (v->valuedouble < a->p[i].min || v->valuedouble > a->p[i].max)
                DENY("'%s.%s'=%g outside bounds [%g, %g]", a->name, a->p[i].name, v->valuedouble, a->p[i].min, a->p[i].max);
        }
    }
    cJSON *tg = cJSON_GetObjectItem(params, "target");
    if (!cJSON_IsString(tg)) tg = cJSON_GetObjectItem(params, "ip");
    if (!strncmp(a->name, "respond.", 8) || !strcmp(a->name, "pf.ban_ip"))
        if (cJSON_IsString(tg) && gate_is_protected(g, tg->valuestring)) DENY("'%.60s' is a protected target", tg->valuestring);
    int need_approval = a->tier == 2;
    char why[120] = "";
    if (a->has_auto) {                                       /* tier 1 only when every condition holds */
        const cJSON *sv = cJSON_GetObjectItem(params, "severity"), *cf = cJSON_GetObjectItem(params, "confidence"), *ag = cJSON_GetObjectItem(params, "agree");
        int recent = 0; for (int i = 0; i < g->nauto; i++) if (g->now_ms - g->auto_at[i] < 3600000) recent++;
        if (g->frozen) snprintf(why, sizeof why, "automation is frozen");
        else if (!sv || sv->valuedouble < a->min_severity) snprintf(why, sizeof why, "severity below %.0f", a->min_severity);
        else if (!cf || cf->valuedouble < a->min_confidence) snprintf(why, sizeof why, "confidence below %.2f", a->min_confidence);
        else if (ag && ag->valuedouble < 1) snprintf(why, sizeof why, "the second reviewer does not agree");
        else if (recent >= a->max_per_hour) snprintf(why, sizeof why, "already %d automatic actions this hour", recent);
        need_approval = why[0] != 0;
    }
    if (need_approval) {
        int slot = -1; for (int i = 0; i < GATE_MAX_PENDING; i++) if (!g->q[i].live) { slot = i; break; }
        if (slot < 0) DENY("approval queue full");
        gate_pending *q = &g->q[slot]; memset(q, 0, sizeof *q);
        q->id = g->next_id++; q->live = 1;
        snprintf(q->action, sizeof q->action, "%s", a->name);
        char *ps = params ? cJSON_PrintUnformatted(params) : NULL; snprintf(q->params, sizeof q->params, "%s", ps ? ps : "{}"); free(ps);
        cJSON *rs = cJSON_GetObjectItem(req, "reason"); snprintf(q->reason, sizeof q->reason, "%s", cJSON_IsString(rs) ? rs->valuestring : "");
        snprintf(q->caller, sizeof q->caller, "%s", caller);
        q->at_ms = g->now_ms;
        d->verdict = GATE_PENDING; d->id = q->id; g->pending++;
        snprintf(d->reason, sizeof d->reason, "'%.48s' needs approval%s%.100s: queued as #%d", a->name, why[0] ? ", " : " (tier 2)", why, q->id);
        return;
    }
    d->verdict = GATE_ALLOW; g->allowed++;
    if (a->has_auto) {
        if (g->dry_run) d->dry = 1;                          /* logged as "would", not executed, until an operator enables tier 1 */
        else g->auto_at[g->nauto++ % 32] = g->now_ms;
        if (g->nauto > 32) g->nauto = 32;
    }
    snprintf(d->reason, sizeof d->reason, "'%s' tier %d within bounds%s", a->name, a->tier, d->dry ? " (dry run: not executed)" : "");
}

gate_pending *gate_resolve(gate_t *g, int id) {
    for (int i = 0; i < GATE_MAX_PENDING; i++) if (g->q[i].live && g->q[i].id == id) { g->q[i].live = 0; return &g->q[i]; }
    return NULL;
}
