#include "memwatch_core.h"
#include "sq_common.h"
#include <stdlib.h>
#include <string.h>

int mw_decide(mw_policy *mp, long free_kib, mw_decision *d) {
    memset(d, 0, sizeof *d); d->idx = -1;
    /* 1) any process over its own cap is killed - deterministic, independent of system state */
    for (int i = 0; i < mp->n; i++) {
        mw_proc *p = &mp->p[i];
        if (p->pid > 0 && p->limit_kib && p->kib > p->limit_kib) {
            d->idx = i; d->action = p->restart ? MW_RESTART : MW_KILL;
            snprintf(d->why, sizeof d->why, "%s (pid %d) uses %ld MiB, cap %ld MiB", p->name, p->pid, p->kib / 1024, p->limit_kib / 1024);
            return 1;
        }
    }
    /* 2) system low: kill the biggest sacrificial process */
    if (free_kib >= 0 && free_kib < mp->sys_low_kib) {
        int best = -1;
        for (int i = 0; i < mp->n; i++) if (mp->p[i].pid > 0 && mp->p[i].sacrificial && (best < 0 || mp->p[i].kib > mp->p[best].kib)) best = i;
        if (best >= 0) {
            d->idx = best; d->action = mp->p[best].restart ? MW_RESTART : MW_KILL;
            snprintf(d->why, sizeof d->why, "system free %ld MiB below %ld MiB floor; shedding %s (%ld MiB)",
                     free_kib / 1024, mp->sys_low_kib / 1024, mp->p[best].name, mp->p[best].kib / 1024);
            return 1;
        }
    }
    return 0;
}

int mw_load_file(mw_policy *mp, const char *path) {
    memset(mp, 0, sizeof *mp);
    unsigned char *b = sq_read_file(path, NULL); if (!b) return -1;
    cJSON *r = cJSON_Parse((char *)b); free(b); if (!r) return -1;
    cJSON *lo = cJSON_GetObjectItem(r, "system_low_mb"); mp->sys_low_kib = cJSON_IsNumber(lo) ? (long)lo->valuedouble * 1024 : 256 * 1024;
    cJSON *a = cJSON_GetObjectItem(r, "watch"), *it;
    cJSON_ArrayForEach(it, a) {
        if (mp->n >= MW_MAX) break;
        mw_proc *p = &mp->p[mp->n]; memset(p, 0, sizeof *p);
        cJSON *v = cJSON_GetObjectItem(it, "name"); if (!cJSON_IsString(v)) { cJSON_Delete(r); return -1; }
        snprintf(p->name, sizeof p->name, "%s", v->valuestring);
        v = cJSON_GetObjectItem(it, "limit_mb"); p->limit_kib = cJSON_IsNumber(v) ? (long)v->valuedouble * 1024 : 0;
        p->sacrificial = cJSON_IsTrue(cJSON_GetObjectItem(it, "sacrificial"));
        v = cJSON_GetObjectItem(it, "restart_cmd");
        if (cJSON_IsString(v)) { p->restart = 1; snprintf(p->restart_cmd, sizeof p->restart_cmd, "%s", v->valuestring); }
        p->pid = -1; mp->n++;
    }
    cJSON_Delete(r); return 0;
}
