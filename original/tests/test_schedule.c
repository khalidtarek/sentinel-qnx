/* when the plan's jobs run by themselves */
#include "schedule.h"
#include "sq_test.h"
#include <string.h>

static int has(cJSON *st, const char *job) {
    int n = 0; const cJSON *i;
    cJSON_ArrayForEach(i, sch_pending(st)) n += !strcmp(cJSON_GetObjectItem(i, "job")->valuestring, job);
    return n;
}

int main(void) {
    cJSON *st = cJSON_CreateObject();
    cJSON *ev = cJSON_Parse("[{\"id\":\"ev_0001\",\"severity\":30,\"reason\":\"new_template\"},{\"id\":\"ev_0002\",\"severity\":45,\"reason\":\"TIMING\"},"
                            "{\"id\":\"ev_0003\",\"severity\":70,\"reason\":\"ip_banned\"},{\"id\":\"ev_0004\",\"severity\":60,\"reason\":\"REPLAY\"},"
                            "{\"id\":\"ev_0005\",\"severity\":55,\"reason\":\"rolled_back\"}]");
    sch_events(st, ev);
    CHECK(has(st, "card") == SCH_CARDS && has(st, "template") == 1);
    CHECK(sch_refers(st, "ev_0003") && sch_refers(st, "ev_0004") && sch_refers(st, "ev_0005") && !sch_refers(st, "ev_0002"));
    sch_events(st, ev); CHECK(has(st, "card") == SCH_CARDS && has(st, "template") == 1);      /* no doubles */

    cJSON *tri = cJSON_Parse("{\"results\":[{\"event_id\":\"ev_0002\",\"label\":\"benign\"}]}");
    sch_triage(st, ev, tri); sch_triage(st, ev, tri); CHECK(!has(st, "tune"));
    sch_triage(st, ev, tri); CHECK(has(st, "tune") == 1);

    sch_clock(st, 1000, 100, 1000, 2); CHECK(!has(st, "digest"));           /* the period starts now */
    sch_clock(st, 1099, 100, 1000, 0); CHECK(!has(st, "digest"));
    sch_clock(st, 1100, 100, 1000, 0); CHECK(has(st, "digest") == 1 && !has(st, "posture"));
    cJSON *q = cJSON_CreateObject();
    sch_clock(q, 1000, 100, 0, 0); sch_clock(q, 2000, 100, 0, 0); CHECK(!has(q, "digest"));    /* a quiet period: nothing to report */

    cJSON *f = cJSON_CreateObject();
    sch_file(f, "_data_home_root_.profile", "export PATH=/tmp:$PATH\n"); sch_file(f, "_mydata_x", "#!/bin/sh\n");
    sch_file(f, "_etc_ssh_sshd_config", "PermitRootLogin yes\n");
    CHECK(has(f, "script-review") == 2 && has(f, "script-triage") == 2 && has(f, "config-review") == 1);
    for (int i = 0; i < 40; i++) { char k[8]; snprintf(k, sizeof k, "%d", i); sch_want(f, "card", k, NULL); }
    CHECK(cJSON_GetArraySize(sch_pending(f)) == SCH_MAX);
    cJSON_Delete(st); cJSON_Delete(q); cJSON_Delete(f); cJSON_Delete(ev); cJSON_Delete(tri);
    {   /* the second look: only new events that triage dismissed, never its own alerts, and no concern twice */
        cJSON *evs = cJSON_Parse("[{\"id\":\"ev_0001\",\"reason\":\"a\",\"text\":\"x\"},{\"id\":\"ev_0002\",\"reason\":\"b\",\"text\":\"y\"},"
                                 "{\"id\":\"ev_0003\",\"reason\":\"audit_concern\"},{\"id\":\"ev_0004\",\"reason\":\"c\"}]");
        cJSON *tr = cJSON_Parse("[{\"job\":\"triage\",\"answer\":{\"results\":[{\"event_id\":\"ev_0001\",\"label\":\"benign\"},{\"event_id\":\"ev_0002\",\"label\":\"benign\"},"
                                "{\"event_id\":\"ev_0003\",\"label\":\"benign\"},{\"event_id\":\"ev_0004\",\"label\":\"escalate\"}]}}]");
        int upto; cJSON *got = sch_dismissed(evs, tr, 1, 10, &upto);
        CHECK(upto == 4 && cJSON_GetArraySize(got) == 1 && !strcmp(cJSON_GetObjectItem(cJSON_GetArrayItem(got, 0), "id")->valuestring, "ev_0002"));
        cJSON *raised = cJSON_Parse("[\"ev_0002\"]"), *none = cJSON_CreateArray();
        CHECK(sch_concern_ok(got, none, "ev_0002") && !sch_concern_ok(got, raised, "ev_0002") && !sch_concern_ok(got, none, "ev_0001"));
        cJSON_Delete(evs); cJSON_Delete(tr); cJSON_Delete(got); cJSON_Delete(raised); cJSON_Delete(none);
    }
    TEST_END();
}
