/* Event queue, log templates and the isolation forest. */
#include "drain.h"
#include "eventq.h"
#include "iforest.h"
#include "sq_test.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    static eq_t q; eq_init(&q); eq_rec *r;
    cJSON *a = cJSON_Parse("{\"src\":\"10.0.0.66\",\"kind\":\"REPLAY\",\"sev\":\"high\",\"detail\":\"counter 1 after 9\"}");
    CHECK(eq_push(&q, a, 1, 1000, &r) == EQ_NEW && r->severity == 60 && !strcmp(r->id, "ev_0001"));
    CHECK(eq_push(&q, a, 1, 2000, &r) == EQ_MERGED && r->count == 2);               /* E3: repeats merge */
    CHECK(eq_push(&q, a, 1, 90000, &r) == EQ_NEW && !strcmp(r->id, "ev_0002"));     /* after the window: a new record */
    cJSON *i = cJSON_Parse("{\"src\":\"x\",\"kind\":\"start\",\"sev\":\"info\"}");
    CHECK(eq_push(&q, i, 0, 90001, &r) == EQ_IGNORED && q.counted_only == 1);
    CHECK(eq_severity("startup_modified", "high") >= EQ_NOTIFY_MIN && eq_severity("unknown_kind", "critical") == 90);
    int flood = 0, ignored = 0;                                                      /* alert budget */
    for (int k = 0; k < 80; k++) {
        cJSON_ReplaceItemInObject(a, "src", cJSON_CreateString("s"));
        char s[32]; snprintf(s, sizeof s, "10.1.0.%d", k); cJSON_ReplaceItemInObject(a, "src", cJSON_CreateString(s));
        int rc = eq_push(&q, a, 1, 100000 + (uint64_t)k, &r);
        if (rc == EQ_FLOOD) flood++; else if (rc == EQ_IGNORED) ignored++;
    }
    CHECK(flood == 1 && ignored > 20);
    cJSON_Delete(a); cJSON_Delete(i);

    static drain_t d; int isnew;
    int t1 = drain_add(&d, "sshd[12] Failed password for root from 10.0.0.9 port 4711", &isnew); CHECK(t1 == 1 && isnew);
    CHECK(drain_add(&d, "sshd[88] Failed password for admin from 10.0.0.7 port 22", &isnew) == t1 && !isnew);
    int t2 = drain_add(&d, "hsmd[3] DENIED sign by uid 1010 with key vehicle", &isnew); CHECK(t2 == 2 && isnew);
    char txt[256]; drain_text(&d, t1, txt, sizeof txt); CHECK(strstr(txt, "Failed password for <*> from <*> port <*>"));

    static iforest_t f; static float x[200][IF_DIM];
    for (int k = 0; k < 200; k++) for (int j = 0; j < IF_DIM; j++) x[k][j] = (float)(10 + (k * (j + 3)) % 5);
    if_train(&f, x, 200, 7);
    float normal[IF_DIM] = { 12, 11, 13, 12, 11, 12 }, odd[IF_DIM] = { 400, 90, 13, 80, 11, 70 };
    double sn = if_score(&f, normal), so = if_score(&f, odd);
    CHECK(f.trained && so > 0.65 && so > sn + 0.1);
    CHECK(eq_severity("triage_failed", "high") >= EQ_NOTIFY_MIN && eq_severity("new_user", "high") >= EQ_NOTIFY_MIN);   /* a person is told, no model needed */
    TEST_END();
}
