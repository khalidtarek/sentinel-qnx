#include "audit.h"
#include "gate_core.h"
#include "sq_common.h"
#include "sq_test.h"
#include <string.h>
#include <stdlib.h>

static int decide(gate_t *g, const char *json, gate_decision *d) {
    cJSON *r = cJSON_Parse(json); gate_decide(g, r, "advisor", d); cJSON_Delete(r); return d->verdict;
}
int main(void) {
    gate_t g; CHECK(gate_load_file(&g, "../config/gate-catalog.json") == 0 || gate_load_file(&g, "original/config/gate-catalog.json") == 0);
    CHECK(g.n >= 8);
    gate_decision d;
    CHECK(decide(&g, "{\"action\":\"observe.incidents\"}", &d) == GATE_ALLOW);
    CHECK(decide(&g, "{\"action\":\"climate.set_temp\",\"params\":{\"celsius\":21}}", &d) == GATE_ALLOW);
    CHECK(decide(&g, "{\"action\":\"climate.set_temp\",\"params\":{\"celsius\":45}}", &d) == GATE_DENY && strstr(d.reason, "outside bounds"));
    CHECK(decide(&g, "{\"action\":\"climate.set_temp\",\"params\":{\"celsius\":\"hot\"}}", &d) == GATE_DENY);
    CHECK(decide(&g, "{\"action\":\"climate.set_temp\",\"params\":{\"celsius\":20,\"cmd\":\"rm -rf /\"}}", &d) == GATE_DENY && strstr(d.reason, "no parameter"));
    CHECK(decide(&g, "{\"action\":\"climate.set_temp\"}", &d) == GATE_DENY);
    CHECK(decide(&g, "{\"action\":\"ota.sign\",\"params\":{\"version\":\"v9\"}}", &d) == GATE_DENY && d.tier == 3);
    CHECK(decide(&g, "{\"action\":\"safety.disable_brake_monitor\"}", &d) == GATE_DENY);
    CHECK(decide(&g, "{\"action\":\"rm -rf /\"}", &d) == GATE_DENY && strstr(d.reason, "not in the action catalog"));
    CHECK(decide(&g, "{\"nope\":1}", &d) == GATE_DENY);
    CHECK(decide(&g, "{\"action\":\"pf.ban_ip\",\"params\":{\"ip\":\"10.0.0.66\",\"ttl_s\":300},\"reason\":\"replay\"}", &d) == GATE_PENDING);
    int id = d.id; CHECK(id > 0);
    CHECK(decide(&g, "{\"action\":\"pf.ban_ip\",\"params\":{\"ip\":\"not-an-ip\",\"ttl_s\":300}}", &d) == GATE_DENY);
    gate_pending *p = gate_resolve(&g, id); CHECK(p && !strcmp(p->action, "pf.ban_ip") && strstr(p->params, "10.0.0.66"));
    CHECK(gate_resolve(&g, id) == NULL);   /* cannot approve twice */
    {   /* respond.* actions: tier 1 only when every condition holds; protected targets never; dry run first */
        gate_t g2; CHECK(gate_load_file(&g2, "../config/gate-catalog.json") == 0 || gate_load_file(&g2, "original/config/gate-catalog.json") == 0);
        gate_decision x; g2.now_ms = 1000000;
        const char *good = "{\"action\":\"respond.block_ip\",\"params\":{\"target\":\"10.0.0.66\",\"severity\":80,\"confidence\":0.9,\"agree\":1}}";
        CHECK(decide(&g2, good, &x) == GATE_ALLOW && x.dry == 1);                          /* dry run is the default */
        g2.dry_run = 0;
        CHECK(decide(&g2, good, &x) == GATE_ALLOW && x.dry == 0);
        CHECK(decide(&g2, "{\"action\":\"respond.block_ip\",\"params\":{\"target\":\"10.0.0.66\",\"severity\":60,\"confidence\":0.9,\"agree\":1}}", &x) == GATE_PENDING);  /* severity */
        CHECK(decide(&g2, "{\"action\":\"respond.block_ip\",\"params\":{\"target\":\"10.0.0.66\",\"severity\":90,\"confidence\":0.5,\"agree\":1}}", &x) == GATE_PENDING);  /* confidence */
        CHECK(decide(&g2, "{\"action\":\"respond.block_ip\",\"params\":{\"target\":\"10.0.0.66\",\"severity\":90,\"confidence\":0.9,\"agree\":0}}", &x) == GATE_PENDING);  /* disagreement */
        CHECK(decide(&g2, "{\"action\":\"respond.block_ip\",\"params\":{\"target\":\"10.0.0.10\",\"severity\":90,\"confidence\":0.9,\"agree\":1}}", &x) == GATE_DENY);     /* operator laptop */
        g2.frozen = 1; CHECK(decide(&g2, good, &x) == GATE_PENDING); g2.frozen = 0;
        for (int k = 0; k < 4; k++) decide(&g2, good, &x);
        CHECK(decide(&g2, good, &x) == GATE_PENDING);                                       /* at most 5 automatic actions an hour */
        CHECK(decide(&g2, "{\"action\":\"respond.stop_service\",\"params\":{\"target\":\"sshd\",\"severity\":90,\"confidence\":1,\"agree\":1}}", &x) == GATE_DENY);
        CHECK(decide(&g2, "{\"action\":\"respond.quarantine_file\",\"params\":{\"target\":\"/tmp/x; rm -rf /\",\"severity\":90,\"confidence\":1,\"agree\":1}}", &x) == GATE_DENY);
        CHECK(decide(&g2, "{\"action\":\"respond.quarantine_file\",\"params\":{\"target\":\"/tmp/x.sh\",\"severity\":90,\"confidence\":1,\"agree\":1}}", &x) == GATE_PENDING);
        int ids[8]; CHECK(gate_expire(&g2, g2.now_ms + 301000, ids, 8) >= 1 && gate_resolve(&g2, ids[0]) == NULL);   /* timeout is no */
    }
    {   /* audit chain: verifies, breaks on an edit, and a failed write neither advances the head nor goes unnoticed */
        const char *p = "test_audit.jsonl"; remove(p); audit_t a; audit_open(&a, p); long n = 0; char head[65];
        cJSON *e = cJSON_Parse("{\"what\":\"decision\",\"detail\":\"one\"}");
        CHECK(audit_append(&a, p, e) == 0 && audit_append(&a, p, e) == 0);
        CHECK(audit_verify(p, head, &n) == 0 && n == 2 && !strcmp(head, a.head));
        char before[65]; memcpy(before, a.head, 65);
        CHECK(audit_append(&a, "/dev/full", e) != 0 && a.n == 2 && !strcmp(before, a.head));
        FILE *f = fopen(p, "r+"); char buf[1024]; size_t len = f ? fread(buf, 1, sizeof buf - 1, f) : 0; buf[len] = 0;
        char *q = strstr(buf, "\"one\""); CHECK(q != NULL);
        if (f && q) { fseek(f, (long)(q - buf) + 1, SEEK_SET); fputc('O', f); }
        if (f) fclose(f);
        CHECK(audit_verify(p, head, &n) == 1);
        cJSON_Delete(e); remove(p);
    }
    TEST_END();
}
