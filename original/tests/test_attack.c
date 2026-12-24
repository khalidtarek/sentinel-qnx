/* ATT&CK tags are deterministic and attached by sq_state_event (C13). */
#include "sq_common.h"
#include "sq_test.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    CHECK(!strncmp(sq_attack_tag("REPLAY"), "T0830", 5));
    CHECK(!strncmp(sq_attack_tag("RATE"), "T0814", 5));
    CHECK(!strncmp(sq_attack_tag("gate_denied"), "AML.T0051", 9));
    CHECK(sq_attack_tag("MALFORMED") == NULL);            /* no defensible technique: left untagged */
    CHECK(sq_attack_tag(NULL) == NULL);
    CHECK(sq_attack_known("T1078") && sq_attack_known("T1496") && sq_attack_known("T1071"));
    { char all[900]; sq_attack_list(all, sizeof all); CHECK(strstr(all, "T1071 Application Layer Protocol") != NULL); }   /* the whole list still fits */
    CHECK(sq_attack_known("T0830") && sq_attack_known("T1110.001") && sq_attack_known("AML.T0051") && !sq_attack_known("T0830x") && !sq_attack_known("T9999"));
    char dir[] = "/tmp/sq_attack_XXXXXX"; CHECK(mkdtemp(dir) != NULL);
    setenv("SQ_STATE_DIR", dir, 1);
    CHECK(sq_wall_event("incidents", "t", "UNSAFE_CONTEXT", "high", "x") == 0);
    CHECK(sq_wall_event("incidents", "t", "MALFORMED", "low", "y") == 0);
    size_t n; char p[300]; snprintf(p, sizeof p, "%s/incidents.jsonl", dir);
    unsigned char *b = sq_read_file(p, &n); CHECK(b != NULL);
    CHECK(b && strstr((char *)b, "\"attack\":\"T0831 Manipulation of Control\""));
    CHECK(b && strstr((char *)b, "MALFORMED") && !strstr(strstr((char *)b, "MALFORMED"), "\"attack\""));
    free(b);
    TEST_END();
}
