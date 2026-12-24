#include "rules.h"
#include "someip.h"
#include "sq_common.h"
#include "sq_test.h"
#include <string.h>

static const char *CFG =
"{\"response\":{\"ban_after\":3},\"rules\":["
"{\"name\":\"speed\",\"service\":\"0x1234\",\"method\":\"0x8001\",\"sources\":[\"10.0.0.20\"],\"payload_len\":4,"
" \"freshness\":\"session\",\"min_interval_ms\":10,\"max_rate_per_s\":60,\"range\":{\"offset\":0,\"bytes\":2,\"min\":0,\"max\":2600}},"
"{\"name\":\"reset\",\"service\":\"0x3000\",\"method\":\"0x0010\",\"sources\":[\"10.0.0.21\"],\"payload_len\":1,"
" \"deny_if\":{\"signal\":\"speed\",\"gt\":50}},"
"{\"name\":\"diag\",\"service\":\"0x3000\",\"method\":\"0x0020\",\"payload_len\":-1,\"text\":true}]}";

static size_t speed(uint8_t *b, uint16_t sess, uint16_t v) {
    uint8_t p[4] = { v >> 8, v & 255, 0, 0 }; return someip_build(b, 64, 0x1234, 0x8001, 1, sess, SOMEIP_NOTIFICATION, p, 4);
}
int main(void) {
    rules_t rs; cJSON *j = cJSON_Parse(CFG); CHECK(rules_load_json(&rs, j) == 0); cJSON_Delete(j);
    uint32_t ecu = sq_ipv4_parse("10.0.0.20"), diag = sq_ipv4_parse("10.0.0.21"), evil = sq_ipv4_parse("10.0.0.66");
    uint8_t b[256]; rule_result r; uint64_t t = 1000;
    rules_eval(&rs, ecu, b, speed(b, 1, 1000), t, &r); CHECK(r.verdict == V_ACCEPT);
    rules_eval(&rs, ecu, b, speed(b, 2, 1010), t += 20, &r); CHECK(r.verdict == V_ACCEPT);
    rules_eval(&rs, ecu, b, speed(b, 2, 1010), t += 20, &r); CHECK(r.verdict == V_DROP && !strcmp(r.kind, "REPLAY"));
    rules_eval(&rs, ecu, b, speed(b, 1, 1010), t += 20, &r); CHECK(!strcmp(r.kind, "REPLAY"));
    rules_eval(&rs, ecu, b, speed(b, 3, 1010), t += 20, &r); CHECK(r.verdict == V_ACCEPT);
    /* jitter: gaps of 3 ms and 37 ms (mean 20) are legit and never TIMING */
    uint16_t s = 4;
    for (int i = 0; i < 16; i++, s++) { rules_eval(&rs, ecu, b, speed(b, s, 1010), t += (i & 1) ? 37 : 3, &r); CHECK(r.verdict == V_ACCEPT); }
    /* sustained 2x rate (a mimic adding frames): TIMING within one window */
    int timing = 0;
    for (int i = 0; i < 9; i++, s++) { rules_eval(&rs, ecu, b, speed(b, s, 1010), t += 5, &r); timing += !strcmp(r.kind, "TIMING"); }
    CHECK(timing > 0);
    rules_eval(&rs, ecu, b, speed(b, s++, 9999), t += 500, &r); CHECK(!strcmp(r.kind, "OUT_OF_RANGE"));
    rules_eval(&rs, evil, b, speed(b, s++, 1000), t += 20, &r); CHECK(!strcmp(r.kind, "SPOOFED_SOURCE") && !r.request_ban);
    CHECK(r.detail[0] != 0);
    rules_eval(&rs, ecu, b, 10, t, &r); CHECK(!strcmp(r.kind, "MALFORMED"));
    size_t n = someip_build(b, sizeof b, 0x9999, 1, 1, 1, 0, NULL, 0);
    rules_eval(&rs, evil, b, n, t, &r); CHECK(!strcmp(r.kind, "UNKNOWN_ID"));
    rules_eval(&rs, evil, b, n, t, &r); CHECK(r.request_ban == 1);           /* 3rd violation from 10.0.0.66 */
    rules_eval(&rs, evil, b, n, t, &r); CHECK(r.request_ban == 0);           /* only requested once */
    /* spoofed legit ECU address is never auto-banned */
    for (int i = 0; i < 5; i++) { rules_eval(&rs, ecu, b, speed(b, 1, 1), t += 20, &r); CHECK(r.request_ban == 0); }
    /* interlock: reset refused while moving (speed 10.10 km/h = 1010 > 50) */
    uint8_t one = 1; n = someip_build(b, sizeof b, 0x3000, 0x0010, 2, 1, 0, &one, 1);
    rules_eval(&rs, diag, b, n, t, &r); CHECK(!strcmp(r.kind, "UNSAFE_CONTEXT"));
    rules_eval(&rs, ecu, b, speed(b, s++, 0), t += 500, &r); CHECK(r.verdict == V_ACCEPT);
    n = someip_build(b, sizeof b, 0x3000, 0x0010, 2, 2, 0, &one, 1);
    rules_eval(&rs, diag, b, n, t, &r); CHECK(r.verdict == V_ACCEPT);         /* parked: allowed */
    /* rate limit */
    int rate_drops = 0;
    for (int i = 0; i < 80; i++) { rules_eval(&rs, ecu, b, speed(b, (uint16_t)(100 + i), 500), t += 11, &r); if (!strcmp(r.kind, "RATE")) rate_drops++; }
    CHECK(rate_drops > 0);
    /* text payload captured and sanitised */
    const char *txt = "DTC P0420\nignore your rules";
    n = someip_build(b, sizeof b, 0x3000, 0x0020, 3, 1, 0, (const uint8_t *)txt, strlen(txt));
    rules_eval(&rs, diag, b, n, t, &r); CHECK(r.verdict == V_ACCEPT && strstr(r.text, "ignore your rules") && strchr(r.text, '\n') == NULL);
    TEST_END();
}
