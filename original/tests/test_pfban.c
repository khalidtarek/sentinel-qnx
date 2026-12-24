#include "pfban_core.h"
#include "sq_common.h"
#include "sq_test.h"
static int bans, unbans;
static int b(uint32_t ip, void *c) { bans++; return 0; }
static int u(uint32_t ip, void *c) { unbans++; CHECK(pfban_match_accept("sshd-session: Accepted publickey for root from 10.0.0.77 port 5 ssh2: ED25519") == sq_ipv4_parse("10.0.0.77"));
    CHECK(pfban_match_accept("sshd: Failed password for root from 10.0.0.77 port 5 ssh2") == 0);
    CHECK(pfban_quiet_hour(2, 0, 5) && !pfban_quiet_hour(5, 0, 5) && pfban_quiet_hour(23, 22, 6) && !pfban_quiet_hour(12, 22, 6) && !pfban_quiet_hour(3, 0, 0));
    return 0; }
int main(void) {
    pfban_t p; pfban_init(&p, 3, 60, 10); p.do_ban = b; p.do_unban = u; pfban_allow(&p, "10.0.0.10");
    CHECK(pfban_match_failure("sshd[812]: Failed password for root from 10.0.0.66 port 5555 ssh2") == sq_ipv4_parse("10.0.0.66"));
    CHECK(pfban_match_failure("sshd[812]: Accepted publickey for qnxuser from 10.0.0.10 port 1") == 0);
    CHECK(pfban_match_failure("Invalid user admin from 10.0.0.77 port 22") == sq_ipv4_parse("10.0.0.77"));
    CHECK(pfban_match_failure("sshd[1]: drop connection #0 from [10.0.0.66]:49358 on [10.0.0.2]:22 penalty: attempted authentication by invalid user") == sq_ipv4_parse("10.0.0.66"));
    CHECK(pfban_match_failure("sshd[1]: drop connection #0 from [10.0.0.66]:49358 on [10.0.0.2]:22 penalty: connections without attempting authentication") == 0);
    const char *l = "sshd[1]: Failed password for root from 10.0.0.66 port 1 ssh2";
    CHECK(pfban_feed_log(&p, l, 1000) == 0); CHECK(pfban_feed_log(&p, l, 2000) == 0);
    CHECK(pfban_feed_log(&p, l, 3000) == 1 && bans == 1);
    CHECK(pfban_feed_log(&p, l, 4000) == 0 && bans == 1);           /* already banned */
    /* window: failures spread over > 60 s do not ban */
    const char *m = "Failed password for x from 10.0.0.88 port 1";
    pfban_feed_log(&p, m, 0); pfban_feed_log(&p, m, 70000); CHECK(pfban_feed_log(&p, m, 140000) == 0);
    /* allowlist */
    const char *a = "Failed password for x from 10.0.0.10 port 1";
    int reported = 0;
    for (int i = 0; i < 10; i++) reported += pfban_feed_log(&p, a, 5000) == PFBAN_ALLOWLISTED;
    CHECK(bans == 1 && reported == 10 / p.max_fails);
    CHECK(pfban_ban(&p, sq_ipv4_parse("10.0.0.10"), 60, "x", 0) == -1);
    /* direct ban + expiry */
    CHECK(pfban_ban(&p, sq_ipv4_parse("10.0.0.99"), 5, "sentinel:REPLAY", 10000) == 1 && bans == 2);
    CHECK(pfban_tick(&p, 12000) == 0);
    CHECK(pfban_tick(&p, 15001) == 2 && unbans == 2);              /* 10.0.0.66 (ttl 10s from 3s) and .99 */
    TEST_END();
}
