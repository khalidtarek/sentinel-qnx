/* collectord core (COL-1, COL-2). */
#include "collector_core.h"
#include "sq_test.h"
#include <string.h>

int main(void) {
    col_factors f = {0};
    CHECK(col_score(&f) == 100);
    f.incidents_60s = 3; CHECK(col_score(&f) == 70);
    f.throttled = 1; f.unexpected_listener = 1; f.integrity_fail = 1; CHECK(col_score(&f) == 10);
    f.incidents_60s = 20; CHECK(col_score(&f) == 0);

    CHECK(col_iso8601_ms("1970-01-01T00:00:00Z") == 0);
    CHECK(col_iso8601_ms("1970-01-02T00:00:01.5Z") == 86401500);
    CHECK(col_iso8601_ms("2026-12-14T15:00:00.000Z") == 1797260400000LL);
    CHECK(col_iso8601_ms("2000-02-29T12:00:00Z") == 951825600000LL);
    CHECK(col_iso8601_ms("garbage") == -1);
    CHECK(col_iso8601_ms("2026-13-01T00:00:00Z") == -1);

    int64_t now = col_iso8601_ms("2026-12-14T15:01:00.000Z");
    const char *ev =
        "{\"ts\":\"2026-12-14T15:00:30.000Z\",\"kind\":\"REPLAY\"}\n"              /* counted */
        "{\"ts\":\"2026-12-14T14:59:00.000Z\",\"kind\":\"REPLAY\"}\n"              /* too old */
        "{\"ts\":\"2026-12-14T15:00:59.000Z\",\"sev\":\"info\",\"kind\":\"start\"}\n" /* info */
        "not json\n"
        "{\"ts\":\"2026-12-14T15:00:10.000Z\",\"sev\":\"high\",\"kind\":\"ip_banned\"}"; /* no trailing newline */
    CHECK(col_count_recent(ev, strlen(ev), now, 60000) == 2);

    col_conn c;
    CHECK(col_parse_conn("tcp        0      0  10.0.0.2.50000         203.0.113.9.4444       ESTABLISHED", &c) == 1 && c.lport == 50000 && c.rport == 4444 && !strcmp(c.raddr, "203.0.113.9"));
    CHECK(col_parse_conn("tcp        0      0  *.22                   *.*                    LISTEN", &c) == 0);
    col_listener ssh = { "tcp", "*", 22 };
    col_parse_conn("tcp        0      0  10.0.0.2.22            10.0.0.77.5555         ESTABLISHED", &c); CHECK(!col_outbound(&c, &ssh, 1));
    col_parse_conn("tcp        0      0  10.0.0.2.50001         10.0.0.77.443          ESTABLISHED", &c); CHECK(col_outbound(&c, &ssh, 1));
    col_parse_conn("tcp        0      0  127.0.0.1.50002        127.0.0.1.8080         ESTABLISHED", &c); CHECK(!col_outbound(&c, &ssh, 1));
    CHECK(col_parse_proc_conn("   1: 0F02000A:C350 097100CB:115C 01", &c) == 1 && !strcmp(c.raddr, "203.0.113.9") && c.rport == 4444);
    CHECK(col_cpu_percent(0, 4000000000u, 5000000000u) == 80 && col_cpu_percent(5, 1, 10) == 0);
    const char *ours[] = { "/mydata/sentinel/bin/" };
    CHECK(col_trusted_exe("/system/bin/sh", ours, 1) && col_trusted_exe("/mydata/sentinel/bin/llama-server", ours, 1));
    CHECK(!col_trusted_exe("/tmp/miner", ours, 1) && !col_trusted_exe("/system/../tmp/miner", ours, 1));

    col_listener l;
    CHECK(col_parse_netstat("tcp        0      0  *.22                   *.*                    LISTEN", &l) == 1 && l.port == 22 && !strcmp(l.proto, "tcp"));
    CHECK(col_parse_netstat("udp        0      0  *.30509                *.*", &l) == 1 && l.port == 30509 && !strcmp(l.addr, "*"));
    CHECK(col_parse_netstat("tcp        0      0  10.0.0.2.22            10.0.0.10.51234        ESTABLISHED", &l) == 0);
    CHECK(col_parse_netstat("tcp        0      0  127.0.0.1.8080         *.*                    LISTEN", &l) == 1 && l.port == 8080 && !strcmp(l.addr, "127.0.0.1"));
    CHECK(col_parse_netstat("Active Internet connections (including servers)", &l) == 0);
    CHECK(col_parse_proc_net("   0: 00000000:1F98 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000", 0, &l) == 1 && l.port == 8088 && !strcmp(l.addr, "0.0.0.0"));
    CHECK(col_parse_proc_net("   1: 0100007F:0016 0100007F:D431 01 00000000:00000000", 0, &l) == 0);
    CHECK(col_parse_proc_net("  12: 0100007F:772D 00000000:0000 07 00000000:00000000", 1, &l) == 1 && l.port == 30509 && !strcmp(l.addr, "127.0.0.1"));
    CHECK(col_parse_proc_net("  sl  local_address rem_address   st", 0, &l) == 0);

    double v;
    CHECK(col_parse_number("temperature: 52.3 C", &v) == 0 && v > 52.2 && v < 52.4);
    CHECK(col_parse_number("throttled=0x50005", &v) == 0 && v == 0x50005);
    CHECK(col_parse_number("no numbers", &v) == -1);
    CHECK(col_temp_c(48500) == 48.5 && col_temp_c(48.5) == 48.5);
    CHECK(col_writable_exe("/tmp/fix") && col_writable_exe("/data/home/root/x") && !col_writable_exe("/system/bin/ksh") && !col_writable_exe("/mydata/sentinel/bin/gated"));
    col_user u; CHECK(col_parse_passwd("toor:x:0:0::/:/bin/sh", &u) && u.uid == 0 && !strcmp(u.name, "toor") && !col_parse_passwd("garbage", &u));
    TEST_END();
}
