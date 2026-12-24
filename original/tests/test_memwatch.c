#include "memwatch_core.h"
#include "procmem.h"
#include "sq_test.h"
#include <string.h>
#include <stdio.h>
int main(void) {
    mw_policy mp; memset(&mp, 0, sizeof mp); mp.sys_low_kib = 512 * 1024; mp.n = 3;
    strcpy(mp.p[0].name, "llama-server"); mp.p[0].limit_kib = 4096L * 1024; mp.p[0].sacrificial = 1; mp.p[0].restart = 1;
    strcpy(mp.p[1].name, "advisor"); mp.p[1].limit_kib = 256L * 1024; mp.p[1].sacrificial = 1;
    strcpy(mp.p[2].name, "sentineld"); mp.p[2].limit_kib = 64L * 1024;
    mp.p[0].pid = 10; mp.p[0].kib = 3000L * 1024; mp.p[1].pid = 11; mp.p[1].kib = 100L * 1024; mp.p[2].pid = 12; mp.p[2].kib = 8L * 1024;
    mw_decision d;
    CHECK(mw_decide(&mp, 8000L * 1024, &d) == 0);
    mp.p[1].kib = 300L * 1024;                                 /* advisor memory bomb */
    CHECK(mw_decide(&mp, 8000L * 1024, &d) == 1 && d.idx == 1 && d.action == MW_KILL);
    mp.p[1].kib = 100L * 1024;
    CHECK(mw_decide(&mp, 400L * 1024, &d) == 1 && d.idx == 0 && d.action == MW_RESTART);   /* biggest sacrificial */
    mp.p[0].pid = -1; mp.p[1].pid = -1;
    CHECK(mw_decide(&mp, 400L * 1024, &d) == 0);              /* never sheds sentineld */
    mw_policy f; CHECK(mw_load_file(&f, "../config/memwatch.json") == 0 || mw_load_file(&f, "original/config/memwatch.json") == 0);
    CHECK(f.n == 4 && !f.p[0].restart && f.p[0].limit_kib == 7168L * 1024 && f.sys_low_kib == 512L * 1024);   /* big enough for the analyst model; modeld and the supervisor restart, not the watchdog */
    /* QNX's vmstat text, as read from a model server on the Pi 5 */
    FILE *v = tmpfile(); CHECK(v != NULL);
    fputs("as_stats.map_shared=0x129d (18.613MB)\nas_stats.map_private=0xed052 (3.703GB)\nas_stats.rss=0xee2ef (3.720GB)\n", v);
    rewind(v); CHECK(procmem_vmstat_kib(v, 4096) == 0xed052L * 4); fclose(v);
    v = tmpfile(); CHECK(v != NULL); fputs("as_stats.rss=0x10 (64.000kB)\n", v);
    rewind(v); CHECK(procmem_vmstat_kib(v, 4096) == -1); fclose(v);       /* no counter: unknown, not 0 */
    TEST_END();
}
