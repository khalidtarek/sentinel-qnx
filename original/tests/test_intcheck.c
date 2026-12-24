/* intcheck core + signature path (INT-1..3), no hsmd needed. */
#include "intcheck_core.h"
#include "sq_crypto.h"
#include "sq_test.h"
#include <stdlib.h>
#include <string.h>

#define H "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define H2 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static ic_entry E(const char *hash, const char *path) {
    ic_entry e; memset(&e, 0, sizeof e);
    strcpy(e.sha256, hash); e.mode = 0755; e.size = 10; e.uid = 0; strcpy(e.path, path); return e;
}

int main(void) {
    ic_entry e; char buf[512];
    CHECK(ic_parse_line(H " 0755 1234 0 /mydata/sentinel/bin/sentineld\n", &e) == 0);
    CHECK(e.mode == 0755 && e.size == 1234 && e.uid == 0 && !strcmp(e.path, "/mydata/sentinel/bin/sentineld"));
    CHECK(ic_format_line(&e, buf, sizeof buf) > 0 && !strcmp(buf, H " 0755 1234 0 /mydata/sentinel/bin/sentineld\n"));
    CHECK(ic_parse_line("# comment", &e) == 1);
    CHECK(ic_parse_line("   ", &e) == 1);
    CHECK(ic_parse_line("abc 0755 1 0 /x", &e) == -1);                     /* short hash */
    CHECK(ic_parse_line(H " 0755 1 0 relative/path", &e) == -1);           /* not absolute */
    CHECK(ic_parse_line(H " 0755 1 0 /a b", &e) == -1);                    /* space in path */
    CHECK(ic_parse_line(H " 0755 -5 0 /x", &e) == -1);                     /* negative size */
    CHECK(ic_parse_line("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0755 1 0 /x", &e) == -1);

    ic_entry base[3] = { E(H, "/a"), E(H, "/b"), E(H, "/c") };
    ic_entry cur[3]  = { E(H, "/a"), E(H2, "/c"), E(H, "/d") };            /* /b missing, /c modified, /d new */
    ic_report r; CHECK(ic_compare(base, 3, cur, 3, &r) == 3);
    CHECK(r.n[IC_MODIFIED] == 1 && !strcmp(r.paths[IC_MODIFIED][0], "/c"));
    CHECK(r.n[IC_MISSING] == 1 && !strcmp(r.paths[IC_MISSING][0], "/b"));
    CHECK(r.n[IC_NEW] == 1 && !strcmp(r.paths[IC_NEW][0], "/d"));
    ic_report_free(&r);
    cur[1] = E(H, "/b"); cur[2] = E(H, "/c"); cur[2].mode = 04755;         /* setuid bit added */
    CHECK(ic_compare(base, 3, cur, 3, &r) == 1 && r.n[IC_MODIFIED] == 1); ic_report_free(&r);
    CHECK(ic_compare(base, 3, base, 3, &r) == 0); ic_report_free(&r);

    /* signature over the baseline digest: tampering one byte breaks it */
    sq_sigkey k; CHECK(sq_sigkey_generate(&k) == 0);
    const char *bl = IC_HEADER "\n" H " 0755 10 0 /a\n";
    uint8_t d[32], m[IC_SIG_MSG_LEN], sig[SQ_HYBRID_SIG_MAX]; size_t sl = sizeof sig;
    sq_sha256(bl, strlen(bl), d); ic_sig_message(d, m);
    CHECK(!memcmp(m, "sentinel-qnx intcheck v1\0", 25));
    CHECK(sq_hybrid_sign(&k, m, sizeof m, sig, &sl) == 0);
    CHECK(sq_hybrid_verify(&k, m, sizeof m, sig, sl, NULL) == 1);
    char *t = strdup(bl); t[strlen(t) - 3] = 'b';                         /* "/a" -> "/b" */
    sq_sha256(t, strlen(t), d); ic_sig_message(d, m);
    sq_verify_result vr; CHECK(sq_hybrid_verify(&k, m, sizeof m, sig, sl, &vr) == 0 && !vr.ed_ok && !vr.pq_ok);
    free(t); sq_sigkey_free(&k);
    TEST_END();
}
