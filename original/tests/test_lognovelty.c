#include "lognovelty.h"
#include "sq_test.h"
#include <string.h>
int main(void) {
    lnv_t l; char t[256]; lnv_init(&l, 0, 60, 10);
    CHECK(lnv_observe(&l, "12:00:01.100 sshd[123] Failed password for root from 10.0.0.9 port 4711", 1000, t, sizeof t) == 0);   /* learning */
    CHECK(lnv_observe(&l, "12:00:09.900 sshd[777] Failed password for root from 10.0.0.77 port 99", 61000, t, sizeof t) == 0);    /* same template */
    CHECK(lnv_observe(&l, "12:05:00.000 hsmd[9] DENIED sign by uid 1010", 90000, t, sizeof t) == 1);                                /* new */
    CHECK(strstr(t, "DENIED sign by uid #") != NULL);
    CHECK(lnv_observe(&l, "12:05:01.000 hsmd[9] DENIED sign by uid 1010", 91000, t, sizeof t) == 0);                                /* now known */
    CHECK(lnv_observe(&l, "12:05:02.000 otad[5] something else entirely", 92000, t, sizeof t) == 0);                               /* rate limited (10 s) */
    CHECK(lnv_observe(&l, "12:05:20.000 gated[2] another brand new message", 120000, t, sizeof t) == 1);
    TEST_END();
}
