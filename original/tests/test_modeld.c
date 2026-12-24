/* Which model may be loaded. */
#include "modeld_core.h"
#include "sq_test.h"
#include <string.h>

int main(void) {
    m_policy p = { 1500, 600, 300, 3, 2 }; m_state s; memset(&s, 0, sizeof s);
    CHECK(m_wake(&s, &p, M_ANALYST, 10000, 12000, 0, 0, 1000000) == M_LOAD);
    CHECK(m_wake(&s, &p, M_ANALYST, 10000, 11000, 0, 0, 1000000) == M_REFUSE_MEMORY);       /* would leave under 1.5 GB */
    s.loaded[M_SPECIALIST] = 1; s.last_swap_ms = 900000; s.last_wake_ms = 900000;
    CHECK(m_wake(&s, &p, M_ANALYST, 10000, 7000, 5000, 0, 1000000) == M_SWAP);             /* an escalation is never rate-limited */
    CHECK(m_wake(&s, &p, M_SPECIALIST, 5000, 7000, 0, 0, 1000000) == M_ALREADY);
    CHECK(!m_idle(&s, &p, 1400000) && m_idle(&s, &p, 1600000));
    CHECK(m_threads(&p, 0) == 3 && m_threads(&p, 1) == 2);
    CHECK(!m_hot(0, 0, 79.9) && m_hot(0, 0, 80) && m_hot(1, 0, 75) && !m_hot(1, 0, 70) && m_hot(0, 1, 40) && !m_hot(0, 0, -1) && !m_hot(1, 0, -1));
    {   /* an escalation takes the slot from the background specialist at once, however recent its load was */
        m_state s2 = {0}; m_policy p2 = { 1500, 600, 300, 3, 2 };
        s2.loaded[M_SPECIALIST] = 1; s2.last_swap_ms = 1000;
        CHECK(m_wake(&s2, &p2, M_ANALYST, 6000, 9000, 5600, 0, 2000) == M_SWAP);
        s2.loaded[M_SPECIALIST] = 0; s2.loaded[M_ANALYST] = 1;
        CHECK(m_wake(&s2, &p2, M_SPECIALIST, 5600, 9000, 6000, 0, 2000) == M_REFUSE_RATE);
    }
    TEST_END();
}
