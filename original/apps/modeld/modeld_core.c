#include "modeld_core.h"

enum m_decision m_wake(const m_state *s, const m_policy *p, m_role want, int need_mb, int free_mb, int freeable_mb, int critical, uint64_t now) {
    if (want != M_ANALYST && want != M_SPECIALIST) return M_REFUSE_MEMORY;
    if (s->loaded[want]) return M_ALREADY;
    m_role other = want == M_ANALYST ? M_SPECIALIST : M_ANALYST;
    int swap = s->loaded[other];
    /* the specialist holds the slot only for background work, so an escalation never waits behind the swap limit */
    if (swap && want != M_ANALYST && !critical && s->last_swap_ms && now - s->last_swap_ms < (uint64_t)p->min_swap_gap_s * 1000) return M_REFUSE_RATE;
    if (free_mb + (swap ? freeable_mb : 0) - need_mb < p->min_free_mb) return M_REFUSE_MEMORY;
    return swap ? M_SWAP : M_LOAD;
}
int m_idle(const m_state *s, const m_policy *p, uint64_t now) {
    return (s->loaded[M_ANALYST] || s->loaded[M_SPECIALIST]) && now - s->last_wake_ms > (uint64_t)p->idle_unload_s * 1000;
}
int m_threads(const m_policy *p, int throttled) { return throttled ? p->threads_hot : p->threads; }
int m_hot(int was_hot, int throttle_flag, double temp_c) { return throttle_flag || temp_c >= 80 || (was_hot && temp_c > 70); }
