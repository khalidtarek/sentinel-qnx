/* Model manager decisions: which model may be loaded now. Pure code, host-tested. */
#ifndef MODELD_CORE_H
#define MODELD_CORE_H
#include <stdint.h>
typedef enum { M_WATCHER = 0, M_ANALYST = 1, M_SPECIALIST = 2, M_EMBED = 3, M_COUNT = 4 } m_role;
typedef struct {
    int min_free_mb;          /* kept free after loading */
    int idle_unload_s;        /* a deeper model is unloaded after this long without a wake */
    int min_swap_gap_s;       /* at most one swap per this period, except for a critical event */
    int threads, threads_hot; /* normal, and while throttling */
} m_policy;
typedef struct {
    int loaded[M_COUNT]; uint64_t last_wake_ms, last_swap_ms; int swaps;
} m_state;
enum m_decision { M_ALREADY, M_LOAD, M_SWAP, M_REFUSE_MEMORY, M_REFUSE_RATE };
/* The analyst is the escalation model: a swap towards it is never rate-limited. want = M_ANALYST or M_SPECIALIST. need_mb = what that model takes; freeable_mb = what unloading the other frees. */
enum m_decision m_wake(const m_state *s, const m_policy *p, m_role want, int need_mb, int free_mb, int freeable_mb, int critical, uint64_t now_ms);
int  m_idle(const m_state *s, const m_policy *p, uint64_t now_ms);   /* 1 = unload the deeper model */
int  m_threads(const m_policy *p, int throttled);
/* hot from 80 C (or the throttle flag) until it has cooled to 70 C: a board hovering at the limit must not flap.
 * temp_c < 0 = no temperature known. */
int  m_hot(int was_hot, int throttle_flag, double temp_c);
#endif
