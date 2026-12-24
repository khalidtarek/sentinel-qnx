/* pfban core: fail2ban-style log watcher + ban table with expiry.
 * Platform actions (pfctl) are injected as callbacks so the logic is testable. */
#ifndef PFBAN_CORE_H
#define PFBAN_CORE_H
#include <stdint.h>
#define PFBAN_MAX 128
#define PFBAN_ALLOW_MAX 16

typedef struct { uint32_t ip; int fails; uint64_t first_ms; uint64_t ban_until_ms; int banned; char reason[48]; } pfban_entry;
typedef struct {
    pfban_entry e[PFBAN_MAX]; int n;
    uint32_t allow[PFBAN_ALLOW_MAX]; int nallow;
    int max_fails; int window_ms; int default_ttl_s;
    int (*do_ban)(uint32_t ip, void *ctx);
    int (*do_unban)(uint32_t ip, void *ctx);
    void *ctx;
    unsigned long bans_total;
} pfban_t;

void pfban_init(pfban_t *p, int max_fails, int window_s, int ttl_s);
int  pfban_allow(pfban_t *p, const char *ip);
/* feed one log line; returns 1 if it caused a ban, PFBAN_ALLOWLISTED if an allowlisted address
 * reached the failure threshold (reported, not banned; counter restarts), else 0 */
#define PFBAN_ALLOWLISTED 2
int  pfban_feed_log(pfban_t *p, const char *line, uint64_t now_ms);
/* direct ban (from Sentinel / gate); returns 1 if newly banned, 0 if already, -1 if allowlisted/err */
int  pfban_ban(pfban_t *p, uint32_t ip, int ttl_s, const char *reason, uint64_t now_ms);
/* expire bans; returns number lifted */
int  pfban_tick(pfban_t *p, uint64_t now_ms);
/* extract IPv4 after "from " in an auth-failure line; 0 if not a failure line */
uint32_t pfban_match_failure(const char *line);
/* IPv4 of a successful sshd login ("Accepted ... from A port N"); 0 if the line is something else */
uint32_t pfban_match_accept(const char *line);
int  pfban_allowed(pfban_t *p, uint32_t ip);
/* is `hour` (0..23) inside the quiet window [from, to)? The window may wrap midnight; from == to means off */
int  pfban_quiet_hour(int hour, int from, int to);
#endif
