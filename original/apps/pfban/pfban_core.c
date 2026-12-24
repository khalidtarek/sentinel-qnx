#include "pfban_core.h"
#include "sq_common.h"
#include <ctype.h>
#include <string.h>

void pfban_init(pfban_t *p, int max_fails, int window_s, int ttl_s) {
    memset(p, 0, sizeof *p); p->max_fails = max_fails; p->window_ms = window_s * 1000; p->default_ttl_s = ttl_s;
}
int pfban_allow(pfban_t *p, const char *ip) {
    uint32_t a = sq_ipv4_parse(ip); if (!a || p->nallow >= PFBAN_ALLOW_MAX) return -1; p->allow[p->nallow++] = a; return 0;
}
static int allowed(pfban_t *p, uint32_t ip) { for (int i = 0; i < p->nallow; i++) if (p->allow[i] == ip) return 1; return 0; }

/* sshd (OpenSSH on QNX) and our own services log these; patterns are deliberately simple */
static const char *FAIL_PATTERNS[] = { "Failed password", "Invalid user", "authentication failure",
                                       "Connection closed by authenticating user", "maximum authentication attempts", NULL };

uint32_t pfban_match_failure(const char *line) {
    int hit = 0; for (int i = 0; FAIL_PATTERNS[i]; i++) if (strstr(line, FAIL_PATTERNS[i])) { hit = 1; break; }
    /* OpenSSH 9.8 penalises a source itself and then drops it without logging further failures (seen on the Pi:
     * only 4 of 6 attempts were logged, below our threshold). A drop for failed authentication is another attempt. */
    if (!hit && strstr(line, "drop connection") && (strstr(line, "penalty: attempted authentication") || strstr(line, "penalty: failed authentication"))) hit = 1;
    if (!hit) return 0;
    const char *f = strstr(line, " from "); if (!f) return 0; f += 6;
    if (*f == '[') f++;
    char ip[16]; int k = 0; while (k < 15 && (isdigit((unsigned char)f[k]) || f[k] == '.')) { ip[k] = f[k]; k++; } ip[k] = 0;
    return sq_ipv4_parse(ip);
}
uint32_t pfban_match_accept(const char *line) {
    if (!strstr(line, "Accepted ") || !strstr(line, " port ")) return 0;
    const char *f = strstr(line, " from "); if (!f) return 0; f += 6;
    if (*f == '[') f++;
    char ip[16]; int k = 0; while (k < 15 && (isdigit((unsigned char)f[k]) || f[k] == '.')) { ip[k] = f[k]; k++; } ip[k] = 0;
    return sq_ipv4_parse(ip);
}
int pfban_allowed(pfban_t *p, uint32_t ip) { return allowed(p, ip); }
int pfban_quiet_hour(int hour, int from, int to) {
    if (from == to) return 0;
    return from < to ? hour >= from && hour < to : hour >= from || hour < to;
}
static pfban_entry *get(pfban_t *p, uint32_t ip) {
    for (int i = 0; i < p->n; i++) if (p->e[i].ip == ip) return &p->e[i];
    if (p->n == PFBAN_MAX) {    /* evict oldest non-banned */
        for (int i = 0; i < p->n; i++) if (!p->e[i].banned) { p->e[i] = p->e[--p->n]; break; }
        if (p->n == PFBAN_MAX) return NULL;
    }
    pfban_entry *e = &p->e[p->n++]; memset(e, 0, sizeof *e); e->ip = ip; return e;
}
int pfban_ban(pfban_t *p, uint32_t ip, int ttl_s, const char *reason, uint64_t now) {
    if (!ip || allowed(p, ip)) return -1;
    pfban_entry *e = get(p, ip); if (!e) return -1;
    if (ttl_s <= 0) ttl_s = p->default_ttl_s;
    e->ban_until_ms = now + (uint64_t)ttl_s * 1000u;
    snprintf(e->reason, sizeof e->reason, "%s", reason);
    if (e->banned) return 0;
    e->banned = 1; p->bans_total++;
    if (p->do_ban) p->do_ban(ip, p->ctx);
    return 1;
}
int pfban_feed_log(pfban_t *p, const char *line, uint64_t now) {
    uint32_t ip = pfban_match_failure(line); if (!ip) return 0;
    pfban_entry *e = get(p, ip); if (!e || e->banned) return 0;
    if (!e->fails || now - e->first_ms > (uint64_t)p->window_ms) { e->fails = 0; e->first_ms = now; }
    if (++e->fails < p->max_fails) return 0;
    if (allowed(p, ip)) { e->fails = 0; return PFBAN_ALLOWLISTED; }    /* report, never ban the ops address */
    return pfban_ban(p, ip, 0, "auth failures", now) == 1;
}
int pfban_tick(pfban_t *p, uint64_t now) {
    int lifted = 0;
    for (int i = 0; i < p->n; i++) if (p->e[i].banned && now >= p->e[i].ban_until_ms) {
        p->e[i].banned = 0; p->e[i].fails = 0; lifted++;
        if (p->do_unban) p->do_unban(p->e[i].ip, p->ctx);
    }
    return lifted;
}
