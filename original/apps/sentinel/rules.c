#include "rules.h"
#include "someip.h"
#include "sq_common.h"
#include <stdlib.h>
#include <string.h>

const char *rule_kinds[] = { "OK", "MALFORMED", "UNKNOWN_ID", "SPOOFED_SOURCE", "BAD_LENGTH", "REPLAY",
                             "TIMING", "RATE", "OUT_OF_RANGE", "UNSAFE_CONTEXT", NULL };
static int kind_idx(const char *k) { for (int i = 0; rule_kinds[i]; i++) if (!strcmp(rule_kinds[i], k)) return i; return 0; }

static long num(cJSON *o, const char *k, long def) {
    cJSON *v = cJSON_GetObjectItem(o, k);
    if (cJSON_IsNumber(v)) return (long)v->valuedouble;
    if (cJSON_IsString(v)) return strtol(v->valuestring, NULL, 0);
    return def;
}

int rules_load_json(rules_t *rs, cJSON *root) {
    memset(rs, 0, sizeof *rs);
    cJSON *resp = cJSON_GetObjectItem(root, "response");
    rs->ban_after = (int)num(resp, "ban_after", 3); rs->ban_ttl_s = (int)num(resp, "ban_ttl_s", 300);
    cJSON *arr = cJSON_GetObjectItem(root, "rules"), *it;
    if (!cJSON_IsArray(arr)) return -1;
    cJSON_ArrayForEach(it, arr) {
        if (rs->n >= RULES_MAX) break;
        rule_t *r = &rs->r[rs->n]; memset(r, 0, sizeof *r);
        cJSON *nm = cJSON_GetObjectItem(it, "name"); if (!cJSON_IsString(nm)) return -1;
        snprintf(r->name, sizeof r->name, "%s", nm->valuestring);
        r->service = (uint16_t)num(it, "service", 0); r->method = (uint16_t)num(it, "method", 0);
        cJSON *src = cJSON_GetObjectItem(it, "sources"), *s;
        cJSON_ArrayForEach(s, src) if (cJSON_IsString(s) && r->nsources < RULE_MAX_SRC) r->sources[r->nsources++] = sq_ipv4_parse(s->valuestring);
        r->payload_len = (int)num(it, "payload_len", -1);
        cJSON *fr = cJSON_GetObjectItem(it, "freshness"); r->freshness = cJSON_IsString(fr) && !strcmp(fr->valuestring, "session");
        r->min_interval_ms = (int)num(it, "min_interval_ms", 0); r->max_rate_per_s = (int)num(it, "max_rate_per_s", 0);
        cJSON *rg = cJSON_GetObjectItem(it, "range");
        if (rg) { r->range_on = 1; r->range_off = (int)num(rg, "offset", 0); r->range_bytes = (int)num(rg, "bytes", 2);
                  r->range_min = num(rg, "min", 0); r->range_max = num(rg, "max", 0); }
        r->is_text = cJSON_IsTrue(cJSON_GetObjectItem(it, "text"));
        r->deny_if_signal = -1;
        cJSON *di = cJSON_GetObjectItem(it, "deny_if");
        if (di) { cJSON *sig = cJSON_GetObjectItem(di, "signal");
                  for (int j = 0; j < rs->n; j++) if (cJSON_IsString(sig) && !strcmp(rs->r[j].name, sig->valuestring)) r->deny_if_signal = j;
                  r->deny_if_gt = num(di, "gt", 0);
                  if (r->deny_if_signal < 0) { LOGE("rule %s: interlock signal must be defined earlier", r->name); return -1; } }
        rs->n++;
    }
    return 0;
}
int rules_load_file(rules_t *rs, const char *path) {
    unsigned char *b = sq_read_file(path, NULL); if (!b) return -1;
    cJSON *root = cJSON_Parse((char *)b); free(b); if (!root) return -1;
    int rc = rules_load_json(rs, root); cJSON_Delete(root); return rc;
}
const rule_t *rules_find(const rules_t *rs, const char *name) {
    for (int i = 0; i < rs->n; i++) if (!strcmp(rs->r[i].name, name)) return &rs->r[i];
    return NULL;
}

static int protected_ip(const rules_t *rs, uint32_t ip) {
    for (int i = 0; i < rs->n; i++) for (int j = 0; j < rs->r[i].nsources; j++) if (rs->r[i].sources[j] == ip) return 1;
    return 0;
}
static void offend(rules_t *rs, uint32_t ip, rule_result *o) {
    /* Never auto-ban a legitimate ECU address: an attacker spoofing it would
     * turn the ban into a denial of service. Those are flagged for a human. */
    if (protected_ip(rs, ip)) return;
    int i; for (i = 0; i < rs->noff; i++) if (rs->offenders[i].ip == ip) break;
    if (i == rs->noff) { if (rs->noff == 64) return; rs->offenders[rs->noff].ip = ip; rs->offenders[rs->noff].count = 0; rs->offenders[rs->noff].banned = 0; rs->noff++; }
    if (++rs->offenders[i].count >= rs->ban_after && !rs->offenders[i].banned) { rs->offenders[i].banned = 1; o->request_ban = 1; }
}

#define DROP(k, ...) do { o->verdict = V_DROP; o->kind = k; snprintf(o->detail, sizeof o->detail, __VA_ARGS__); goto drop; } while (0)

void rules_eval(rules_t *rs, uint32_t src, const uint8_t *pkt, size_t len, uint64_t now, rule_result *o) {
    memset(o, 0, sizeof *o); o->kind = "OK"; o->rule = "-";
    rs->total++;
    someip_msg m; rule_t *r = NULL;
    if (someip_parse(pkt, len, &m)) DROP("MALFORMED", "bad SOME/IP header or length (%zu bytes)", len);
    for (int i = 0; i < rs->n; i++) if (rs->r[i].service == m.service && rs->r[i].method == m.method) { r = &rs->r[i]; break; }
    if (!r) DROP("UNKNOWN_ID", "service 0x%04x method 0x%04x not in allowlist", m.service, m.method);
    o->rule = r->name;
    if (r->nsources) {
        int ok = 0; for (int i = 0; i < r->nsources; i++) if (r->sources[i] == src) ok = 1;
        if (!ok) { char ip[16]; sq_ipv4_fmt(src, ip); DROP("SPOOFED_SOURCE", "%s may not send %s", ip, r->name); }
    }
    if (r->payload_len >= 0 && (int)m.payload_len != r->payload_len)
        DROP("BAD_LENGTH", "%s payload %zu bytes, expected %d", r->name, m.payload_len, r->payload_len);
    if (r->freshness && r->seen) {
        uint16_t d = (uint16_t)(m.session - r->last_session);
        if (d == 0 || d > 1000) DROP("REPLAY", "%s counter %u after %u (stale or replayed)", r->name, m.session, r->last_session);
    }
    if (r->min_interval_ms) {
        /* Mean gap over the last 8 arrivals, not a single gap: networks bunch packets (jitter, NAT,
         * interrupt coalescing), so one early frame is normal; a sustained higher rate (a second
         * sender mimicking the ECU) is not. Seen on QNX/QEMU 2026-12-11: single-gap check dropped
         * 60% of legit 20 ms traffic. */
        const unsigned W = sizeof r->arr / sizeof r->arr[0];
        uint64_t oldest = r->arr[r->narr % W];
        r->arr[r->narr++ % W] = now;
        if (r->narr > W && now - oldest < (uint64_t)r->min_interval_ms * W)
            DROP("TIMING", "%s: last %u frames in %llu ms, mean gap below %d ms (rate too high)", r->name, W,
                 (unsigned long long)(now - oldest), r->min_interval_ms);
    }
    if (r->max_rate_per_s) {
        if (now - r->win_start_ms >= 1000) { r->win_start_ms = now; r->win_count = 0; }
        if (++r->win_count > r->max_rate_per_s) DROP("RATE", "%s exceeded %d msg/s", r->name, r->max_rate_per_s);
    }
    int64_t val = 0;
    if (r->range_on) {
        if (r->range_off + r->range_bytes > (int)m.payload_len) DROP("BAD_LENGTH", "%s too short for value", r->name);
        for (int i = 0; i < r->range_bytes; i++) val = val << 8 | m.payload[r->range_off + i];
        if (val < r->range_min || val > r->range_max)
            DROP("OUT_OF_RANGE", "%s value %lld outside [%lld, %lld]", r->name, (long long)val, (long long)r->range_min, (long long)r->range_max);
    }
    if (r->deny_if_signal >= 0) {
        rule_t *s = &rs->r[r->deny_if_signal];
        if (!s->seen || s->last_value > r->deny_if_gt)
            DROP("UNSAFE_CONTEXT", "%s refused: %s=%lld (limit %lld)", r->name, s->name, (long long)s->last_value, (long long)r->deny_if_gt);
    }
    if (r->is_text) {
        size_t n = m.payload_len < TEXT_MAX - 1 ? m.payload_len : TEXT_MAX - 1;
        for (size_t i = 0; i < n; i++) { unsigned char c = m.payload[i]; o->text[i] = (c >= 32 && c < 127) ? (char)c : '.'; }
        o->text[n] = 0;
    }
    r->seen = 1; r->last_session = m.session; r->last_ms = now; r->last_value = val; r->accepted++;
    rs->accepted++; o->verdict = V_ACCEPT; return;
drop:
    if (r) r->dropped++;
    rs->dropped++; rs->by_kind[kind_idx(o->kind)]++;
    offend(rs, src, o);
}
