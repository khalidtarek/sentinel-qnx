/* Sentinel deterministic rules engine (no AI in this path).
 * Each SOME/IP frame is checked against an allowlist rule:
 *   source address, payload length, freshness (session counter), timing
 *   (min interval / max rate), value range, and context interlocks
 *   (e.g. "ECU reset refused while speed > 5 km/h"). */
#ifndef SQ_RULES_H
#define SQ_RULES_H
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

#define RULES_MAX 32
#define RULE_MAX_SRC 4
#define TEXT_MAX 200

enum verdict { V_ACCEPT = 0, V_DROP = 1 };

typedef struct {
    char     name[32];
    uint16_t service, method;
    uint32_t sources[RULE_MAX_SRC]; int nsources;  /* 0 = any */
    int      payload_len;                          /* -1 = any (text) */
    int      freshness;                            /* 1 = session counter must increase */
    int      min_interval_ms;                      /* 0 = off */
    int      max_rate_per_s;                       /* 0 = off */
    int      range_on, range_off; int64_t range_min, range_max; int range_bytes;  /* big-endian unsigned */
    int      deny_if_signal;                       /* rule index of interlock signal, -1 = none */
    int64_t  deny_if_gt;
    int      is_text;                              /* payload is free text (diagnostic string) */
    /* runtime */
    int      seen; uint16_t last_session; uint64_t last_ms; int64_t last_value;
    uint64_t win_start_ms; int win_count;
    uint64_t arr[8]; unsigned narr;                /* last arrival times, for the TIMING mean-gap check */
    uint64_t accepted, dropped;
} rule_t;

typedef struct {
    rule_t   r[RULES_MAX]; int n;
    int      ban_after;      /* violations from one source before a pf ban is requested */
    int      ban_ttl_s;
    struct { uint32_t ip; int count; int banned; } offenders[64]; int noff;
    uint64_t total, accepted, dropped;
    uint64_t by_kind[16];
} rules_t;

typedef struct {
    int verdict;
    const char *kind;        /* MALFORMED, UNKNOWN_ID, SPOOFED_SOURCE, BAD_LENGTH, REPLAY, TIMING, RATE, OUT_OF_RANGE, UNSAFE_CONTEXT */
    const char *rule;
    char detail[192];
    char text[TEXT_MAX];     /* for text payloads (accepted diagnostics) */
    int  request_ban;        /* engine says: this source crossed ban_after */
} rule_result;

extern const char *rule_kinds[];
int  rules_load_json(rules_t *rs, cJSON *root);       /* 0 ok */
int  rules_load_file(rules_t *rs, const char *path);
void rules_eval(rules_t *rs, uint32_t src, const uint8_t *pkt, size_t len, uint64_t now_ms, rule_result *out);
const rule_t *rules_find(const rules_t *rs, const char *name);
#endif
