/* Log novelty (replaces Drain3 on QNX): a log line is reduced to a template (digits, hex and
 * addresses masked) and hashed. Templates seen during the learning window are known; a template that first
 * appears afterwards is reported once. Pure code, host-tested. */
#ifndef SQ_LOGNOVELTY_H
#define SQ_LOGNOVELTY_H
#include <stddef.h>
#include <stdint.h>
#define LNV_MAX 2048
typedef struct { uint64_t h[LNV_MAX]; int n; uint64_t learn_until_ms, last_report_ms; int min_gap_ms; } lnv_t;
void lnv_init(lnv_t *l, uint64_t now_ms, int learn_s, int min_gap_s);
/* writes the masked template into out; returns 1 if the line is a NEW template and should be reported */
int lnv_observe(lnv_t *l, const char *line, uint64_t now_ms, char *out, size_t outlen);
#endif
