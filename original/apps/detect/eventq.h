/* Event queue: normalise a daemon incident into one record with an ID, a severity 0-100 and a
 * template, merge near-identical repeats (E3), and keep an alert budget. Pure code, host-tested. */
#ifndef SQ_EVENTQ_H
#define SQ_EVENTQ_H
#include "cJSON.h"
#include <stdint.h>

#define EQ_MAX 256
#define EQ_QUEUE_MIN 30          /* below this: counted, never queued */
#define EQ_NOTIFY_MIN 70         /* at or above: operator notification immediately, no model involved */

typedef struct {
    char id[16], source[48], reason[40], text[201];
    int severity, count, template_id;
    uint64_t first_ms, last_ms;
} eq_rec;

typedef struct {
    eq_rec r[EQ_MAX]; int n; unsigned next_id;
    uint64_t hour_start_ms; int new_this_hour, flood_reported;
    long counted_only, merged;
} eq_t;

enum eq_result { EQ_IGNORED = 0, EQ_MERGED = 1, EQ_NEW = 2, EQ_FLOOD = 3 };

void eq_init(eq_t *q);
int  eq_severity(const char *kind, const char *sev);
/* incident = one object from incidents.jsonl / containment.jsonl. *out points at the record (new or merged). */
int  eq_push(eq_t *q, const cJSON *incident, int template_id, uint64_t now_ms, eq_rec **out);
cJSON *eq_record_json(const eq_rec *r, const char *time);
#endif
