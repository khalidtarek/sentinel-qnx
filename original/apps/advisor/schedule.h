/* When the model jobs run by themselves. Pure decisions over a JSON state
 * object kept between pipeline passes, host-tested. W4 and S7 answer an operator's question, so they stay on request. */
#ifndef ADV_SCHEDULE_H
#define ADV_SCHEDULE_H
#include "cJSON.h"
#include <stdint.h>

#define SCH_MAX 16
#define SCH_CARD_SEV 40          /* "any medium or higher event" (W1) */
#define SCH_CARDS 3              /* cards waiting at once: a flood must not starve triage */
#define SCH_BENIGN 3             /* A5: the same benign alert this many times */

/* queue a job once per (job, key); 1 = added */
int  sch_want(cJSON *st, const char *job, const char *key, const cJSON *events);
/* new events of this pass: cards (W1) and new log shapes (W3) */
void sch_events(cJSON *st, const cJSON *events);
/* triage results for those events: repeated benign alerts ask for tuning (A5) */
void sch_triage(cJSON *st, const cJSON *events, const cJSON *triage);
/* daily digest (W5) and weekly posture report (A6): only when something happened in the period */
void sch_clock(cJSON *st, uint64_t now_s, uint64_t digest_s, uint64_t posture_s, int new_events);
/* a changed file: scripts are reviewed (A7) and matched to tactics (S5), anything else is configuration (S6) */
void sch_file(cJSON *st, const char *name, const char *text);
/* S8, the background second look: the events after number `since` that triage labelled benign, compacted, newest last,
 * at most `max`. `triage` are job records (jobs.jsonl). Events raised by the check itself are never looked at again.
 * *upto receives the highest event number seen. */
cJSON *sch_dismissed(const cJSON *events, const cJSON *triage, int since, int max, int *upto);
/* 1 if a concern about this event may be raised: it was among those looked at and was not raised before */
int  sch_concern_ok(const cJSON *looked_at, const cJSON *raised, const char *event_id);
/* the pending list, oldest first; items are {job, key, events} */
cJSON *sch_pending(cJSON *st);
/* 1 while some pending job still refers to this key */
int  sch_refers(cJSON *st, const char *key);
#endif
