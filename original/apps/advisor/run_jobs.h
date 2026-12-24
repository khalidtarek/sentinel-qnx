#ifndef ADV_RUN_JOBS_H
#define ADV_RUN_JOBS_H
/* etc: directory with knowledge.jsonl and guard.json. Returns 0 when the answer passed all checks. */
int adv_run_job(const char *name, const char *etc);
int adv_run_pipeline(const char *etc);
int adv_run_audit(const char *etc);       /* one piece of the specialist's background work */
#endif
