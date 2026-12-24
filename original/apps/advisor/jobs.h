/* The model jobs (use cases W1-W6, A1-A7, S1-S7) as data: prompt, JSON schema, limits and the
 * deterministic checks every answer must pass before anything uses it. Pure code, host-tested. */
#ifndef ADV_JOBS_H
#define ADV_JOBS_H
#include "cJSON.h"
#include <stddef.h>

typedef enum { SLOT_WATCHER, SLOT_ANALYST, SLOT_SPECIALIST } adv_slot;

typedef struct {
    const char *name, *id;            /* "triage", "W2" */
    adv_slot slot;
    const char *task;                 /* what to do (goes after the fixed system prompt) */
    const char *schema;               /* JSON schema of the answer (subset: type, properties, required, items, enum, maxItems, maxLength) */
    int max_tokens; double temperature;
    int need_input;                   /* 1: needs a document on stdin (script, config, question) */
} adv_job;

const adv_job *adv_job_find(const char *name);
const adv_job *adv_job_at(int i);

/* Fixed system prompt, evidence between delimiters, a reminder after it (plan 4.8). Malloc'd request body. */
char *adv_job_request(const adv_job *j, const cJSON *events, const cJSON *knowledge, const char *input);

/* 0 = the answer passes. Otherwise why[] says what failed: not JSON, schema, an event_id that was not given, an IP or
 * indicator that is not in the evidence, a line that is not in the document, a technique ID that is not verified.
 * *out receives the parsed answer (caller frees) only when it passes. */
int adv_job_check(const adv_job *j, const char *reply, const cJSON *events, const char *input, cJSON **out, char *why, size_t n);

int adv_schema_check(const cJSON *schema, const cJSON *v, char *why, size_t n);

/* Replace secrets (password=..., private keys, long tokens) before any text reaches a model. In place. */
void adv_redact(char *s);
#endif
