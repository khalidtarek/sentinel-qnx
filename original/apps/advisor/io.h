/* What advisor.c shares with the job runner: state reading, the gate socket and the tiny HTTP client. */
#ifndef ADV_IO_H
#define ADV_IO_H
#include "cJSON.h"
cJSON *adv_tail_events(const char *name, int n);
cJSON *adv_gate_request(const cJSON *req);
char  *adv_http_post(const char *base, const char *path, const char *body, int timeout_ms);
#endif
