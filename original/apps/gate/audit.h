/* Hash-chained audit log: every gate decision is one line {"n","prev","entry","h"} with
 * h = SHA-256(prev || entry). Changing or removing a line breaks the chain; the head is signed by the HSM. */
#ifndef GATE_AUDIT_H
#define GATE_AUDIT_H
#include "cJSON.h"
typedef struct { long n; char head[65]; } audit_t;
/* reads an existing log to continue its chain (empty log: n=0, head of zeros) */
void audit_open(audit_t *a, const char *path);
int  audit_append(audit_t *a, const char *path, const cJSON *entry);
/* 0 = intact; otherwise the number of the first bad line. head receives the last hash. */
long audit_verify(const char *path, char head[65], long *count);
#endif
