/* Action gateway: the ONLY way the AI advisor can change anything.
 * Tier 0 observe (allow), 1 act within bounds (allow), 2 needs admin approval,
 * 3 never. Unknown actions and out-of-bounds parameters are denied. */
#ifndef GATE_CORE_H
#define GATE_CORE_H
#include "cJSON.h"
#include <stdint.h>
#define GATE_MAX_ACTIONS 32
#define GATE_MAX_PARAMS 4
#define GATE_MAX_PROTECTED 32
#define GATE_MAX_PENDING 32

typedef struct { char name[24]; int is_ip, is_str; double min, max; } gate_param;
typedef struct { char name[48]; int tier; char desc[96]; gate_param p[GATE_MAX_PARAMS]; int np;
    /* conditional automatic response (plan 4.9 tier 1): params severity, confidence, agree, target */
    int has_auto; double min_severity, min_confidence; int max_per_hour; } gate_action;
typedef struct { int id; char action[48]; char params[256]; char reason[160]; char caller[32]; int live; uint64_t at_ms; } gate_pending;
typedef struct {
    gate_action a[GATE_MAX_ACTIONS]; int n;
    gate_pending q[GATE_MAX_PENDING]; int next_id;
    unsigned long allowed, denied, pending;
    char protected_[GATE_MAX_PROTECTED][64]; int nprot;    /* never blocked, stopped, quarantined or revoked */
    int dry_run, frozen; int approval_timeout_s;
    uint64_t auto_at[32]; int nauto; uint64_t now_ms;       /* caller sets now_ms before gate_decide */
} gate_t;

enum { GATE_ALLOW = 0, GATE_PENDING = 1, GATE_DENY = 2 };
typedef struct { int verdict; int tier; int id; int dry; char reason[200]; } gate_decision;

int  gate_load_json(gate_t *g, cJSON *root);
int  gate_load_file(gate_t *g, const char *path);
/* req: {"action":"...","params":{...},"reason":"..."} */
void gate_decide(gate_t *g, const cJSON *req, const char *caller, gate_decision *d);
int  gate_is_protected(const gate_t *g, const char *target);
/* rejects pending entries older than approval_timeout_s ("timeout is no"); returns how many, ids in out */
int  gate_expire(gate_t *g, uint64_t now_ms, int *out, int max);
/* returns the pending entry (now not live) or NULL */
gate_pending *gate_resolve(gate_t *g, int id);
const char *gate_verdict_name(int v);
#endif
