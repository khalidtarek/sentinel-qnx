/* dashd routing and event-tail core (pure, host-testable). See docs/design/dashboard.md. */
#ifndef DASH_CORE_H
#define DASH_CORE_H
#include <stddef.h>

#define DASH_NAME_MAX 64
#define DASH_N_DEFAULT 50
#define DASH_N_MAX 500
#define DASH_TAIL_BYTES (256 * 1024)

enum dash_kind { DASH_STATIC, DASH_SNAPSHOT, DASH_EVENTS, DASH_ERROR };

typedef struct {
    enum dash_kind kind;
    int status;                    /* HTTP status for DASH_ERROR (400/404/405), 200 otherwise */
    char name[DASH_NAME_MAX];      /* file name (static) or state name (snapshot/events) */
    int n;                         /* events: how many lines */
} dash_route_t;

/* method "GET"/"HEAD" allowed; target is the raw request-target ("/api/x?n=3"). */
void dash_route(const char *method, const char *target, dash_route_t *out);
int  dash_valid_name(const char *s, size_t len);      /* ^[a-z_]{1,32}$ */
const char *dash_content_type(const char *file);       /* by extension */

/* Build a JSON array from the last n valid JSON lines in buf[0..len).
 * Lines that do not parse as JSON are skipped. Returns malloc'd string. */
char *dash_tail_json(const char *buf, size_t len, int n);
#endif
