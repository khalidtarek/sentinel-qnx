/* Drain-style log templating (used by detectd), small and fixed-size: tokens with digits are masked, a
 * line joins a template of the same token count when enough tokens agree, else it starts a new template. */
#ifndef SQ_DRAIN_H
#define SQ_DRAIN_H
#define DR_MAX 512
#define DR_TOK 24
#define DR_LEN 24
typedef struct { int ntok; char tok[DR_TOK][DR_LEN]; long count; } dr_tmpl;
typedef struct { dr_tmpl t[DR_MAX]; int n; } drain_t;
/* returns the template id (1..), and sets *is_new when this line created it. 0 = empty line or table full. */
int  drain_add(drain_t *d, const char *line, int *is_new);
void drain_text(const drain_t *d, int id, char *out, int n);
#endif
