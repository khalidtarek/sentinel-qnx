/* intcheck core: baseline line format and drift comparison (pure, host-tested). */
#ifndef INTCHECK_CORE_H
#define INTCHECK_CORE_H
#include <stddef.h>
#include <stdint.h>

#define IC_PATH_MAX 256
#define IC_HEADER "# sentinel-qnx intcheck v1"
#define IC_SIG_DOMAIN "sentinel-qnx intcheck v1"
#define IC_SIG_MSG_LEN (sizeof IC_SIG_DOMAIN + 32)    /* domain + NUL + sha256 */

typedef struct {
    char     sha256[65];
    unsigned mode;            /* st_mode & 07777 */
    long long size;
    unsigned uid;
    char     path[IC_PATH_MAX];
} ic_entry;

enum ic_drift { IC_MODIFIED = 0, IC_MISSING = 1, IC_NEW = 2 };

typedef struct {
    int n[3];                 /* counts per ic_drift */
    const char **paths[3];    /* pointers into the entry arrays (not owned); malloc'd arrays */
} ic_report;

int  ic_parse_line(const char *line, ic_entry *e);          /* 0 ok, -1 malformed, 1 comment/blank */
int  ic_format_line(const ic_entry *e, char *out, size_t n); /* bytes written or -1 */
void ic_sig_message(const uint8_t digest[32], uint8_t out[IC_SIG_MSG_LEN]);
int  ic_cmp_path(const void *a, const void *b);              /* qsort comparator for ic_entry */
/* both arrays sorted by path */
int  ic_compare(const ic_entry *base, int nb, const ic_entry *cur, int nc, ic_report *r);
void ic_report_free(ic_report *r);
#endif
