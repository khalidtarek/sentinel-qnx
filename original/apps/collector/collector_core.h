/* collectord core: health score and output parsers (pure, host-tested). */
#ifndef COLLECTOR_CORE_H
#define COLLECTOR_CORE_H
#include <stddef.h>
#include <stdint.h>

typedef struct { int incidents_60s, throttled, unexpected_listener, integrity_fail; } col_factors;
typedef struct { char proto[4]; char addr[48]; int port; } col_listener;
/* osquery replacement: processes and users. A root process started from a writable place is the alarm, not the
 * ordinary system tools that come and go. */
int  col_writable_exe(const char *path);
typedef struct { char name[32]; int uid; } col_user;
int  col_parse_passwd(const char *line, col_user *u);

int     col_score(const col_factors *f);                       /* COL-2, 0..100 */
int64_t col_iso8601_ms(const char *ts);                        /* epoch ms, -1 on error */
int     col_count_recent(const char *buf, size_t len, int64_t now_ms, int64_t window_ms);
/* BSD-style `netstat -an` line; 1 if it is a listener (tcp LISTEN or bound udp), 0 otherwise */
int     col_parse_netstat(const char *line, col_listener *l);
/* an established TCP connection from `netstat -an` or /proc/net/tcp */
typedef struct { char laddr[48]; int lport; char raddr[48]; int rport; } col_conn;
int     col_parse_conn(const char *line, col_conn *c);          /* BSD netstat line; 1 if ESTABLISHED tcp */
int     col_parse_proc_conn(const char *line, col_conn *c);     /* /proc/net/tcp line; 1 if ESTABLISHED */
/* outbound = we did not accept it (local port is not one we listen on) and the other end is not ourselves */
int     col_outbound(const col_conn *c, const col_listener *ls, int nl);
/* CPU used between two samples, in percent of one core */
int     col_cpu_percent(uint64_t prev_ns, uint64_t now_ns, uint64_t wall_ns);
/* does the executable come from the read-only system or from one of `extra` (our own binaries)? */
int     col_trusted_exe(const char *path, const char *const *extra, int nextra);
/* /proc/net/tcp or udp line; 1 if listener */
int     col_parse_proc_net(const char *line, int is_udp, col_listener *l);
/* first number in text (decimal, or hex with 0x); 0 ok, -1 none */
int     col_parse_number(const char *text, double *v);
double  col_temp_c(double raw);                                /* millidegrees -> degrees if > 1000 */
#endif
