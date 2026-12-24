/* Memory watchdog policy (earlyoom/zram replacement). Pure decision logic. */
#ifndef MEMWATCH_CORE_H
#define MEMWATCH_CORE_H
#define MW_MAX 16
enum { MW_NONE = 0, MW_KILL = 1, MW_RESTART = 2 };
typedef struct {
    char name[48];          /* executable basename */
    long limit_kib;         /* per-process cap (0 = none) */
    int  sacrificial;       /* may be killed when the SYSTEM is low on memory */
    int  restart;           /* restart after kill */
    char restart_cmd[256];
    /* runtime */
    int pid; long kib; long peak_kib; int kills;
} mw_proc;
typedef struct {
    mw_proc p[MW_MAX]; int n;
    long sys_low_kib;        /* free memory floor */
} mw_policy;
typedef struct { int idx; int action; char why[160]; } mw_decision;
/* given current samples (p[i].pid/kib and free_kib), choose at most one action */
int mw_decide(mw_policy *mp, long free_kib, mw_decision *d);
int mw_load_file(mw_policy *mp, const char *path);
#endif
