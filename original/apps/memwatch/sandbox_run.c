/* sandbox-run - containment launcher for untrusted components (the AI).
 *
 *   sandbox-run [-m MB] [-f nofile] [-C cpulist] [-p prio] [-u uid] [-g gid]
 *               [-G ability]... [-S] [-T secpol_type] -- program args...
 *
 *   -m  RLIMIT_AS cap in MiB (memory bomb dies alone)
 *   -f  RLIMIT_NOFILE
 *   -C  CPUs allowed, e.g. "1-3" (QNX runmask, inherited by children)
 *   -p  scheduling priority (QNX: SCHED_RR prio; host: nice value)
 *   -u/-g  drop to this uid/gid before exec
 *   -G  grant a custom ability (e.g. hsm/sign-uplink) - needs root, done before the uid drop
 *   -S  deny spawn/fork abilities (locked, inherited) - the advisor cannot start programs.
 *       On QNX, exec itself needs PROCMGR_AID_SPAWN, so the deny cannot be applied before exec
 *       (verified on target 2026-12-11: exec failed with EPERM). Instead the program is spawned
 *       held (POSIX_SPAWN_HOLD), the abilities are denied on the child's pid, and then it is
 *       released. sandbox-run stays as the parent, forwards SIGTERM/SIGINT/SIGHUP and exits
 *       with the child's status.
 *   -T  secpol type to switch to (QNX, when a policy is loaded) - VERIFY-ON-TARGET
 * On the host, abilities/types are not available; rlimits, CPU affinity,
 * nice and uid drop still apply. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sq_common.h"
#include <errno.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#ifdef __QNXNTO__
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/syspage.h>
#include <secpol/secpol.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;

static pid_t g_child = -1;
static void fwd_signal(int sig) { if (g_child > 0) kill(g_child, sig); }

/* Spawn argv held, lock out spawn/fork/priority/phys-mem on the child, release it, wait. */
static int run_nospawn(char **argv, int uid, int gid) {
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    unsigned xf = POSIX_SPAWN_HOLD;
    if (uid >= 0 || gid >= 0) {
        posix_spawnattr_setcred(&at, uid >= 0 ? (uid_t)uid : getuid(), gid >= 0 ? (gid_t)gid : getgid());
        xf |= POSIX_SPAWN_SETCRED;
    }
    posix_spawnattr_setxflags(&at, xf);
    pid_t pid; int rc = posix_spawnp(&pid, argv[0], NULL, &at, argv, environ);
    posix_spawnattr_destroy(&at);
    if (rc != EOK) { LOGE("spawn %s: %s", argv[0], strerror(rc)); return 127; }
    const unsigned f = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AOP_INHERIT_YES;
    /* untrusted_exec matters only when procnto runs with pathtrust (-qt): the child may then not run or load anything from
     * a file system that was not marked trusted, for example a payload dropped in /tmp */
    rc = procmgr_ability(pid, f | PROCMGR_AID_SPAWN, f | PROCMGR_AID_FORK, f | PROCMGR_AID_PRIORITY,
                         f | PROCMGR_AID_MEM_PHYS, f | PROCMGR_AID_UNTRUSTED_EXEC, PROCMGR_AID_EOL);
    if (rc != EOK) {                    /* fail closed: never release an uncontained child */
        LOGE("deny spawn/fork on pid %d: %s; killing it", pid, strerror(rc));
        kill(pid, SIGKILL); waitpid(pid, NULL, 0); return 126;
    }
    g_child = pid;
    signal(SIGTERM, fwd_signal); signal(SIGINT, fwd_signal); signal(SIGHUP, fwd_signal);
    LOGI("pid %d: spawn/fork denied and locked; releasing", pid);
    kill(pid, SIGCONT);
    int st = 0;
    while (waitpid(pid, &st, 0) == -1 && errno == EINTR) {}
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
}
#endif

static unsigned long parse_cpus(const char *s) {
    unsigned long m = 0; char buf[64]; snprintf(buf, sizeof buf, "%s", s);
    for (char *t = strtok(buf, ","); t; t = strtok(NULL, ",")) {
        int a, b; if (sscanf(t, "%d-%d", &a, &b) == 2) { for (int i = a; i <= b && i < 64; i++) m |= 1ul << i; }
        else if (sscanf(t, "%d", &a) == 1 && a < 64) m |= 1ul << a;
    }
    return m;
}

static int set_cpus(unsigned long mask) {
#ifdef __QNXNTO__
    /* runmask for this thread AND the inherit mask for everything it creates */
    int ncpu = _syspage_ptr->num_cpu, nel = RMSK_SIZE(ncpu);
    size_t tot = sizeof(int) + 2 * (size_t)nel * sizeof(unsigned);
    int *rsize = calloc(1, tot); if (!rsize) return -1;
    unsigned *rmask = (unsigned *)(rsize + 1), *inherit = rmask + nel;
    *rsize = nel;
    for (int c = 0; c < ncpu; c++) if (mask >> c & 1) { RMSK_SET(c, rmask); RMSK_SET(c, inherit); }
    int rc = ThreadCtl(_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT, rsize);
    free(rsize); return rc == -1 ? -1 : 0;
#else
    cpu_set_t s; CPU_ZERO(&s); for (int c = 0; c < 64; c++) if (mask >> c & 1) CPU_SET(c, &s);
    return sched_setaffinity(0, sizeof s, &s);
#endif
}

int main(int argc, char **argv) {
    long mb = 0, nofile = 0; const char *cpus = NULL, *type = NULL; int prio = -1000, uid = -1, gid = -1, nospawn = 0, opt;
    const char *grants[8]; int ng = 0;
    (void)grants;                       /* only used by the QNX ability-grant path */
    while ((opt = getopt(argc, argv, "+m:f:C:p:u:g:G:ST:")) != -1) {
        switch (opt) {
        case 'm': mb = atol(optarg); break; case 'f': nofile = atol(optarg); break; case 'C': cpus = optarg; break;
        case 'p': prio = atoi(optarg); break; case 'u': uid = atoi(optarg); break; case 'g': gid = atoi(optarg); break;
        case 'G': if (ng < 8) grants[ng++] = optarg; break; case 'S': nospawn = 1; break; case 'T': type = optarg; break;
        default: fprintf(stderr, "usage: sandbox-run [-m MB] [-f n] [-C cpus] [-p prio] [-u uid] [-g gid] [-G ability]... [-S] [-T type] -- cmd...\n"); return 2;
        }
    }
    if (optind >= argc) { fprintf(stderr, "sandbox-run: no program\n"); return 2; }
    sq_log_init("sandbox-run");
    if (mb) { struct rlimit r = { (rlim_t)mb << 20, (rlim_t)mb << 20 }; if (setrlimit(RLIMIT_AS, &r)) LOGW("RLIMIT_AS: %s", strerror(errno)); }
    if (nofile) { struct rlimit r = { (rlim_t)nofile, (rlim_t)nofile }; if (setrlimit(RLIMIT_NOFILE, &r)) LOGW("RLIMIT_NOFILE: %s", strerror(errno)); }
    const char *applied = cpus ? cpus : "all";      /* what the program really gets, for the log */
    if (cpus) {
        unsigned long m = parse_cpus(cpus);
        if (set_cpus(m)) {
            /* QNX 8: a runmask needs a matching scheduling cluster (defaults: _all and one per CPU; measured on the QSTI
             * reference image 2026-12-12: 0-3, 3 work, 1-3, 2-3, 1-2, 0-1, 1,3 give EINVAL). Others come from the startup
             * program, e.g. "startup-bcm2712-rpi5 -c ai:0xe" for CPUs 1-3, which the reference IFS does not define.
             * Fallback (default): leave the program on all CPUs and rely on a LOW PRIORITY (-p) so sentineld (core 0, prio 40)
             * still preempts it; pinning it to one CPU made the LLM unusable (1 of 4 cores). SQ_CPU_FALLBACK=single pins it to
             * the highest CPU of the mask instead. */
            int e = errno, hi = -1;
            for (int c = 0; c < 64; c++) if (m >> c & 1) hi = c;
            const char *fb = getenv("SQ_CPU_FALLBACK");
            if (fb && !strcmp(fb, "single") && hi >= 0 && !set_cpus(1ul << hi)) {
                applied = "one of the mask";
                LOGW("cpu mask %s: %s (no matching cluster; define one with startup -c name:0x%lx); using CPU %d only", cpus, strerror(e), m, hi);
            } else {
                applied = "all (mask refused)";
                LOGW("cpu mask %s: %s (no matching cluster; define one with startup -c name:0x%lx); NOT restricted, isolation by priority only", cpus, strerror(e), m);
            }
        }
    }
    if (prio != -1000) {
#ifdef __QNXNTO__
        struct sched_param sp = { .sched_priority = prio };
        if (sched_setscheduler(0, SCHED_RR, &sp) == -1) LOGW("priority %d: %s", prio, strerror(errno));
#else
        if (setpriority(PRIO_PROCESS, 0, prio)) LOGW("nice %d: %s", prio, strerror(errno));
#endif
    }
#ifdef __QNXNTO__
    /* VERIFY-ON-TARGET: ability op flags (see "Process manager abilities", SDP 8.0). */
    for (int i = 0; i < ng; i++) {
        int id = procmgr_ability_lookup(grants[i]);
        if (id < 0 || procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_INHERIT_YES | id, PROCMGR_AID_EOL) != EOK)
            LOGW("grant %s failed", grants[i]);
    }
    if (type) {
        /* switch to a secpol type; only works when a policy is loaded (secpolcompile + secpol at boot) */
        /* type names are looked up in the policy file; /proc/boot/secpol.bin unless SQ_SECPOL names another (a policy
         * pushed at run time with secpolpush) */
        const char *pol = getenv("SQ_SECPOL");
        if (pol && !secpol_open(pol, SECPOL_USE_AS_DEFAULT) && errno != EBUSY) LOGW("secpol file %s: %s", pol, strerror(errno));
        if (secpol_transition_type(NULL, type, SECPOL_TYPE_NAME) == -1) LOGW("secpol type %s: %s", type, strerror(errno));   /* 0 would read it as a program name */
    }
#else
    if (ng) LOGI("host: %d ability grant(s) ignored (QNX only)", ng);
    if (nospawn) { struct rlimit r = { 0, 0 }; setrlimit(RLIMIT_NPROC, &r); LOGI("host: spawn limited via RLIMIT_NPROC=0 (best effort)"); }
    if (type) LOGI("host: secpol type ignored");
#endif
#ifdef __QNXNTO__
    /* must happen while still root: the abilities are changed on the child pid */
    if (nospawn) {                      /* uid/gid are applied to the child by the spawn attributes */
        LOGI("spawn %s (mem %ld MiB, cpus %s, prio %d, uid %d, nospawn 1)", argv[optind], mb, applied, prio, uid);
        return run_nospawn(argv + optind, uid, gid);
    }
#endif
    if (gid >= 0 && setgid((gid_t)gid)) { LOGE("setgid: %s", strerror(errno)); return 1; }
    if (uid >= 0 && setuid((uid_t)uid)) { LOGE("setuid: %s", strerror(errno)); return 1; }
    LOGI("exec %s (mem %ld MiB, cpus %s, prio %d, uid %d, nospawn %d)", argv[optind], mb, applied, prio, uid, nospawn);
    execvp(argv[optind], argv + optind);
    LOGE("exec %s: %s", argv[optind], strerror(errno)); return 127;
}
