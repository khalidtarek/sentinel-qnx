/* memwatchd - memory watchdog (replaces earlyoom/zram, which are Linux-kernel only).
 *   memwatchd -c memwatch.json [-i interval_ms] [-s state_dir]
 * Polls watched processes (by executable name) and free system memory; kills
 * (and optionally restarts) a process above its cap, or sheds sacrificial
 * processes (the AI) when the system runs low. The AI processes also have hard
 * RLIMIT_AS caps from sandbox-run; sentineld and hsmd have only this one. */
#include "memwatch_core.h"
#include "procmem.h"
#include "sq_common.h"
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void sigchld(int s) { while (waitpid(-1, NULL, WNOHANG) > 0) {} }

int main(int argc, char **argv) {
    const char *cfg = "/etc/sentinel/memwatch.json"; int opt, interval = 500;
    while ((opt = getopt(argc, argv, "c:i:s:")) != -1) {
        if (opt == 'c') cfg = optarg; else if (opt == 'i') interval = atoi(optarg); else if (opt == 's') sq_state_set_dir(optarg);
        else { fprintf(stderr, "usage: memwatchd -c memwatch.json [-i ms] [-s state]\n"); return 2; }
    }
    sq_log_init("memwatchd"); signal(SIGCHLD, sigchld);
    mw_policy mp; if (mw_load_file(&mp, cfg)) { LOGE("cannot load %s", cfg); return 1; }
    LOGI("watching %d processes, system floor %ld MiB", mp.n, mp.sys_low_kib / 1024);
    for (;;) {
        for (int i = 0; i < mp.n; i++) {
            mw_proc *p = &mp.p[i];
            char nm[64];
            if (p->pid <= 0 || proc_name(p->pid, nm, sizeof nm) || strcmp(nm, p->name)) p->pid = proc_find_by_name(p->name);
            p->kib = p->pid > 0 ? procmem_kib(p->pid) : 0;
            if (p->kib > p->peak_kib) p->peak_kib = p->kib;
        }
        long freek = sysmem_free_kib();
        mw_decision d;
        if (mw_decide(&mp, freek, &d)) {
            mw_proc *p = &mp.p[d.idx];
            LOGW("KILL %s: %s", p->name, d.why);
            sq_wall_event("containment", "memwatchd", "mem_kill", "high", "%s - killed%s", d.why, d.action == MW_RESTART ? " and restarted" : "");
            kill(p->pid, SIGKILL); p->kills++; p->pid = -1;
            if (d.action == MW_RESTART && fork() == 0) { execl("/bin/sh", "sh", "-c", p->restart_cmd, (char *)NULL); _exit(127); }
        }
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "free_mb", (double)(freek / 1024));
        long total = sysmem_total_kib();
        if (total >= 0) cJSON_AddNumberToObject(o, "total_mb", (double)(total / 1024));
        cJSON_AddNumberToObject(o, "floor_mb", (double)(mp.sys_low_kib / 1024));
        cJSON *a = cJSON_AddArrayToObject(o, "procs");
        for (int i = 0; i < mp.n; i++) {
            cJSON *e = cJSON_CreateObject(); mw_proc *p = &mp.p[i];
            cJSON_AddStringToObject(e, "name", p->name); cJSON_AddNumberToObject(e, "pid", p->pid);
            if (p->kib >= 0) { cJSON_AddNumberToObject(e, "mb", (double)((p->kib + 1023) / 1024)); cJSON_AddNumberToObject(e, "peak_mb", (double)((p->peak_kib + 1023) / 1024)); }   /* rounded up: a running service never shows 0 */
            else { cJSON_AddNullToObject(e, "mb"); cJSON_AddNullToObject(e, "peak_mb"); }          /* not readable: say so, not 0 */
            cJSON_AddNumberToObject(e, "cap_mb", (double)(p->limit_kib / 1024)); cJSON_AddNumberToObject(e, "kills", p->kills);
            cJSON_AddItemToArray(a, e);
        }
        sq_state_snapshot("memwatch", o); cJSON_Delete(o);
        usleep((useconds_t)interval * 1000);
    }
}
