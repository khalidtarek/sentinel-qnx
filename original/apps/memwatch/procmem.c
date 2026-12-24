#include "procmem.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <ctype.h>

/* QNX: the private memory the kernel counts for a process, from the text of /proc/<pid>/vmstat
 * ("as_stats.map_private=0x<pages> (...)"). It includes a model loaded with `-lm none`; memory mapped shared is not in it. */
long procmem_vmstat_kib(FILE *f, long page_bytes) {
    char line[128]; unsigned long long pages;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "as_stats.map_private=%llx", &pages) == 1) return (long)(pages * (unsigned long long)page_bytes / 1024);
    return -1;                                       /* "unknown", never 0 */
}

#ifdef __QNXNTO__
#include <sys/syspage.h>
/* Seen on the Pi 5 (2026-12-24): walking the map with devctl does not give this figure (MAPINFO returns no page flags;
 * PAGEDATA's flags added up to 302 MiB for a model server holding 3.7 GiB, and took 160 ms). */
long procmem_kib(int pid) {
    char p[64]; snprintf(p, sizeof p, "/proc/%d/vmstat", pid);
    FILE *f = fopen(p, "r"); if (!f) return -1;
    long kib = procmem_vmstat_kib(f, sysconf(_SC_PAGESIZE)); fclose(f);
    return kib;
}
long sysmem_free_kib(void) {
    struct stat st; if (stat("/proc", &st)) return -1;      /* QNX: st_size of /proc = free RAM */
    return (long)(st.st_size / 1024);
}
long sysmem_total_kib(void) {                    /* sysconf(_SC_PHYS_PAGES) fails on QNX 8: add up the RAM the system page lists */
    const struct asinfo_entry *as = SYSPAGE_ENTRY(asinfo);
    const char *names = SYSPAGE_ENTRY(strings)->data;
    unsigned long long bytes = 0;
    for (unsigned i = 0; i < _syspage_ptr->asinfo.entry_size / sizeof *as; i++)
        if (!strcmp(names + as[i].name, "ram")) bytes += as[i].end - as[i].start + 1;
    return bytes ? (long)(bytes / 1024) : -1;
}
int proc_name(int pid, char *out, int n) {
    char p[64]; snprintf(p, sizeof p, "/proc/%d/exefile", pid);
    FILE *f = fopen(p, "r"); if (!f) return -1;
    char buf[512]; if (!fgets(buf, sizeof buf, f)) { fclose(f); return -1; } fclose(f);
    buf[strcspn(buf, "\n")] = 0; const char *b = strrchr(buf, '/'); snprintf(out, (size_t)n, "%s", b ? b + 1 : buf);
    return 0;
}
#else
long procmem_kib(int pid) {
    char p[64]; snprintf(p, sizeof p, "/proc/%d/statm", pid);
    FILE *f = fopen(p, "r"); if (!f) return -1;
    long size, res; int ok = fscanf(f, "%ld %ld", &size, &res) == 2; fclose(f);
    return ok ? res * (sysconf(_SC_PAGESIZE) / 1024) : -1;
}
static long meminfo(const char *key) {
    FILE *f = fopen("/proc/meminfo", "r"); if (!f) return -1;
    char k[64]; long v; long r = -1;
    while (fscanf(f, "%63s %ld kB\n", k, &v) == 2) if (!strncmp(k, key, strlen(key))) { r = v; break; }
    fclose(f); return r;
}
long sysmem_free_kib(void) { return meminfo("MemAvailable:"); }
long sysmem_total_kib(void) { return meminfo("MemTotal:"); }
int proc_name(int pid, char *out, int n) {
    char p[64]; snprintf(p, sizeof p, "/proc/%d/comm", pid);
    FILE *f = fopen(p, "r"); if (!f) return -1;
    if (!fgets(out, n, f)) { fclose(f); return -1; } fclose(f); out[strcspn(out, "\n")] = 0; return 0;
}
#endif

int proc_find_by_name(const char *name) {
    DIR *d = opendir("/proc"); if (!d) return -1;
    struct dirent *e; int found = -1; char nm[128];
    while ((e = readdir(d))) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        int pid = atoi(e->d_name);
        if (proc_name(pid, nm, sizeof nm) == 0 && !strcmp(nm, name)) { found = pid; break; }
    }
    closedir(d); return found;
}
