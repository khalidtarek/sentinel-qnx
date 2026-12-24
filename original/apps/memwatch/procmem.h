#ifndef PROCMEM_H
#define PROCMEM_H
#include <stdint.h>
#include <stdio.h>
/* private memory of a process in KiB (Linux: resident), -1 if unknown */
long procmem_kib(int pid);
/* the same, parsed from the text of QNX's /proc/<pid>/vmstat */
long procmem_vmstat_kib(FILE *f, long page_bytes);
/* system free / total memory in KiB */
long sysmem_free_kib(void);
long sysmem_total_kib(void);
/* first pid whose executable basename == name, -1 if none */
int  proc_find_by_name(const char *name);
int  proc_name(int pid, char *out, int n);
#endif
