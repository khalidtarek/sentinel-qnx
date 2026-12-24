/* Write the device tree the Pi's firmware handed to QNX to stdout (physical memory read, root). Address and length are the
   "/memory/fdt" line of `pidin syspage=asinfo`.   sqfdt <first> <last>   Used to check which firmware files were loaded. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
int main(int argc, char **argv)
{
    if (argc != 3) { fprintf(stderr, "usage: sqfdt <first address> <last address>\n"); return 2; }
    unsigned long long first = strtoull(argv[1], NULL, 16), last = strtoull(argv[2], NULL, 16);
    size_t len = (size_t)(last - first + 1);
    if (last < first || len > 1u << 20) { fprintf(stderr, "bad range\n"); return 2; }
    const unsigned char *p = mmap_device_memory(NULL, len, PROT_READ, 0, first);
    if (p == MAP_FAILED) { perror("mmap_device_memory"); return 1; }
    return fwrite(p, 1, len, stdout) == len ? 0 : 1;
}
