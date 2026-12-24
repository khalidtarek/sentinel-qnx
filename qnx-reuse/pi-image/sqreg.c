/* Print 32-bit hardware registers (root, read only):  sqreg <physical address> [count]
   For a four-wire fan's measured speed (RP1 PWM1 + 0x3c, the device tree's rpm-offset) and the PWM settings.
   NOT TESTED with a speed signal: this board's fan has two wires, so the speed register reads 0.
   Build: qcc -Vgcc_ntoaarch64le -Wall -Wextra -O2 sqreg.c -o sqreg     Run on the Pi: sqreg 1f0009c03c */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
int main(int argc, char **argv)
{
    if (argc < 2 || argc > 3) { fprintf(stderr, "usage: sqreg <address> [count]\n"); return 2; }
    unsigned long long a = strtoull(argv[1], NULL, 16);
    unsigned n = argc == 3 ? (unsigned)strtoul(argv[2], NULL, 0) : 1;
    if ((a & 3) || n == 0 || n > 64) { fprintf(stderr, "address must be word aligned, count 1..64\n"); return 2; }
    volatile uint32_t *p = mmap_device_memory(NULL, n * 4, PROT_READ | PROT_NOCACHE, 0, a);
    if (p == MAP_FAILED) { perror("mmap_device_memory"); return 1; }
    for (unsigned i = 0; i < n; i++) printf("%llx: %08x (%u)\n", a + 4ull * i, p[i], p[i]);
    return 0;
}
