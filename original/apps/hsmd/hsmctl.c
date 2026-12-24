/* hsmctl - poke /dev/hsm from the shell.
 *   hsmctl list
 *   hsmctl pub  <vehicle|integrity|evidence|kem>
 *   hsmctl sign <key> <file>        (prints signature length; EPERM if no ability)
 *   hsmctl derive-key <salt file> <key file>   passphrase on stdin -> 512-bit volume key (0600); no HSM involved */
#include "hsm_client.h"
#include "sq_common.h"
#include "sq_crypto.h"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>

/* the salt is made once and kept beside the volume; the passphrase is read from stdin so it never appears in a process list */
static int derive_key(const char *saltf, const char *keyf) {
    char pass[256]; if (!fgets(pass, sizeof pass, stdin)) return 1;
    pass[strcspn(pass, "\r\n")] = 0;
    if (strlen(pass) < 8) { fprintf(stderr, "hsmctl: passphrase of 8 characters or more expected on stdin\n"); return 1; }
    uint8_t salt[16], key[64]; size_t n = 0; unsigned char *s = sq_read_file(saltf, &n);
    if (s && n == sizeof salt) memcpy(salt, s, sizeof salt);
    else {
        int fd = open(saltf, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (sq_random(salt, sizeof salt) || fd < 0 || write(fd, salt, sizeof salt) != (ssize_t)sizeof salt) { perror(saltf); return 1; }
        close(fd);
    }
    free(s);
    int rc = sq_passphrase_key(pass, salt, sizeof salt, key, sizeof key); memset(pass, 0, sizeof pass);
    int fd = rc ? -1 : open(keyf, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    rc = fd < 0 || write(fd, key, sizeof key) != (ssize_t)sizeof key; memset(key, 0, sizeof key);
    if (fd >= 0) close(fd);
    return rc;
}
static int key_by_name(const char *n) {
    const char *names[] = { "vehicle", "integrity", "evidence", "kem" };
    for (int i = 0; i < HSM_KEY_COUNT; i++) if (!strcmp(n, names[i])) return i;
    return -1;
}
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: hsmctl list | pub <key> | sign <key> <file> | derive-key <salt> <key>\n"); return 2; }
    if (!strcmp(argv[1], "derive-key") && argc == 4) return derive_key(argv[2], argv[3]);
    int rc;
    if (!strcmp(argv[1], "list")) {
        char buf[HSM_MAX_DATA]; rc = hsm_list(buf, sizeof buf); if (!rc) puts(buf);
    } else if (!strcmp(argv[1], "pub") && argc == 3) {
        char pem[HSM_MAX_DATA]; int k = key_by_name(argv[2]); if (k < 0) return 2;
        rc = hsm_get_pub(k, pem, sizeof pem); if (!rc) fputs(pem, stdout);
    } else if (!strcmp(argv[1], "sign") && argc == 4) {
        int k = key_by_name(argv[2]); if (k < 0) return 2;
        size_t n; unsigned char *d = sq_read_file(argv[3], &n); if (!d) { perror(argv[3]); return 1; }
        uint8_t sig[HSM_MAX_DATA]; size_t sl = sizeof sig;
        rc = hsm_sign(k, d, n, sig, &sl); free(d);
        if (!rc) printf("signed: %zu-byte hybrid signature (Ed25519 + ML-DSA-65)\n", sl);
    } else { fprintf(stderr, "bad arguments\n"); return 2; }
    if (rc) { fprintf(stderr, "hsmctl: %s\n", strerror(rc)); return 1; }
    return 0;
}
