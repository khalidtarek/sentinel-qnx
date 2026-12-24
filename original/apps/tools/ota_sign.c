/* ota-sign - vendor signs an OTA bundle on the laptop (hybrid Ed25519 + ML-DSA-65).
 *
 *   ota-sign ota_vendor.key bundle.sqpkg      -> bundle.sqpkg.sig */
#include "ota_core.h"
#include "sq_common.h"
#include "sq_crypto.h"
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: ota-sign vendor.key bundle.sqpkg\n"); return 2; }
    sq_sigkey k; if (sq_sigkey_load(&k, argv[1], 1)) { fprintf(stderr, "cannot load private key %s\n", argv[1]); return 1; }
    size_t n; unsigned char *b = sq_read_file(argv[2], &n);
    if (!b) { fprintf(stderr, "cannot read %s\n", argv[2]); sq_sigkey_free(&k); return 1; }
    ota_bundle *bd = calloc(1, sizeof *bd); char err[160];
    if (!bd || ota_parse(b, n, sq_sha256, bd, err, sizeof err)) { fprintf(stderr, "refusing to sign: %s\n", bd ? err : "oom"); return 1; }
    uint8_t d[32], m[OTA_SIG_MSG_LEN], sig[SQ_HYBRID_SIG_MAX]; size_t sl = sizeof sig;
    sq_sha256(b, n, d); ota_sig_message(d, m);
    if (sq_hybrid_sign(&k, m, sizeof m, sig, &sl)) { fprintf(stderr, "sign failed\n"); return 1; }
    char out[1024]; snprintf(out, sizeof out, "%s.sig", argv[2]);
    if (sq_write_file_atomic(out, sig, sl, 0644)) { fprintf(stderr, "cannot write %s\n", out); return 1; }
    printf("%s: %s %s signed (Ed25519 + ML-DSA-65, %zu bytes) -> %s\n", argv[2], bd->name, bd->version, sl, out);
    free(bd); free(b); sq_sigkey_free(&k);
    return 0;
}
