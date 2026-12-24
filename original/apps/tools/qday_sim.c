/* qday-sim - SIMULATED "Q-day" attacker on the laptop. It is handed only the
 * classical halves of the keys, as if a quantum computer had derived them from
 * the public keys. See docs/design/ota.md and docs/design/uplink.md.
 *
 *   qday-sim forge   --ed-key ota_vendor.key [--pub ota_vendor.pub] evil.sqpkg   -> evil.sqpkg.sig
 *   qday-sim decrypt --x25519-key backend_kem.key capture.bin */
#include "ota_core.h"
#include "uplink_core.h"
#include "sq_common.h"
#include <getopt.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define GREEN "\033[32m"
#define RED "\033[31m"
#define RESET "\033[0m"

static int forge(const char *edkey, const char *pubf, const char *bundle) {
    EVP_PKEY *ed = sq_load_classical_only(edkey, EVP_PKEY_ED25519);
    if (!ed) { fprintf(stderr, "cannot load Ed25519 half of %s\n", edkey); return 1; }
    size_t n; unsigned char *b = sq_read_file(bundle, &n);
    if (!b) { fprintf(stderr, "cannot read %s\n", bundle); return 1; }
    uint8_t d[32], m[OTA_SIG_MSG_LEN], sig[SQ_HYBRID_SIG_MAX]; size_t sl = sizeof sig;
    sq_sha256(b, n, d); ota_sig_message(d, m); free(b);
    if (sq_forge_sign_ed_only(ed, m, sizeof m, sig, &sl)) { fprintf(stderr, "forge failed\n"); return 1; }
    char out[1024]; snprintf(out, sizeof out, "%s.sig", bundle);
    if (sq_write_file_atomic(out, sig, sl, 0644)) { fprintf(stderr, "cannot write %s\n", out); return 1; }
    printf("[SIMULATED Q-DAY] forged %s with the recovered Ed25519 key; ML-DSA-65 half is random bytes\n", out);
    if (pubf) {
        sq_sigkey pub; if (sq_sigkey_load(&pub, pubf, 0)) { fprintf(stderr, "cannot load %s\n", pubf); return 1; }
        int legacy = sq_legacy_verify(pub.ed, m, sizeof m, sig, sl);
        sq_verify_result vr; int hyb = sq_hybrid_verify(&pub, m, sizeof m, sig, sl, &vr);
        printf("  legacy (Ed25519-only) vehicle: %s%s%s\n", legacy ? RED : GREEN, legacy ? "ACCEPTED - would install it" : "rejected", RESET);
        printf("  hybrid vehicle (this demo):    %s%s%s  (Ed25519 %s, ML-DSA-65 %s)\n", hyb ? RED : GREEN, hyb ? "ACCEPTED" : "REJECTED", RESET,
               vr.ed_ok ? "OK" : "FAIL", vr.pq_ok ? "OK" : "FAIL");
        sq_sigkey_free(&pub);
    }
    EVP_PKEY_free(ed); return 0;
}

static void hexdump(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x%s", p[i], (i % 32 == 31) ? "\n" : " ");
    if (n % 32) printf("\n");
}

static int decrypt(const char *xkey, const char *capf) {
    EVP_PKEY *x = sq_load_classical_only(xkey, EVP_PKEY_X25519);
    if (!x) { fprintf(stderr, "cannot load X25519 half of %s\n", xkey); return 1; }
    size_t len; unsigned char *b = sq_read_file(capf, &len);
    if (!b) { fprintf(stderr, "cannot read %s\n", capf); return 1; }
    up_hello h; long off = up_hello_parse(b, len, &h);
    if (off <= 0) { fprintf(stderr, "no SQU1 HELLO at the start of %s\n", capf); return 1; }
    printf("[SIMULATED Q-DAY] capture %s: %zu bytes, handshake mode %s\n", capf, len, h.mode == SQ_KEM_MODE_HYBRID ? "HYBRID" : "LEGACY");
    uint8_t key[32]; int rc = sq_qday_decaps(x, h.ct, h.ctlen, key);
    if (rc == -2) {
        printf(GREEN "ML-KEM-768 half not recoverable: session key unknown, telemetry stays secret" RESET "\n");
        uint64_t seq; const uint8_t *ct; size_t cl;
        if (up_frame_peek(b + off, len - (size_t)off, &seq, &ct, &cl) > 0) { printf("first frame #%llu (ciphertext):\n", (unsigned long long)seq); hexdump(ct, cl > 96 ? 96 : cl); }
        free(b); EVP_PKEY_free(x); return 0;
    }
    if (rc) { fprintf(stderr, "decapsulation failed\n"); free(b); EVP_PKEY_free(x); return 1; }
    printf(RED "X25519 recovered: decrypting recorded telemetry" RESET "\n");
    size_t o = (size_t)off; int frames = 0;
    for (;;) {
        uint64_t seq; char pt[UP_FRAME_MAX + 1];
        long n = up_frame_open(key, h.nonce_prefix, b + o, len - o, &seq, pt, sizeof pt);
        if (n <= 0) break;
        printf(RED "#%llu %s" RESET "\n", (unsigned long long)seq, pt); o += (size_t)n; frames++;
    }
    printf("%d frames decrypted\n", frames);
    OPENSSL_cleanse(key, sizeof key); free(b); EVP_PKEY_free(x); return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) goto usage;
    const char *cmd = argv[1], *ed = NULL, *x = NULL, *pub = NULL;
    static struct option lo[] = { { "ed-key", 1, 0, 'e' }, { "x25519-key", 1, 0, 'x' }, { "pub", 1, 0, 'p' }, { 0, 0, 0, 0 } };
    optind = 2; int opt;
    while ((opt = getopt_long(argc, argv, "e:x:p:", lo, NULL)) != -1) {
        if (opt == 'e') ed = optarg; else if (opt == 'x') x = optarg; else if (opt == 'p') pub = optarg; else goto usage;
    }
    if (optind != argc - 1) goto usage;
    if (!strcmp(cmd, "forge") && ed) return forge(ed, pub, argv[optind]);
    if (!strcmp(cmd, "decrypt") && x) return decrypt(x, argv[optind]);
usage:
    fprintf(stderr, "usage: qday-sim forge --ed-key vendor.key [--pub vendor.pub] bundle.sqpkg\n"
                    "       qday-sim decrypt --x25519-key backend_kem.key capture.bin\n");
    return 2;
}
