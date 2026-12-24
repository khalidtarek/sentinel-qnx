/* OTA container + hybrid signature (OTA-1, OTA-2, OTA-4). */
#include "ota_core.h"
#include "sq_crypto.h"
#include "sq_test.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; return 4; }

/* build a bundle like original/sim/ota_pack.py; files given as path/data pairs */
static size_t build(uint8_t *out, const char **paths, const char **datas, int n, int corrupt_hash) {
    uint8_t body[4096]; size_t bl = put32(body, (uint32_t)n);
    for (int i = 0; i < n; i++) {
        size_t pl = strlen(paths[i]), dl = strlen(datas[i]);
        body[bl++] = (uint8_t)(pl >> 8); body[bl++] = (uint8_t)pl; memcpy(body + bl, paths[i], pl); bl += pl;
        bl += put32(body + bl, 0755); bl += put32(body + bl, (uint32_t)dl); memcpy(body + bl, datas[i], dl); bl += dl;
    }
    uint8_t h[32]; char hex[65]; sq_sha256(body, bl, h); if (corrupt_hash) h[0] ^= 1;
    for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", h[i]);
    char man[256]; int ml = snprintf(man, sizeof man, "{\"name\":\"vehicle\",\"version\":\"1.1.0\",\"files\":%d,\"payload_sha256\":\"%s\"}", n, hex);
    size_t o = 0; memcpy(out, OTA_MAGIC, OTA_MAGIC_LEN); o += OTA_MAGIC_LEN;
    o += put32(out + o, (uint32_t)ml); memcpy(out + o, man, (size_t)ml); o += (size_t)ml;
    memcpy(out + o, body, bl); return o + bl;
}

int main(void) {
    uint8_t buf[8192]; ota_bundle *b = calloc(1, sizeof *b); char err[160];
    const char *p1[] = { "health.sh", "bin/app" }, *d1[] = { "#!/bin/sh\nexit 0\n", "ELF..." };
    size_t n = build(buf, p1, d1, 2, 0);
    CHECK(ota_parse(buf, n, sq_sha256, b, err, sizeof err) == 0);
    CHECK(b->nfiles == 2 && b->has_health && !strcmp(b->version, "1.1.0") && b->files[1].size == 6 && b->files[1].mode == 0755);
    CHECK(ota_parse(buf, n - 1, sq_sha256, b, err, sizeof err) == -1);                     /* truncated */
    n = build(buf, p1, d1, 2, 1);
    CHECK(ota_parse(buf, n, sq_sha256, b, err, sizeof err) == -1 && strstr(err, "payload_sha256"));
    const char *p2[] = { "health.sh", "../../etc/passwd" }, *d2[] = { "x", "y" };
    n = build(buf, p2, d2, 2, 0);
    CHECK(ota_parse(buf, n, sq_sha256, b, err, sizeof err) == -1 && strstr(err, "unsafe path"));
    const char *p3[] = { "bin/app" }, *d3[] = { "x" };
    n = build(buf, p3, d3, 1, 0);
    CHECK(ota_parse(buf, n, sq_sha256, b, err, sizeof err) == -1 && strstr(err, "health.sh"));
    const char *p4[] = { "health.sh", "health.sh" }, *d4[] = { "x", "y" };
    n = build(buf, p4, d4, 2, 0);
    CHECK(ota_parse(buf, n, sq_sha256, b, err, sizeof err) == -1 && strstr(err, "duplicate"));
    CHECK(ota_parse((const uint8_t *)"NOPE", 4, sq_sha256, b, err, sizeof err) == -1);

    CHECK(ota_path_ok("a/b.sh", 6) && ota_path_ok("health.sh", 9));
    CHECK(!ota_path_ok("/etc/x", 6) && !ota_path_ok("a/../b", 6) && !ota_path_ok("a//b", 4) && !ota_path_ok("a\\b", 3));
    CHECK(!ota_path_ok("..", 2) && !ota_path_ok("a/.", 3) && !ota_path_ok("a/", 2) && !ota_path_ok("", 0));
    CHECK(!strcmp(ota_other_slot("A"), "B") && !strcmp(ota_other_slot("B"), "A"));

    /* genuine vs quantum-forged signature */
    n = build(buf, p1, d1, 2, 0);
    sq_sigkey vendor; CHECK(sq_sigkey_generate(&vendor) == 0);
    uint8_t dg[32], m[OTA_SIG_MSG_LEN], sig[SQ_HYBRID_SIG_MAX]; size_t sl = sizeof sig;
    sq_sha256(buf, n, dg); ota_sig_message(dg, m);
    CHECK(sq_hybrid_sign(&vendor, m, sizeof m, sig, &sl) == 0);
    sq_verify_result vr; CHECK(sq_hybrid_verify(&vendor, m, sizeof m, sig, sl, &vr) == 1 && vr.ed_ok && vr.pq_ok);
    sl = sizeof sig; CHECK(sq_forge_sign_ed_only(vendor.ed, m, sizeof m, sig, &sl) == 0);
    CHECK(sq_hybrid_verify(&vendor, m, sizeof m, sig, sl, &vr) == 0 && vr.ed_ok == 1 && vr.pq_ok == 0);
    CHECK(sq_legacy_verify(vendor.ed, m, sizeof m, sig, sl) == 1);      /* a classical-only car would install it */
    buf[n - 1] ^= 1; sq_sha256(buf, n, dg); ota_sig_message(dg, m);    /* tampered bundle */
    sl = sizeof sig; sq_hybrid_sign(&vendor, (uint8_t *)"other", 5, sig, &sl);
    CHECK(sq_hybrid_verify(&vendor, m, sizeof m, sig, sl, &vr) == 0 && !vr.ed_ok && !vr.pq_ok);
    sq_sigkey_free(&vendor); free(b);
    TEST_END();
}
