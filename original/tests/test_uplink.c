/* Uplink wire format + Q-day decrypt (UPL-1..4, E8/E9 core). */
#include "uplink_core.h"
#include "sq_test.h"
#include <string.h>

static size_t capture(int legacy, const sq_kemkey *backend, const sq_sigkey *veh, uint8_t *cap, size_t max) {
    up_hello h; memset(&h, 0, sizeof h); uint8_t key[32]; h.ctlen = sizeof h.ct;
    if (sq_hybrid_encaps(backend, legacy, h.ct, &h.ctlen, key)) return 0;
    h.mode = h.ct[0]; memcpy(h.fp, "0123456789abcdef", 17); sq_random(h.nonce_prefix, 4);
    uint8_t m[sizeof UP_SIG_DOMAIN + SQ_KEM_CT_MAX + 4]; size_t ml = up_sig_message(&h, m, sizeof m);
    h.siglen = sizeof h.sig; if (sq_hybrid_sign(veh, m, ml, h.sig, &h.siglen)) return 0;
    size_t n = up_hello_build(&h, cap, max);
    for (uint64_t s = 0; s < 3; s++) {
        char js[64]; int jl = snprintf(js, sizeof js, "{\"vin\":\"SQX\",\"seq\":%llu}", (unsigned long long)s);
        n += up_frame_seal(key, h.nonce_prefix, s, (uint8_t *)js, (size_t)jl, cap + n, max - n);
    }
    return n;
}

int main(void) {
    sq_kemkey backend; sq_sigkey veh; CHECK(sq_kemkey_generate(&backend) == 0 && sq_sigkey_generate(&veh) == 0);
    static uint8_t cap[16384];

    /* hybrid: the legitimate backend decrypts; a Q-day attacker cannot */
    size_t n = capture(0, &backend, &veh, cap, sizeof cap); CHECK(n > 1100);
    up_hello h; long off = up_hello_parse(cap, n, &h);
    CHECK(off > 0 && h.mode == SQ_KEM_MODE_HYBRID && h.ctlen == 1 + 32 + 1088 && !strcmp(h.fp, "0123456789abcdef"));
    CHECK(up_hello_parse(cap, (size_t)off - 1, &h) == 0);                  /* incomplete */
    up_hello_parse(cap, n, &h);
    uint8_t m[sizeof UP_SIG_DOMAIN + SQ_KEM_CT_MAX + 4]; size_t ml = up_sig_message(&h, m, sizeof m);
    CHECK(sq_hybrid_verify(&veh, m, ml, h.sig, h.siglen, NULL) == 1);
    uint8_t key[32]; CHECK(sq_hybrid_decaps(&backend, h.ct, h.ctlen, key) == 0);
    uint64_t seq; char pt[UP_FRAME_MAX + 1];
    long fl = up_frame_open(key, h.nonce_prefix, cap + off, n - (size_t)off, &seq, pt, sizeof pt);
    CHECK(fl > 0 && seq == 0 && strstr(pt, "\"vin\":\"SQX\""));
    CHECK(sq_qday_decaps(backend.x25519, h.ct, h.ctlen, key) == -2);      /* E9 */

    /* tamper: one flipped ciphertext bit fails authentication */
    cap[off + 14] ^= 1;
    CHECK(up_frame_open(key, h.nonce_prefix, cap + off, n - (size_t)off, &seq, pt, sizeof pt) == -1);

    /* legacy: the Q-day attacker recovers the key and reads everything (E8) */
    n = capture(1, &backend, &veh, cap, sizeof cap);
    off = up_hello_parse(cap, n, &h); CHECK(off > 0 && h.mode == SQ_KEM_MODE_LEGACY && h.ctlen == 33);
    CHECK(sq_qday_decaps(backend.x25519, h.ct, h.ctlen, key) == 0);
    size_t o = (size_t)off; int frames = 0;
    while ((fl = up_frame_open(key, h.nonce_prefix, cap + o, n - o, &seq, pt, sizeof pt)) > 0) { o += (size_t)fl; frames++; }
    CHECK(frames == 3 && o == n);

    CHECK(up_hello_parse((const uint8_t *)"XXXX\x48\x00", 6, &h) == -1);
    sq_kemkey_free(&backend); sq_sigkey_free(&veh);
    TEST_END();
}
