#include "sq_crypto.h"
#include "sq_test.h"
#include <string.h>
#include <stdlib.h>

int main(void) {
    printf("using %s\n", sq_crypto_version());
    sq_sigkey sk; CHECK(sq_sigkey_generate(&sk) == 0);
    const uint8_t msg[] = "firmware v2.1 for ECU 7";
    uint8_t sig[SQ_HYBRID_SIG_MAX]; size_t sl = sizeof sig;
    CHECK(sq_hybrid_sign(&sk, msg, sizeof msg, sig, &sl) == 0);
    CHECK(sl == 8 + SQ_ED25519_SIG_LEN + SQ_MLDSA65_SIG_LEN);
    sq_verify_result r;
    CHECK(sq_hybrid_verify(&sk, msg, sizeof msg, sig, sl, &r) == 1 && r.ed_ok && r.pq_ok);
    uint8_t bad[sizeof msg]; memcpy(bad, msg, sizeof msg); bad[0] ^= 1;
    CHECK(sq_hybrid_verify(&sk, bad, sizeof bad, sig, sl, &r) == 0 && !r.ed_ok && !r.pq_ok);

    /* save/load round-trip, public-only verify */
    CHECK(sq_sigkey_save(&sk, "t_sig.key", "t_sig.pub") == 0);
    sq_sigkey pub; CHECK(sq_sigkey_load(&pub, "t_sig.pub", 0) == 0);
    CHECK(sq_hybrid_verify(&pub, msg, sizeof msg, sig, sl, NULL) == 1);
    sq_sigkey priv2; CHECK(sq_sigkey_load(&priv2, "t_sig.key", 1) == 0);

    /* Q-day: attacker has only the Ed25519 private key */
    EVP_PKEY *ed = sq_load_classical_only("t_sig.key", EVP_PKEY_ED25519); CHECK(ed != NULL);
    const uint8_t evil[] = "malicious v9";
    uint8_t fsig[SQ_HYBRID_SIG_MAX]; size_t fl = sizeof fsig;
    CHECK(sq_forge_sign_ed_only(ed, evil, sizeof evil, fsig, &fl) == 0);
    CHECK(sq_legacy_verify(pub.ed, evil, sizeof evil, fsig, fl) == 1);      /* legacy vehicle: accepted */
    CHECK(sq_hybrid_verify(&pub, evil, sizeof evil, fsig, fl, &r) == 0);    /* hybrid: rejected */
    CHECK(r.ed_ok == 1 && r.pq_ok == 0);

    /* KEM hybrid + legacy */
    sq_kemkey kk; CHECK(sq_kemkey_generate(&kk) == 0);
    CHECK(sq_kemkey_save(&kk, "t_kem.key", "t_kem.pub") == 0);
    sq_kemkey kpub; CHECK(sq_kemkey_load(&kpub, "t_kem.pub", 0) == 0);
    uint8_t ct[SQ_KEM_CT_MAX], k1[32], k2[32]; size_t cl = sizeof ct;
    CHECK(sq_hybrid_encaps(&kpub, 0, ct, &cl, k1) == 0 && cl == SQ_KEM_CT_MAX);
    CHECK(sq_hybrid_decaps(&kk, ct, cl, k2) == 0 && memcmp(k1, k2, 32) == 0);
    EVP_PKEY *xp = sq_load_classical_only("t_kem.key", EVP_PKEY_X25519); CHECK(xp != NULL);
    CHECK(sq_qday_decaps(xp, ct, cl, k2) == -2);                            /* hybrid holds */
    uint8_t lct[SQ_KEM_CT_MAX], l1[32], l2[32]; size_t ll = sizeof lct;
    CHECK(sq_hybrid_encaps(&kpub, 1, lct, &ll, l1) == 0 && ll == 33);
    CHECK(sq_qday_decaps(xp, lct, ll, l2) == 0 && memcmp(l1, l2, 32) == 0); /* legacy broken */

    /* pem round trip */
    char *pem = sq_kemkey_pub_pem(&kk); sq_kemkey kp2; CHECK(sq_kemkey_from_pub_pem(&kp2, pem, strlen(pem)) == 0);
    char fp[17]; sq_fingerprint(pem, fp); CHECK(strlen(fp) == 16); free(pem);

    /* AEAD */
    uint8_t n[12] = {1}, pt[] = "VIN WVWZZZ1JZXW000001", out[sizeof pt + 16], back[sizeof pt];
    CHECK(sq_aead_seal(k1, n, (uint8_t *)"hdr", 3, pt, sizeof pt, out) == 0);
    CHECK(sq_aead_open(k1, n, (uint8_t *)"hdr", 3, out, sizeof out, back) == 0 && !memcmp(pt, back, sizeof pt));
    out[0] ^= 1; CHECK(sq_aead_open(k1, n, (uint8_t *)"hdr", 3, out, sizeof out, back) != 0);
    TEST_END();
}
