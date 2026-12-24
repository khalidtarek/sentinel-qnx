#include "sq_crypto.h"
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <string.h>
#include <stdio.h>

const char *sq_crypto_version(void) { return OpenSSL_version(OPENSSL_VERSION); }
int sq_random(void *buf, size_t n) { return RAND_bytes(buf, (int)n) == 1 ? 0 : -1; }
int sq_passphrase_key(const char *pass, const uint8_t *salt, size_t saltlen, uint8_t *out, size_t outlen) {
    return PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), salt, (int)saltlen, 600000, EVP_sha512(), (int)outlen, out) == 1 ? 0 : -1;
}

/* ---------------------------------------------------------------- signatures */
static int sign_one(EVP_PKEY *k, const uint8_t *m, size_t n, uint8_t *sig, size_t *slen) {
    EVP_MD_CTX *c = EVP_MD_CTX_new(); int ok = 0;
    if (c && EVP_DigestSignInit_ex(c, NULL, NULL, NULL, NULL, k, NULL) == 1 &&
        EVP_DigestSign(c, sig, slen, m, n) == 1) ok = 1;
    EVP_MD_CTX_free(c); return ok ? 0 : -1;
}
static int verify_one(EVP_PKEY *k, const uint8_t *m, size_t n, const uint8_t *sig, size_t slen) {
    EVP_MD_CTX *c = EVP_MD_CTX_new(); int ok = 0;
    if (c && EVP_DigestVerifyInit_ex(c, NULL, NULL, NULL, NULL, k, NULL) == 1 &&
        EVP_DigestVerify(c, sig, slen, m, n) == 1) ok = 1;
    EVP_MD_CTX_free(c); ERR_clear_error(); return ok;
}
static void put_hdr(uint8_t *s, uint16_t el, uint16_t pl) {
    s[0]='S'; s[1]='Q'; s[2]='S'; s[3]='1'; s[4]=el>>8; s[5]=el&255; s[6]=pl>>8; s[7]=pl&255;
}
static int parse_hdr(const uint8_t *s, size_t n, size_t *el, size_t *pl) {
    if (n < 8 || memcmp(s, "SQS1", 4)) return -1;
    *el = (size_t)s[4] << 8 | s[5]; *pl = (size_t)s[6] << 8 | s[7];
    return (8 + *el + *pl == n) ? 0 : -1;
}

int sq_hybrid_sign(const sq_sigkey *k, const uint8_t *msg, size_t len, uint8_t *sig, size_t *siglen) {
    size_t el = SQ_ED25519_SIG_LEN, pl = SQ_MLDSA65_SIG_LEN;
    if (*siglen < SQ_HYBRID_SIG_MAX) return -1;
    if (sign_one(k->ed, msg, len, sig + 8, &el)) return -1;
    if (sign_one(k->mldsa, msg, len, sig + 8 + el, &pl)) return -1;
    put_hdr(sig, (uint16_t)el, (uint16_t)pl); *siglen = 8 + el + pl; return 0;
}
int sq_forge_sign_ed_only(EVP_PKEY *ed, const uint8_t *msg, size_t len, uint8_t *sig, size_t *siglen) {
    size_t el = SQ_ED25519_SIG_LEN;
    if (*siglen < SQ_HYBRID_SIG_MAX) return -1;
    if (sign_one(ed, msg, len, sig + 8, &el)) return -1;
    /* attacker has no ML-DSA key: the best it can do is a random blob */
    sq_random(sig + 8 + el, SQ_MLDSA65_SIG_LEN);
    put_hdr(sig, (uint16_t)el, SQ_MLDSA65_SIG_LEN); *siglen = 8 + el + SQ_MLDSA65_SIG_LEN; return 0;
}
int sq_hybrid_verify(const sq_sigkey *pub, const uint8_t *msg, size_t len,
                     const uint8_t *sig, size_t siglen, sq_verify_result *r) {
    sq_verify_result tmp = {0, 0}; if (!r) r = &tmp; r->ed_ok = r->pq_ok = 0;
    size_t el, pl; if (parse_hdr(sig, siglen, &el, &pl)) return 0;
    r->ed_ok = verify_one(pub->ed, msg, len, sig + 8, el);
    r->pq_ok = verify_one(pub->mldsa, msg, len, sig + 8 + el, pl);
    return r->ed_ok && r->pq_ok;
}
int sq_legacy_verify(EVP_PKEY *ed, const uint8_t *msg, size_t len, const uint8_t *sig, size_t siglen) {
    size_t el, pl; if (parse_hdr(sig, siglen, &el, &pl)) return 0;
    return verify_one(ed, msg, len, sig + 8, el);
}

/* ---------------------------------------------------------------- KEM */
static int x25519_derive(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t out[32]) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL); size_t n = 32; int ok = 0;
    if (c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1 &&
        EVP_PKEY_derive(c, out, &n) == 1 && n == 32) ok = 1;
    EVP_PKEY_CTX_free(c); return ok ? 0 : -1;
}
static int combine(uint8_t mode, const uint8_t *ct, size_t ctlen, const uint8_t *ssx, const uint8_t *ssk, uint8_t key[32]) {
    uint8_t ikm[64], salt[32]; size_t ikmlen = 32;
    memcpy(ikm, ssx, 32); if (ssk) { memcpy(ikm + 32, ssk, 32); ikmlen = 64; }
    sq_sha256(ct, ctlen, salt);
    const char *info = mode == SQ_KEM_MODE_HYBRID ? "sentinel-qnx kem v1 hybrid x25519+mlkem768"
                                                  : "sentinel-qnx kem v1 legacy x25519";
    int rc = sq_hkdf_sha256(salt, 32, ikm, ikmlen, info, key, 32);
    OPENSSL_cleanse(ikm, sizeof ikm); return rc;
}
int sq_hybrid_encaps(const sq_kemkey *peer, int legacy, uint8_t *ct, size_t *ctlen, uint8_t key[32]) {
    if (*ctlen < SQ_KEM_CT_MAX) return -1;
    uint8_t ssx[32], ssk[32]; int rc = -1;
    EVP_PKEY *eph = NULL; EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "X25519", NULL);
    if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &eph) <= 0) goto out;
    size_t pl = 32;
    if (EVP_PKEY_get_raw_public_key(eph, ct + 1, &pl) != 1) goto out;
    if (x25519_derive(eph, peer->x25519, ssx)) goto out;
    ct[0] = legacy ? SQ_KEM_MODE_LEGACY : SQ_KEM_MODE_HYBRID;
    size_t n = 1 + 32;
    if (!legacy) {
        EVP_PKEY_CTX *k = EVP_PKEY_CTX_new_from_pkey(NULL, peer->mlkem, NULL);
        size_t kct = SQ_MLKEM768_CT_LEN, kss = 32;
        int ok = k && EVP_PKEY_encapsulate_init(k, NULL) == 1 &&
                 EVP_PKEY_encapsulate(k, ct + n, &kct, ssk, &kss) == 1 && kct == SQ_MLKEM768_CT_LEN;
        EVP_PKEY_CTX_free(k); if (!ok) goto out;
        n += kct;
    }
    if (combine(ct[0], ct, n, ssx, legacy ? NULL : ssk, key)) goto out;
    *ctlen = n; rc = 0;
out:
    EVP_PKEY_free(eph); EVP_PKEY_CTX_free(c); OPENSSL_cleanse(ssx, 32); OPENSSL_cleanse(ssk, 32);
    return rc;
}
static EVP_PKEY *x25519_pub(const uint8_t *raw) {
    return EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", NULL, raw, 32);
}
int sq_hybrid_decaps(const sq_kemkey *priv, const uint8_t *ct, size_t ctlen, uint8_t key[32]) {
    if (ctlen < 33) return -1;
    int hybrid = ct[0] == SQ_KEM_MODE_HYBRID;
    if (hybrid && ctlen != 33 + SQ_MLKEM768_CT_LEN) return -1;
    if (!hybrid && (ct[0] != SQ_KEM_MODE_LEGACY || ctlen != 33)) return -1;
    uint8_t ssx[32], ssk[32]; int rc = -1;
    EVP_PKEY *peer = x25519_pub(ct + 1); if (!peer) return -1;
    if (x25519_derive(priv->x25519, peer, ssx)) goto out;
    if (hybrid) {
        EVP_PKEY_CTX *k = EVP_PKEY_CTX_new_from_pkey(NULL, priv->mlkem, NULL); size_t kss = 32;
        int ok = k && EVP_PKEY_decapsulate_init(k, NULL) == 1 &&
                 EVP_PKEY_decapsulate(k, ssk, &kss, ct + 33, SQ_MLKEM768_CT_LEN) == 1;
        EVP_PKEY_CTX_free(k); if (!ok) goto out;
    }
    rc = combine(ct[0], ct, ctlen, ssx, hybrid ? ssk : NULL, key);
out:
    EVP_PKEY_free(peer); OPENSSL_cleanse(ssx, 32); OPENSSL_cleanse(ssk, 32); return rc;
}
int sq_qday_decaps(EVP_PKEY *x25519_priv, const uint8_t *ct, size_t ctlen, uint8_t key[32]) {
    if (ctlen < 33) return -1;
    if (ct[0] == SQ_KEM_MODE_HYBRID) return -2;    /* ML-KEM shared secret is not recoverable */
    if (ct[0] != SQ_KEM_MODE_LEGACY) return -1;
    uint8_t ssx[32]; EVP_PKEY *peer = x25519_pub(ct + 1); if (!peer) return -1;
    int rc = x25519_derive(x25519_priv, peer, ssx);
    if (!rc) rc = combine(ct[0], ct, ctlen, ssx, NULL, key);
    EVP_PKEY_free(peer); OPENSSL_cleanse(ssx, 32); return rc;
}

/* ---------------------------------------------------------------- primitives */
int sq_sha256(const void *d, size_t n, uint8_t out[32]) {
    unsigned int l = 32; return EVP_Digest(d, n, out, &l, EVP_sha256(), NULL) == 1 ? 0 : -1;
}
int sq_sha256_file(const char *path, uint8_t out[32]) {
    FILE *f = fopen(path, "rb"); if (!f) return -1;
    EVP_MD_CTX *c = EVP_MD_CTX_new(); EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    uint8_t buf[16384]; size_t r;
    while ((r = fread(buf, 1, sizeof buf, f)) > 0) EVP_DigestUpdate(c, buf, r);
    int err = ferror(f); fclose(f);
    unsigned int l = 32; int ok = EVP_DigestFinal_ex(c, out, &l) == 1; EVP_MD_CTX_free(c);
    return (ok && !err) ? 0 : -1;
}
int sq_hkdf_sha256(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen,
                   const char *info, uint8_t *out, size_t outlen) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL); if (!kdf) return -1;
    EVP_KDF_CTX *c = EVP_KDF_CTX_new(kdf); EVP_KDF_free(kdf); if (!c) return -1;
    OSSL_PARAM p[5], *q = p;
    *q++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikmlen);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, strlen(info));
    *q = OSSL_PARAM_construct_end();
    int ok = EVP_KDF_derive(c, out, outlen, p) == 1; EVP_KDF_CTX_free(c); return ok ? 0 : -1;
}
int sq_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                 const uint8_t *pt, size_t ptlen, uint8_t *out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l, ok = 0;
    if (c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
        (aadlen == 0 || EVP_EncryptUpdate(c, NULL, &l, aad, (int)aadlen) == 1) &&
        EVP_EncryptUpdate(c, out, &l, pt, (int)ptlen) == 1 &&
        EVP_EncryptFinal_ex(c, out + l, &l) == 1 &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + ptlen) == 1) ok = 1;
    EVP_CIPHER_CTX_free(c); return ok ? 0 : -1;
}
int sq_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                 const uint8_t *ct, size_t ctlen, uint8_t *out) {
    if (ctlen < 16) return -1;
    size_t n = ctlen - 16; EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l, ok = 0;
    if (c && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) == 1 &&
        (aadlen == 0 || EVP_DecryptUpdate(c, NULL, &l, aad, (int)aadlen) == 1) &&
        EVP_DecryptUpdate(c, out, &l, ct, (int)n) == 1 &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(ct + n)) == 1 &&
        EVP_DecryptFinal_ex(c, out + l, &l) == 1) ok = 1;
    EVP_CIPHER_CTX_free(c); ERR_clear_error(); return ok ? 0 : -1;
}
