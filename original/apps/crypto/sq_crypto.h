/* Hybrid post-quantum crypto on top of official OpenSSL 3.5.10 (built with the qnx-ports QNX targets).
 *
 *  Signatures: Ed25519 + ML-DSA-65, BOTH must verify ("AND" combiner).
 *  KEM:        X25519 + ML-KEM-768, secrets combined with HKDF-SHA-256.
 *  AEAD:       AES-256-GCM.
 *
 *  The *legacy* modes (Ed25519-only verify, X25519-only KEM) exist only so the
 *  demo can show what a classical-only vehicle would accept / leak. */
#ifndef SQ_CRYPTO_H
#define SQ_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define SQ_ED25519_SIG_LEN   64
#define SQ_MLDSA65_SIG_LEN   3309
#define SQ_SIG_MAGIC         0x53515331u      /* "SQS1" */
#define SQ_HYBRID_SIG_MAX    (4 + 2 + 2 + SQ_ED25519_SIG_LEN + SQ_MLDSA65_SIG_LEN)

#define SQ_X25519_LEN        32
#define SQ_MLKEM768_CT_LEN   1088
#define SQ_KEM_MODE_HYBRID   0x48               /* 'H' */
#define SQ_KEM_MODE_LEGACY   0x4c               /* 'L' */
#define SQ_KEM_CT_MAX        (1 + SQ_X25519_LEN + SQ_MLKEM768_CT_LEN)
#define SQ_AEAD_TAG_LEN      16
#define SQ_AEAD_NONCE_LEN    12

typedef struct { EVP_PKEY *ed; EVP_PKEY *mldsa; } sq_sigkey;   /* private or public-only */
typedef struct { EVP_PKEY *x25519; EVP_PKEY *mlkem; } sq_kemkey;

typedef struct {
    int ed_ok;      /* Ed25519 half verified */
    int pq_ok;      /* ML-DSA-65 half verified */
} sq_verify_result;

/* --- keys (sq_keys.c) --- */
int  sq_sigkey_generate(sq_sigkey *k);
int  sq_sigkey_save(const sq_sigkey *k, const char *priv_path /*may be NULL*/, const char *pub_path);
int  sq_sigkey_load(sq_sigkey *k, const char *path, int want_private);
void sq_sigkey_free(sq_sigkey *k);
int  sq_kemkey_generate(sq_kemkey *k);
int  sq_kemkey_save(const sq_kemkey *k, const char *priv_path, const char *pub_path);
int  sq_kemkey_load(sq_kemkey *k, const char *path, int want_private);
void sq_kemkey_free(sq_kemkey *k);
/* load just the classical half of a private key file (what a Q-day attacker "recovers") */
EVP_PKEY *sq_load_classical_only(const char *priv_path, int type /* EVP_PKEY_ED25519 / EVP_PKEY_X25519 */);
/* PEM of the public halves (for transport/inventory); malloc'd */
char *sq_sigkey_pub_pem(const sq_sigkey *k);
int   sq_sigkey_from_pub_pem(sq_sigkey *k, const char *pem, size_t len);
char *sq_kemkey_pub_pem(const sq_kemkey *k);
int   sq_kemkey_from_pub_pem(sq_kemkey *k, const char *pem, size_t len);
/* short fingerprint: first 8 bytes of SHA-256 over public PEM, hex */
void  sq_fingerprint(const char *pub_pem, char out[17]);

/* --- signatures (sq_crypto.c) --- */
int sq_hybrid_sign(const sq_sigkey *k, const uint8_t *msg, size_t len, uint8_t *sig, size_t *siglen);
/* Q-day forgery: only the Ed25519 private key is known; ML-DSA half is garbage. */
int sq_forge_sign_ed_only(EVP_PKEY *ed_priv, const uint8_t *msg, size_t len, uint8_t *sig, size_t *siglen);
/* returns 1 only if both halves verify; r (optional) gets per-half results */
int sq_hybrid_verify(const sq_sigkey *pub, const uint8_t *msg, size_t len,
                     const uint8_t *sig, size_t siglen, sq_verify_result *r);
/* what a legacy (classical-only) verifier would do */
int sq_legacy_verify(EVP_PKEY *ed_pub, const uint8_t *msg, size_t len, const uint8_t *sig, size_t siglen);

/* --- KEM --- */
int sq_hybrid_encaps(const sq_kemkey *peer, int legacy, uint8_t *ct, size_t *ctlen, uint8_t key[32]);
int sq_hybrid_decaps(const sq_kemkey *priv, const uint8_t *ct, size_t ctlen, uint8_t key[32]);
/* Q-day: decapsulate knowing only the X25519 private key. Returns 0 on success
 * (legacy ciphertext), -2 if the ciphertext is hybrid and the ML-KEM half is
 * unrecoverable, -1 on other errors. */
int sq_qday_decaps(EVP_PKEY *x25519_priv, const uint8_t *ct, size_t ctlen, uint8_t key[32]);

/* --- primitives --- */
int sq_sha256(const void *d, size_t n, uint8_t out[32]);
int sq_sha256_file(const char *path, uint8_t out[32]);
int sq_hkdf_sha256(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen,
                   const char *info, uint8_t *out, size_t outlen);
int sq_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                 const uint8_t *pt, size_t ptlen, uint8_t *out /* ptlen+16 */);
int sq_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                 const uint8_t *ct, size_t ctlen /* incl tag */, uint8_t *out);
/* key from an operator's passphrase: PBKDF2-HMAC-SHA-512, 600 000 iterations */
int sq_passphrase_key(const char *pass, const uint8_t *salt, size_t saltlen, uint8_t *out, size_t outlen);
int sq_random(void *buf, size_t n);
const char *sq_crypto_version(void);
#endif
