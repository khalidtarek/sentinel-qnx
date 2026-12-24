#include "sq_crypto.h"
#include <openssl/pem.h>
#include <openssl/err.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>

static EVP_PKEY *gen(const char *alg) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!c) return NULL;
    if (EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &k) <= 0) k = NULL;
    EVP_PKEY_CTX_free(c);
    return k;
}

int sq_sigkey_generate(sq_sigkey *k) {
    k->ed = gen("ED25519"); k->mldsa = gen("ML-DSA-65");
    return (k->ed && k->mldsa) ? 0 : -1;
}
int sq_kemkey_generate(sq_kemkey *k) {
    k->x25519 = gen("X25519"); k->mlkem = gen("ML-KEM-768");
    return (k->x25519 && k->mlkem) ? 0 : -1;
}

static int write_pair(EVP_PKEY *a, EVP_PKEY *b, const char *path, int priv) {
    BIO *bio = BIO_new_file(path, "w"); if (!bio) return -1;
    int ok = priv ? (PEM_write_bio_PrivateKey(bio, a, NULL, NULL, 0, NULL, NULL) &&
                     PEM_write_bio_PrivateKey(bio, b, NULL, NULL, 0, NULL, NULL))
                  : (PEM_write_bio_PUBKEY(bio, a) && PEM_write_bio_PUBKEY(bio, b));
    BIO_free(bio);
    if (priv) chmod(path, 0600);
    return ok ? 0 : -1;
}
static int read_pair(BIO *bio, EVP_PKEY **a, EVP_PKEY **b, int priv) {
    if (priv) { *a = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL); *b = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL); }
    else      { *a = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);     *b = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL); }
    return (*a && *b) ? 0 : -1;
}
/* files may hold the two keys in either order; normalise */
static void order(EVP_PKEY **classical, EVP_PKEY **pq, const char *cname) {
    if (*classical && !EVP_PKEY_is_a(*classical, cname)) { EVP_PKEY *t = *classical; *classical = *pq; *pq = t; }
}

int sq_sigkey_save(const sq_sigkey *k, const char *priv, const char *pub) {
    if (priv && write_pair(k->ed, k->mldsa, priv, 1)) return -1;
    if (pub && write_pair(k->ed, k->mldsa, pub, 0)) return -1;
    return 0;
}
int sq_kemkey_save(const sq_kemkey *k, const char *priv, const char *pub) {
    if (priv && write_pair(k->x25519, k->mlkem, priv, 1)) return -1;
    if (pub && write_pair(k->x25519, k->mlkem, pub, 0)) return -1;
    return 0;
}
int sq_sigkey_load(sq_sigkey *k, const char *path, int want_private) {
    memset(k, 0, sizeof *k);
    BIO *bio = BIO_new_file(path, "r"); if (!bio) return -1;
    int rc = read_pair(bio, &k->ed, &k->mldsa, want_private); BIO_free(bio);
    order(&k->ed, &k->mldsa, "ED25519");
    if (rc || !EVP_PKEY_is_a(k->ed, "ED25519") || !EVP_PKEY_is_a(k->mldsa, "ML-DSA-65")) { sq_sigkey_free(k); return -1; }
    return 0;
}
int sq_kemkey_load(sq_kemkey *k, const char *path, int want_private) {
    memset(k, 0, sizeof *k);
    BIO *bio = BIO_new_file(path, "r"); if (!bio) return -1;
    int rc = read_pair(bio, &k->x25519, &k->mlkem, want_private); BIO_free(bio);
    order(&k->x25519, &k->mlkem, "X25519");
    if (rc || !EVP_PKEY_is_a(k->x25519, "X25519") || !EVP_PKEY_is_a(k->mlkem, "ML-KEM-768")) { sq_kemkey_free(k); return -1; }
    return 0;
}
void sq_sigkey_free(sq_sigkey *k) { EVP_PKEY_free(k->ed); EVP_PKEY_free(k->mldsa); k->ed = k->mldsa = NULL; }
void sq_kemkey_free(sq_kemkey *k) { EVP_PKEY_free(k->x25519); EVP_PKEY_free(k->mlkem); k->x25519 = k->mlkem = NULL; }

EVP_PKEY *sq_load_classical_only(const char *path, int type) {
    BIO *bio = BIO_new_file(path, "r"); if (!bio) return NULL;
    EVP_PKEY *found = NULL, *k;
    while (!found && (k = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL)) != NULL) {
        if (EVP_PKEY_get_id(k) == type) found = k; else EVP_PKEY_free(k);
    }
    BIO_free(bio); ERR_clear_error();
    return found;
}

static char *pub_pem(EVP_PKEY *a, EVP_PKEY *b) {
    BIO *m = BIO_new(BIO_s_mem());
    if (!PEM_write_bio_PUBKEY(m, a) || !PEM_write_bio_PUBKEY(m, b)) { BIO_free(m); return NULL; }
    char *p; long n = BIO_get_mem_data(m, &p);
    char *out = malloc((size_t)n + 1); memcpy(out, p, (size_t)n); out[n] = 0; BIO_free(m); return out;
}
char *sq_sigkey_pub_pem(const sq_sigkey *k) { return pub_pem(k->ed, k->mldsa); }
char *sq_kemkey_pub_pem(const sq_kemkey *k) { return pub_pem(k->x25519, k->mlkem); }
int sq_sigkey_from_pub_pem(sq_sigkey *k, const char *pem, size_t len) {
    memset(k, 0, sizeof *k); BIO *m = BIO_new_mem_buf(pem, (int)len);
    int rc = read_pair(m, &k->ed, &k->mldsa, 0); BIO_free(m); order(&k->ed, &k->mldsa, "ED25519");
    if (rc) sq_sigkey_free(k);
    return rc;
}
int sq_kemkey_from_pub_pem(sq_kemkey *k, const char *pem, size_t len) {
    memset(k, 0, sizeof *k); BIO *m = BIO_new_mem_buf(pem, (int)len);
    int rc = read_pair(m, &k->x25519, &k->mlkem, 0); BIO_free(m); order(&k->x25519, &k->mlkem, "X25519");
    if (rc) sq_kemkey_free(k);
    return rc;
}
void sq_fingerprint(const char *pem, char out[17]) {
    uint8_t h[32]; sq_sha256(pem, strlen(pem), h);
    static const char x[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) { out[2*i] = x[h[i] >> 4]; out[2*i+1] = x[h[i] & 15]; }
    out[16] = 0;
}
