/* sq-dashtool - what the dashboard's TLS and password need, made on the vehicle (no key leaves it).
 *
 *   sq-dashtool hash <user>                              password on stdin -> the line for dash.auth
 *   sq-dashtool cert <common-name> <days> <cert> <key> [subjectAltName]    self-signed ECDSA P-256 certificate
 */
#include "dash_auth.h"
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int cmd_hash(const char *user) {
    char pw[DASH_PASS_MAX + 2]; if (!fgets(pw, sizeof pw, stdin)) { fprintf(stderr, "no password on stdin\n"); return 1; }
    pw[strcspn(pw, "\r\n")] = 0;
    char line[256]; if (dash_auth_make(user, pw, line, sizeof line)) { fprintf(stderr, "refused: user 1 to %d visible characters without ':', password 1 to %d characters\n", DASH_USER_MAX - 1, DASH_PASS_MAX - 1); return 1; }
    puts(line); return 0;
}

static int cmd_cert(const char *cn, int days, const char *certf, const char *keyf, const char *san) {
    EVP_PKEY *pk = EVP_EC_gen("P-256"); X509 *x = X509_new(); if (!pk || !x) return 1;
    unsigned char sn[8]; RAND_bytes(sn, sizeof sn); sn[0] &= 0x7f; BIGNUM *bn = BN_bin2bn(sn, sizeof sn, NULL); BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)); BN_free(bn);
    X509_set_version(x, 2); X509_gmtime_adj(X509_getm_notBefore(x), -60); X509_gmtime_adj(X509_getm_notAfter(x), 60L * 60 * 24 * days);
    X509_set_pubkey(x, pk);
    X509_NAME *n = X509_get_subject_name(x); X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0); X509_set_issuer_name(x, n);
    X509V3_CTX ctx; X509V3_set_ctx_nodb(&ctx); X509V3_set_ctx(&ctx, x, x, NULL, NULL, 0);
    char sanbuf[256]; snprintf(sanbuf, sizeof sanbuf, "%s", san && *san ? san : "DNS:localhost");
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &ctx, NID_subject_alt_name, sanbuf); if (e) { X509_add_ext(x, e, -1); X509_EXTENSION_free(e); }
    e = X509V3_EXT_conf_nid(NULL, &ctx, NID_basic_constraints, "critical,CA:FALSE"); if (e) { X509_add_ext(x, e, -1); X509_EXTENSION_free(e); }
    if (!X509_sign(x, pk, EVP_sha256())) { fprintf(stderr, "cannot sign the certificate\n"); return 1; }
    int fd = open(keyf, O_WRONLY | O_CREAT | O_TRUNC, 0600); FILE *kf = fd >= 0 ? fdopen(fd, "w") : NULL;
    if (!kf || !PEM_write_PrivateKey(kf, pk, NULL, NULL, 0, NULL, NULL)) { fprintf(stderr, "cannot write %s\n", keyf); return 1; }
    fclose(kf);
    FILE *cf = fopen(certf, "w"); if (!cf || !PEM_write_X509(cf, x)) { fprintf(stderr, "cannot write %s\n", certf); return 1; }
    fclose(cf); X509_free(x); EVP_PKEY_free(pk);
    printf("certificate %s (valid %d days, %s) and key %s (mode 600)\n", certf, days, sanbuf, keyf); return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "hash")) return cmd_hash(argv[2]);
    if (argc >= 6 && !strcmp(argv[1], "cert")) return cmd_cert(argv[2], atoi(argv[3]), argv[4], argv[5], argc > 6 ? argv[6] : NULL);
    fprintf(stderr, "usage: sq-dashtool hash <user>  (password on stdin)\n       sq-dashtool cert <common-name> <days> <cert.pem> <key.pem> [subjectAltName]\n");
    return 2;
}
