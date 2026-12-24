#include "dash_auth.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void hex(const unsigned char *b, size_t n, char *out) { for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]); }
static int unhex(const char *s, unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1 || !s[2 * i + 1]) return -1;
        b[i] = (unsigned char)v;
    }
    return 0;
}
static int derive(const char *pass, const unsigned char *salt, unsigned iter, unsigned char *out) {
    return PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), salt, 16, (int)iter, EVP_sha256(), 32, out) == 1 ? 0 : -1;
}
static int user_ok(const char *u) { size_t n = strlen(u); if (!n || n >= DASH_USER_MAX) return 0; for (; *u; u++) if (*u == ':' || *u < 33 || *u > 126) return 0; return 1; }

int dash_auth_make(const char *user, const char *pass, char *line, size_t n) {
    if (!user_ok(user) || !pass[0] || strlen(pass) >= DASH_PASS_MAX) return -1;
    unsigned char salt[16], h[32]; if (RAND_bytes(salt, sizeof salt) != 1 || derive(pass, salt, DASH_ITER, h)) return -1;
    char sh[33], hh[65]; hex(salt, 16, sh); hex(h, 32, hh);
    return snprintf(line, n, "%s:pbkdf2-sha256$%u$%s$%s", user, DASH_ITER, sh, hh) < (int)n ? 0 : -1;
}

int dash_auth_parse(const char *line, dash_cred *c) {
    char l[256]; snprintf(l, sizeof l, "%s", line);
    for (char *e = l + strlen(l); e > l && (e[-1] == '\n' || e[-1] == '\r' || e[-1] == ' '); *--e = 0) {}
    char *colon = strchr(l, ':'); if (!colon) return -1; *colon = 0;
    if (!user_ok(l)) return -1;
    memcpy(c->user, l, strlen(l) + 1);                 /* user_ok: shorter than DASH_USER_MAX */
    char *f = colon + 1; if (strncmp(f, "pbkdf2-sha256$", 14)) return -1; f += 14;
    char *d1 = strchr(f, '$'); if (!d1) return -1; *d1 = 0; c->iter = (unsigned)strtoul(f, NULL, 10);
    if (c->iter < 10000 || c->iter > 5000000) return -1;
    char *s = d1 + 1; char *d2 = strchr(s, '$'); if (!d2 || d2 - s != 32 || strlen(d2 + 1) != 64) return -1; *d2 = 0;
    if (unhex(s, c->salt, 16) || unhex(d2 + 1, c->hash, 32)) return -1;
    return 0;
}

int dash_auth_check(const dash_cred *c, const char *user, const char *pass) {
    unsigned char h[32];
    int same_user = strlen(user) == strlen(c->user) && CRYPTO_memcmp(user, c->user, strlen(c->user)) == 0;
    if (derive(pass, c->salt, c->iter, h)) return 0;          /* the work is done whether or not the user is right */
    return same_user && CRYPTO_memcmp(h, c->hash, 32) == 0;
}

static int b64val(int ch) {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}
int dash_auth_basic(const char *hv, char *user, size_t ulen, char *pass, size_t plen) {
    if (strncasecmp(hv, "Basic ", 6)) return -1;
    const char *p = hv + 6; while (*p == ' ') p++;
    char dec[DASH_USER_MAX + DASH_PASS_MAX + 4]; size_t n = 0; unsigned acc = 0; int bits = 0;
    for (; *p && *p != '=' && *p != '\r' && *p != '\n' && *p != ' '; p++) {
        int v = b64val((unsigned char)*p); if (v < 0 || n + 2 >= sizeof dec) return -1;
        acc = (acc << 6) | (unsigned)v; bits += 6;
        if (bits >= 8) { bits -= 8; dec[n++] = (char)((acc >> bits) & 0xff); }
    }
    dec[n] = 0; char *colon = strchr(dec, ':'); if (!colon || memchr(dec, 0, n)) return -1;           /* no colon, or a NUL byte inside */
    *colon = 0; if (strlen(dec) >= ulen || strlen(colon + 1) >= plen) return -1;
    snprintf(user, ulen, "%s", dec); snprintf(pass, plen, "%s", colon + 1);
    OPENSSL_cleanse(dec, sizeof dec); return 0;
}

int dash_auth_token(char *hexout, size_t n) {
    unsigned char b[16]; if (n < 33 || RAND_bytes(b, sizeof b) != 1) return -1; hex(b, 16, hexout); return 0;
}
