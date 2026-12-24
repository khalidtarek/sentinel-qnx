/* Dashboard password check: a salted PBKDF2-HMAC-SHA256 hash in a file, HTTP Basic credentials, and the random tokens of a
 * login session. Pure apart from OpenSSL's hash and random generator (host-testable). */
#ifndef DASH_AUTH_H
#define DASH_AUTH_H
#include <stddef.h>

#define DASH_USER_MAX 32
#define DASH_PASS_MAX 128
#define DASH_ITER 200000

typedef struct { char user[DASH_USER_MAX]; unsigned iter; unsigned char salt[16]; unsigned char hash[32]; } dash_cred;

/* the file line: "user:pbkdf2-sha256$iterations$salt-hex$hash-hex". 0 = made. */
int  dash_auth_make(const char *user, const char *pass, char *line, size_t n);
int  dash_auth_parse(const char *line, dash_cred *c);                          /* 0 = parsed */
int  dash_auth_check(const dash_cred *c, const char *user, const char *pass);  /* 1 = user and password are right */
/* "Basic <base64>" of an Authorization header -> user and password. 0 = parsed */
int  dash_auth_basic(const char *header_value, char *user, size_t ulen, char *pass, size_t plen);
int  dash_auth_token(char *hex, size_t n);                                     /* 32 random hex characters (n >= 33) */
#endif
