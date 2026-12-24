/* dashboard password and session tokens */
#include "dash_auth.h"
#include "sq_test.h"
#include <string.h>

int main(void) {
    char line[256]; dash_cred c;
    CHECK(dash_auth_make("operator", "correct horse", line, sizeof line) == 0);
    CHECK(dash_auth_parse(line, &c) == 0 && c.iter == DASH_ITER && !strcmp(c.user, "operator"));
    CHECK(dash_auth_check(&c, "operator", "correct horse") == 1);
    CHECK(dash_auth_check(&c, "operator", "correct horsf") == 0);
    CHECK(dash_auth_check(&c, "operator", "") == 0);
    CHECK(dash_auth_check(&c, "admin", "correct horse") == 0);
    CHECK(dash_auth_check(&c, "operatorx", "correct horse") == 0);
    char line2[256]; CHECK(dash_auth_make("operator", "correct horse", line2, sizeof line2) == 0 && strcmp(line, line2) != 0);   /* new salt each time */
    /* bad inputs and files */
    CHECK(dash_auth_make("", "x", line2, sizeof line2) != 0 && dash_auth_make("a:b", "x", line2, sizeof line2) != 0 && dash_auth_make("a", "", line2, sizeof line2) != 0);
    CHECK(dash_auth_parse("operator:plain-text-password", &c) != 0);
    CHECK(dash_auth_parse("operator:pbkdf2-sha256$5$00$00", &c) != 0);
    CHECK(dash_auth_parse("nocolon", &c) != 0 && dash_auth_parse("", &c) != 0);
    char cut[256]; snprintf(cut, sizeof cut, "%.*s", (int)strlen(line) - 2, line); CHECK(dash_auth_parse(cut, &c) != 0);
    /* Basic header: "operator:correct horse" */
    char u[DASH_USER_MAX], p[DASH_PASS_MAX];
    CHECK(dash_auth_basic("Basic b3BlcmF0b3I6Y29ycmVjdCBob3JzZQ==", u, sizeof u, p, sizeof p) == 0 && !strcmp(u, "operator") && !strcmp(p, "correct horse"));
    CHECK(dash_auth_basic("basic b3BlcmF0b3I6Y29ycmVjdCBob3JzZQ==", u, sizeof u, p, sizeof p) == 0);
    CHECK(dash_auth_basic("Bearer abc", u, sizeof u, p, sizeof p) != 0);
    CHECK(dash_auth_basic("Basic !!!!", u, sizeof u, p, sizeof p) != 0);
    CHECK(dash_auth_basic("Basic bm9jb2xvbg==", u, sizeof u, p, sizeof p) != 0);        /* "nocolon" */
    CHECK(dash_auth_basic("Basic ", u, sizeof u, p, sizeof p) != 0);
    /* tokens */
    char t1[40], t2[40]; CHECK(dash_auth_token(t1, sizeof t1) == 0 && dash_auth_token(t2, sizeof t2) == 0 && strlen(t1) == 32 && strcmp(t1, t2) != 0);
    CHECK(dash_auth_token(t1, 10) != 0);
    TEST_END();
}
