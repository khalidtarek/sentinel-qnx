/* dashd routing core (DASH-2, DASH-3). Mirrors original/tests/http/test_dash_http.py. */
#include "dash_core.h"
#include "cJSON.h"
#include "sq_test.h"
#include <stdlib.h>
#include <string.h>

static dash_route_t R(const char *m, const char *t) { dash_route_t r; dash_route(m, t, &r); return r; }

int main(void) {
    dash_route_t r;
    r = R("GET", "/");                      CHECK(r.kind == DASH_STATIC && !strcmp(r.name, "index.html"));
    r = R("GET", "/app.js");                CHECK(r.kind == DASH_STATIC && !strcmp(r.name, "app.js"));
    r = R("HEAD", "/style.css");            CHECK(r.kind == DASH_STATIC);
    r = R("GET", "/api/sentinel");          CHECK(r.kind == DASH_SNAPSHOT && !strcmp(r.name, "sentinel"));
    r = R("GET", "/api/events/containment"); CHECK(r.kind == DASH_EVENTS && r.n == DASH_N_DEFAULT);
    r = R("GET", "/api/events/diag?n=3");   CHECK(r.kind == DASH_EVENTS && r.n == 3 && !strcmp(r.name, "diag"));
    r = R("GET", "/api/events/diag?n=99999999"); CHECK(r.kind == DASH_EVENTS && r.n == DASH_N_MAX);
    r = R("GET", "/api/events/diag?n=0");   CHECK(r.n == 1);
    r = R("GET", "/api/events/diag?n=abc"); CHECK(r.kind == DASH_ERROR && r.status == 400);
    /* read-only and traversal */
    r = R("POST", "/api/sentinel");         CHECK(r.kind == DASH_ERROR && r.status == 405);
    r = R("DELETE", "/");                   CHECK(r.status == 405);
    const char *bad[] = { "/../etc/passwd", "/api/../../etc/passwd", "/api/Sentinel", "/api/sentinel.json",
                          "/api/events/../x", "/%2e%2e/etc/passwd", "/api/a-b", "/secret.key", "/app.js/../x",
                          "/api/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "/.html", "/api/", "/api/events/", NULL };
    for (int i = 0; bad[i]; i++) { r = R("GET", bad[i]); CHECK(r.kind == DASH_ERROR && (r.status == 404 || r.status == 400)); }
    r = R("GET", "nope");                   CHECK(r.status == 400);
    CHECK(!strcmp(dash_content_type("a.js"), "text/javascript; charset=utf-8"));

    /* tail: skips junk and partial lines, keeps order, honours n */
    const char *buf = "artial\n{\"a\":1}\nnot json\n{\"a\":2}\r\n{\"a\":3}\n";
    char *s = dash_tail_json(buf, strlen(buf), 2); CHECK(s && !strcmp(s, "[{\"a\":2},{\"a\":3}]")); free(s);
    s = dash_tail_json(buf, strlen(buf), 50);      CHECK(s && !strcmp(s, "[{\"a\":1},{\"a\":2},{\"a\":3}]")); free(s);
    s = dash_tail_json("", 0, 5);                  CHECK(s && !strcmp(s, "[]")); free(s);
    TEST_END();
}
