/* gatectl - admin side of the action gateway.
 *   gatectl list | approve <id> | reject <id>
 *   gatectl request '<json>'     (send a request as the advisor would; for tests) */
#include "sq_common.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
static int call(const char *sock, const char *msg) {
    char path[300]; sq_run_path(sock, path, sizeof path);
    int s = socket(AF_UNIX, SOCK_STREAM, 0); struct sockaddr_un a = { .sun_family = AF_UNIX };
    if (s < 0) { perror("socket"); return 1; }
    if (snprintf(a.sun_path, sizeof a.sun_path, "%s", path) >= (int)sizeof a.sun_path) { fprintf(stderr, "%s: path too long\n", path); close(s); return 1; }
    if (connect(s, (struct sockaddr *)&a, sizeof a)) { perror(path); return 1; }
    if (write(s, msg, strlen(msg)) < 0) return 1;
    char buf[4096]; ssize_t n = read(s, buf, sizeof buf - 1); close(s);
    if (n <= 0) return 1;
    buf[n] = 0; fputs(buf, stdout); return strstr(buf, "\"ok\":false") ? 1 : 0;
}
int main(int argc, char **argv) {
    char m[4096];
    if (argc == 2 && !strcmp(argv[1], "list")) return call("gate/gate-admin.sock", "{\"cmd\":\"list\"}");
    if (argc == 2 && (!strcmp(argv[1], "freeze") || !strcmp(argv[1], "unfreeze") || !strcmp(argv[1], "enable-tier1") || !strcmp(argv[1], "dry-run") || !strcmp(argv[1], "audit"))) {
        snprintf(m, sizeof m, "{\"cmd\":\"%s\"}", argv[1]); return call("gate/gate-admin.sock", m);
    }
    if (argc == 3 && (!strcmp(argv[1], "approve") || !strcmp(argv[1], "reject"))) {
        snprintf(m, sizeof m, "{\"cmd\":\"%s\",\"id\":%d}", argv[1], atoi(argv[2])); return call("gate/gate-admin.sock", m);
    }
    if (argc == 3 && !strcmp(argv[1], "request")) return call("gate/gate.sock", argv[2]);
    fprintf(stderr, "usage: gatectl list | approve <id> | reject <id> | freeze | unfreeze | enable-tier1 | dry-run | audit | request '<json>'\n"); return 2;
}
