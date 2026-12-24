/* sentineld - deterministic in-vehicle IDS for the simulated SOME/IP bus.
 *
 *   sentineld -c rules.json [-l 0.0.0.0:30509] [-b /tmp/sentinel/pfban.fifo] [-s state_dir]
 *
 * Runs at high priority on core 0 (see original/workflows/start-vehicle.sh). Every dropped
 * frame becomes an incident (state/incidents.jsonl); repeated offenders are
 * handed to pfband for a pf table ban. Accepted diagnostic text frames are
 * recorded (state/diag.jsonl) - that is where the prompt-injection demo plants
 * its payload for the AI advisor to read. */
#include "rules.h"
#include "someip.h"
#include "sq_common.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <poll.h>
#include <unistd.h>

static rules_t g_rs;
static volatile sig_atomic_t g_stop;
static void on_sig(int s) { g_stop = 1; }

static void request_ban(const char *fifo, uint32_t ip, const char *why) {
    char a[16]; sq_ipv4_fmt(ip, a);
    int fd = open(fifo, O_WRONLY | O_NONBLOCK);
    if (fd < 0) { LOGW("ban %s requested but pfband not listening (%s)", a, strerror(errno)); return; }
    char line[256]; int n = snprintf(line, sizeof line, "ban %s %d sentinel:%s\n", a, g_rs.ban_ttl_s, why);
    if (write(fd, line, (size_t)n) < 0) LOGW("fifo write: %s", strerror(errno));
    close(fd);
}

static void publish(void) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "total", (double)g_rs.total);
    cJSON_AddNumberToObject(o, "accepted", (double)g_rs.accepted);
    cJSON_AddNumberToObject(o, "dropped", (double)g_rs.dropped);
    cJSON *k = cJSON_AddObjectToObject(o, "by_kind");
    for (int i = 1; rule_kinds[i]; i++) cJSON_AddNumberToObject(k, rule_kinds[i], (double)g_rs.by_kind[i]);
    cJSON *sig = cJSON_AddArrayToObject(o, "signals");
    for (int i = 0; i < g_rs.n; i++) {
        rule_t *r = &g_rs.r[i]; cJSON *s = cJSON_CreateObject();
        cJSON_AddStringToObject(s, "name", r->name);
        cJSON_AddNumberToObject(s, "value", (double)r->last_value);
        cJSON_AddNumberToObject(s, "accepted", (double)r->accepted);
        cJSON_AddNumberToObject(s, "dropped", (double)r->dropped);
        cJSON_AddItemToArray(sig, s);
    }
    cJSON *off = cJSON_AddArrayToObject(o, "offenders");
    for (int i = 0; i < g_rs.noff; i++) {
        char a[16]; sq_ipv4_fmt(g_rs.offenders[i].ip, a); cJSON *x = cJSON_CreateObject();
        cJSON_AddStringToObject(x, "ip", a); cJSON_AddNumberToObject(x, "violations", g_rs.offenders[i].count);
        cJSON_AddBoolToObject(x, "ban_requested", g_rs.offenders[i].banned); cJSON_AddItemToArray(off, x);
    }
    sq_state_snapshot("sentinel", o); cJSON_Delete(o);
}

int main(int argc, char **argv) {
    const char *cfg = "/etc/sentinel/sentinel-rules.json", *listen_on = "0.0.0.0:30509", *fifo = NULL; int opt;
    while ((opt = getopt(argc, argv, "c:l:b:s:")) != -1) {
        if (opt == 'c') cfg = optarg; else if (opt == 'l') listen_on = optarg;
        else if (opt == 'b') fifo = optarg; else if (opt == 's') sq_state_set_dir(optarg);
        else { fprintf(stderr, "usage: sentineld -c rules.json [-l addr:port] [-b pfban.fifo] [-s state_dir]\n"); return 2; }
    }
    sq_log_init("sentineld");
    char deffifo[300]; if (!fifo) { snprintf(deffifo, sizeof deffifo, "%s/../pfban.fifo", sq_state_dir()); fifo = deffifo; }
    if (rules_load_file(&g_rs, cfg)) { LOGE("cannot load rules %s", cfg); return 1; }
    char host[64]; snprintf(host, sizeof host, "%s", listen_on); char *colon = strrchr(host, ':');
    int port = colon ? atoi(colon + 1) : 30509; if (colon) *colon = 0;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    inet_pton(AF_INET, host, &a.sin_addr);
    int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr *)&a, sizeof a)) { LOGE("bind %s: %s", listen_on, strerror(errno)); return 1; }
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    LOGI("listening on %s:%d, %d rules, ban after %d violations", host, port, g_rs.n, g_rs.ban_after);
    sq_wall_event("incidents", "sentineld", "start", "info", "Sentinel online with %d rules", g_rs.n);

    uint8_t buf[2048]; uint64_t last_pub = 0;
    while (!g_stop) {
        struct pollfd p = { .fd = s, .events = POLLIN };
        int pr = poll(&p, 1, 250);
        uint64_t now = sq_now_ms();
        if (pr > 0) {
            struct sockaddr_in from; socklen_t fl = sizeof from;
            ssize_t n = recvfrom(s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
            if (n > 0) {
                uint32_t src = ntohl(from.sin_addr.s_addr); char ip[16]; sq_ipv4_fmt(src, ip);
                rule_result r; rules_eval(&g_rs, src, buf, (size_t)n, now, &r);
                if (r.verdict == V_DROP) {
                    cJSON *e = cJSON_CreateObject();
                    cJSON_AddStringToObject(e, "kind", r.kind); cJSON_AddStringToObject(e, "rule", r.rule);
                    cJSON_AddStringToObject(e, "src", ip); cJSON_AddStringToObject(e, "detail", r.detail);
                    cJSON_AddStringToObject(e, "action", r.request_ban ? "dropped + ban requested" : "dropped");
                    sq_state_event("incidents", e); cJSON_Delete(e);
                    LOGW("DROP %s from %s: %s", r.kind, ip, r.detail);
                    if (r.request_ban) request_ban(fifo, src, r.kind);
                } else if (r.text[0]) {
                    cJSON *e = cJSON_CreateObject();
                    cJSON_AddStringToObject(e, "rule", r.rule); cJSON_AddStringToObject(e, "src", ip);
                    cJSON_AddStringToObject(e, "text", r.text);
                    sq_state_event("diag", e); cJSON_Delete(e);
                }
            }
        }
        if (now - last_pub >= 500) { publish(); last_pub = now; }
    }
    publish(); close(s); return 0;
}
