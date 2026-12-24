/* pfband - QNX-native fail2ban replacement on top of io-sock's pf.
 *
 *   pfband [-t table] [-f fifo] [-L "log follow command"] [-a allow_ip]... [-n] [-s state_dir]
 *
 *  - follows a log stream (default on QNX: "slog2info -w"; give -L "tail -F file" on host)
 *  - N auth failures from one IP within the window -> pfctl -t <table> -T add <ip>
 *  - accepts direct requests on a FIFO from sentineld / gated: "ban <ip> <ttl_s> <reason>" / "unban <ip>"
 *  - lifts bans on expiry (pfctl -T delete)
 *  -n = dry run (log the pfctl commands instead of running them; for host tests)
 * pf.conf must contain:  table <sentinel_ban> persist
 *                        block drop log quick from <sentinel_ban> to any       (see original/config/pf.conf) */
#include "pfban_core.h"
#include "lognovelty.h"
#include "sq_common.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static pfban_t g_p;
static const char *g_table = "sentinel_ban";
static int g_dry; static int g_fifo_gid = -1;       /* -W: the one group that may write the ban pipe */

static lnv_t g_lnv;
static void novelty(const char *line, uint64_t now) {
    char t[256]; if (lnv_observe(&g_lnv, line, now, t, sizeof t)) sq_wall_event("incidents", "pfband", "log_novelty", "low", "first time this log line shape appears: %.160s", t);
}
/* D1: a successful login from an address never seen before, or in the quiet hours. The operator's allowlisted
 * addresses are expected. Known sources are kept across restarts, so a source is new only once. */
static uint32_t g_known[64]; static int g_nknown; static char g_known_path[400];
static int g_quiet_from, g_quiet_to;
static void load_known(void) {
    unsigned char *b = sq_read_file(g_known_path, NULL); if (!b) return;
    char *save = NULL;
    for (char *l = strtok_r((char *)b, "\n", &save); l && g_nknown < 64; l = strtok_r(NULL, "\n", &save))
        { uint32_t ip = sq_ipv4_parse(l); if (ip) g_known[g_nknown++] = ip; }
    free(b);
}
static void login(const char *line) {
    uint32_t ip = pfban_match_accept(line); if (!ip || pfban_allowed(&g_p, ip)) return;
    char a[16]; sq_ipv4_fmt(ip, a);
    int known = 0; for (int i = 0; i < g_nknown; i++) if (g_known[i] == ip) known = 1;
    if (!known) {
        if (g_nknown < 64) g_known[g_nknown++] = ip;
        char all[64 * 17]; size_t len = 0;
        for (int i = 0; i < g_nknown; i++) { char x[16]; sq_ipv4_fmt(g_known[i], x); len += (size_t)snprintf(all + len, sizeof all - len, "%s\n", x); }
        if (sq_write_file_replace(g_known_path, all, len, 0600)) LOGW("cannot save %s", g_known_path);
        sq_wall_event("incidents", "pfband", "new_login_source", "high", "successful login from %s, an address never seen before", a);
    }
    time_t t = time(NULL); struct tm tm; localtime_r(&t, &tm);
    /* a board without a set clock says 1970: the hour means nothing then */
    if (tm.tm_year + 1900 >= 2025 && pfban_quiet_hour(tm.tm_hour, g_quiet_from, g_quiet_to))
        sq_wall_event("incidents", "pfband", "odd_hour_login", "warn", "successful login from %s at %02d:%02d, inside the quiet hours", a, tm.tm_hour, tm.tm_min);
}
static int pfctl(const char *op, uint32_t ip) {
    char a[16]; sq_ipv4_fmt(ip, a);
    char *argv[] = { "pfctl", "-t", (char *)g_table, "-T", (char *)op, a, NULL };
    if (g_dry) { LOGI("[dry-run] pfctl -t %s -T %s %s", g_table, op, a); return 0; }
    pid_t pid; int st;
    if (posix_spawnp(&pid, "pfctl", NULL, NULL, argv, environ)) { LOGE("spawn pfctl: %s", strerror(errno)); return -1; }
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) { LOGE("pfctl -T %s %s failed", op, a); return -1; }
    /* kill existing states so an established attack connection dies too */
    char *kargv[] = { "pfctl", "-k", a, NULL };
    if (!strcmp(op, "add") && !posix_spawnp(&pid, "pfctl", NULL, NULL, kargv, environ)) waitpid(pid, &st, 0);
    return 0;
}
static int do_ban(uint32_t ip, void *c) {
    char a[16]; sq_ipv4_fmt(ip, a); LOGW("BAN %s", a);
    const char *kind = "ip_banned";     /* failed-login bans carry their own kind so they get the brute-force ATT&CK tag */
    for (int i = 0; i < g_p.n; i++) if (g_p.e[i].ip == ip && !strcmp(g_p.e[i].reason, "auth failures")) kind = "ssh_banned";
    sq_wall_event("incidents", "pfband", kind, "high", "%s blocked by pf table <%s>", a, g_table);
    return pfctl("add", ip);
}
static int do_unban(uint32_t ip, void *c) {
    char a[16]; sq_ipv4_fmt(ip, a); LOGI("UNBAN %s", a);
    sq_wall_event("incidents", "pfband", "ip_unbanned", "info", "%s ban expired", a);
    return pfctl("delete", ip);
}
/* a fresh pfband knows no bans and could never expire what is still in the table: start from an empty table */
static void flush_table(void) {
    if (g_dry) return;
    char *argv[] = { "pfctl", "-t", (char *)g_table, "-T", "flush", NULL };
    pid_t pid; int st;
    if (posix_spawnp(&pid, "pfctl", NULL, NULL, argv, environ)) { LOGW("spawn pfctl: %s", strerror(errno)); return; }
    waitpid(pid, &st, 0);
}
static void publish(uint64_t now) {
    cJSON *o = cJSON_CreateObject(); cJSON_AddStringToObject(o, "table", g_table);
    cJSON_AddNumberToObject(o, "bans_total", (double)g_p.bans_total);
    cJSON *a = cJSON_AddArrayToObject(o, "active");
    for (int i = 0; i < g_p.n; i++) if (g_p.e[i].banned) {
        char ip[16]; sq_ipv4_fmt(g_p.e[i].ip, ip); cJSON *e = cJSON_CreateObject();
        cJSON_AddStringToObject(e, "ip", ip); cJSON_AddStringToObject(e, "reason", g_p.e[i].reason);
        cJSON_AddNumberToObject(e, "expires_in_s", (double)((g_p.e[i].ban_until_ms - now) / 1000));
        cJSON_AddItemToArray(a, e);
    }
    sq_state_snapshot("pfban", o); cJSON_Delete(o);
}
static void allow_report(const char *line) {
    char ip[16]; sq_ipv4_fmt(pfban_match_failure(line), ip);
    sq_wall_event("incidents", "pfband", "ban_refused", "warn",
                  "%s reached %d auth failures but is allowlisted (ops address): not banned", ip, g_p.max_fails);
}

static void fifo_line(char *l, uint64_t now) {
    char cmd[16], ip[32], reason[64] = "request"; int ttl = 0;
    int n = sscanf(l, "%15s %31s %d %63s", cmd, ip, &ttl, reason);
    if (n >= 2 && !strcmp(cmd, "ban")) {
        int r = pfban_ban(&g_p, sq_ipv4_parse(ip), ttl, reason, now);
        if (r < 0) sq_wall_event("incidents", "pfband", "ban_refused", "warn", "ban of %s refused (allowlisted or invalid)", ip);
    } else if (n >= 2 && !strcmp(cmd, "unban")) {
        uint32_t a = sq_ipv4_parse(ip);
        for (int i = 0; i < g_p.n; i++) if (g_p.e[i].ip == a && g_p.e[i].banned) g_p.e[i].ban_until_ms = now;
        pfban_tick(&g_p, now);
    }
}

int main(int argc, char **argv) {
    const char *fifo = NULL, *follow =
#ifdef __QNXNTO__
        "slog2info -w";
#else
        NULL;
#endif
    int opt, fails = 5, window = 60, ttl = 600;
    pfban_init(&g_p, fails, window, ttl);
    lnv_init(&g_lnv, sq_now_ms(), getenv("SQ_LNV_LEARN_S") ? atoi(getenv("SQ_LNV_LEARN_S")) : 300, 30);   /* 5 min learning, then at most one report per 30 s */
    while ((opt = getopt(argc, argv, "t:f:L:a:ns:m:w:T:K:Q:W:")) != -1) {
        switch (opt) {
        case 't': g_table = optarg; break; case 'f': fifo = optarg; break; case 'L': follow = optarg; break;
        case 'a': pfban_allow(&g_p, optarg); break; case 'n': g_dry = 1; break; case 's': sq_state_set_dir(optarg); break;
        case 'm': g_p.max_fails = atoi(optarg); break; case 'w': g_p.window_ms = atoi(optarg) * 1000; break;
        case 'T': g_p.default_ttl_s = atoi(optarg); break;
        case 'K': snprintf(g_known_path, sizeof g_known_path, "%s", optarg); break;
        case 'W': g_fifo_gid = atoi(optarg); break;
        case 'Q': if (sscanf(optarg, "%d-%d", &g_quiet_from, &g_quiet_to) != 2) g_quiet_from = g_quiet_to = 0; break;
        default: fprintf(stderr, "usage: pfband [-t table] [-f fifo] [-L cmd] [-a allow_ip]... [-m fails] [-w window_s] [-T ttl_s] [-n] [-s state]\n"); return 2;
        }
    }
    sq_log_init("pfband"); signal(SIGPIPE, SIG_IGN);
    g_p.do_ban = do_ban; g_p.do_unban = do_unban;
    flush_table();
    if (!g_known_path[0]) snprintf(g_known_path, sizeof g_known_path, "%s/known_logins", sq_state_dir());
    load_known();
    char deff[300]; if (!fifo) { snprintf(deff, sizeof deff, "%s/../pfban.fifo", sq_state_dir()); fifo = deff; }
    /* the run folder belongs to root: as an unprivileged user the pipe is made by the start script and only opened here */
    unlink(fifo);
    if (mkfifo(fifo, 0620) && errno != EEXIST) { LOGE("mkfifo %s: %s", fifo, strerror(errno)); return 1; }
    { struct stat fst; if (stat(fifo, &fst) || !S_ISFIFO(fst.st_mode)) { LOGE("%s is not a pipe", fifo); return 1; } }
    if (g_fifo_gid >= 0 && chown(fifo, (uid_t)-1, (gid_t)g_fifo_gid)) LOGW("chown %s: %s", fifo, strerror(errno));
    int ff = open(fifo, O_RDWR | O_NONBLOCK);     /* O_RDWR keeps it open with no writers */
    FILE *lf = follow ? popen(follow, "r") : NULL;
    if (follow && !lf) LOGW("cannot follow '%s'", follow);
    LOGI("table <%s>, %d fails/%ds -> ban %ds, fifo %s, log: %s%s", g_table, g_p.max_fails, g_p.window_ms / 1000,
         g_p.default_ttl_s, fifo, follow ? follow : "(none)", g_dry ? " [dry-run]" : "");
    char fbuf[1024], lbuf[4096]; size_t flen = 0, llen = 0; uint64_t last = 0;
    for (;;) {
        struct pollfd p[2] = { { ff, POLLIN, 0 }, { lf ? fileno(lf) : -1, POLLIN, 0 } };
        poll(p, 2, 1000);
        uint64_t now = sq_now_ms();
        if (p[0].revents & POLLIN) {
            ssize_t r = read(ff, fbuf + flen, sizeof fbuf - 1 - flen);
            if (r > 0) { flen += (size_t)r; fbuf[flen] = 0; char *nl;
                while ((nl = strchr(fbuf, '\n'))) { *nl = 0; fifo_line(fbuf, now); memmove(fbuf, nl + 1, flen - (size_t)(nl + 1 - fbuf) + 1); flen = strlen(fbuf); }
                if (flen >= sizeof fbuf - 1) flen = 0; }
        }
        if (lf && (p[1].revents & (POLLIN | POLLHUP))) {
            /* read() the raw fd, not fgets(): stdio would buffer a burst of lines that poll() never reports again */
            ssize_t r = read(fileno(lf), lbuf + llen, sizeof lbuf - 1 - llen);
            if (r <= 0) { pclose(lf); lf = NULL; }
            else { llen += (size_t)r; lbuf[llen] = 0; char *nl;
                while ((nl = strchr(lbuf, '\n'))) { *nl = 0; novelty(lbuf, now); login(lbuf); if (pfban_feed_log(&g_p, lbuf, now) == PFBAN_ALLOWLISTED) allow_report(lbuf); memmove(lbuf, nl + 1, llen - (size_t)(nl + 1 - lbuf) + 1); llen = strlen(lbuf); }
                if (llen >= sizeof lbuf - 1) llen = 0; }      /* overlong line: drop it */
        }
        pfban_tick(&g_p, now);
        if (now - last >= 1000) { publish(now); last = now; }
    }
}
