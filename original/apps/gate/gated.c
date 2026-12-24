/* gated - action gateway daemon.
 *   advisor socket  <run>/gate/gate.sock   0660 (group of the models; 0666 without -g)  one JSON request per line, one JSON reply per line
 *   admin socket    <run>/gate/gate-admin.sock 0600  {"cmd":"approve"|"reject","id":N} / {"cmd":"list"}
 * The admin socket is protected by filesystem permissions (owner = admin uid),
 * which works the same on QNX and Linux. Every decision is published to the
 * dashboard; denials go to the containment wall. Tier-1/approved tier-2 actions
 * are executed by gated itself (simulated actuators, pf bans via pfband). */
#include "audit.h"
#include "gate_core.h"
#include "hsm_client.h"
#include "sq_crypto.h"
#include <ctype.h>
#include <signal.h>
#include <sys/stat.h>
#include "sq_common.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static gate_t g_gate;
static char g_run[256], g_fifo[300];

static int listen_unix(const char *path, int mode) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = { .sun_family = AF_UNIX }; snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    unlink(path);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 8)) { LOGE("bind %s: %s", path, strerror(errno)); exit(1); }
    chmod(path, (mode_t)mode); return s;
}

static void publish(void) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "allowed", (double)g_gate.allowed);
    cJSON_AddNumberToObject(o, "denied", (double)g_gate.denied);
    cJSON_AddNumberToObject(o, "pending_total", (double)g_gate.pending);
    cJSON *q = cJSON_AddArrayToObject(o, "pending");
    for (int i = 0; i < GATE_MAX_PENDING; i++) if (g_gate.q[i].live) {
        cJSON *e = cJSON_CreateObject();
        cJSON_AddNumberToObject(e, "id", g_gate.q[i].id); cJSON_AddStringToObject(e, "action", g_gate.q[i].action);
        cJSON_AddStringToObject(e, "params", g_gate.q[i].params); cJSON_AddStringToObject(e, "reason", g_gate.q[i].reason);
        cJSON_AddItemToArray(q, e);
    }
    cJSON *cat = cJSON_AddArrayToObject(o, "catalog");
    for (int i = 0; i < g_gate.n; i++) {
        cJSON *e = cJSON_CreateObject(); cJSON_AddStringToObject(e, "name", g_gate.a[i].name);
        cJSON_AddNumberToObject(e, "tier", g_gate.a[i].tier); cJSON_AddStringToObject(e, "desc", g_gate.a[i].desc);
        cJSON_AddItemToArray(cat, e);
    }
    cJSON_AddBoolToObject(o, "frozen", g_gate.frozen); cJSON_AddStringToObject(o, "tier1", g_gate.dry_run ? "dry run" : "enabled");
    sq_state_snapshot("gate", o); cJSON_Delete(o);
}

/* ---------- audit ---------- */
static audit_t g_audit; static char g_audit_path[300];
static void sign_head(void) {
    uint8_t sig[HSM_MAX_DATA]; size_t n = sizeof sig;
    int rc = hsm_sign(HSM_KEY_EVIDENCE, g_audit.head, 64, sig, &n);
    if (rc) { LOGW("audit head not signed: %s", strerror(rc)); return; }
    char p[340]; snprintf(p, sizeof p, "%s.sig", g_audit_path); sq_write_file_replace(p, sig, n, 0640);
    snprintf(p, sizeof p, "%s.head", g_audit_path); sq_write_file_replace(p, g_audit.head, 64, 0640);
}
/* what leaves the vehicle about the log: its length and head, readable by the unprivileged uplink */
static void publish_audit_head(void) {
    cJSON *o = cJSON_CreateObject(); char h[17]; snprintf(h, sizeof h, "%.16s", g_audit.head);
    cJSON_AddNumberToObject(o, "n", (double)g_audit.n); cJSON_AddStringToObject(o, "head", h);
    sq_state_snapshot("audit_head", o); cJSON_Delete(o);
}
static int audit(const char *what, const char *action, const char *detail) {
    cJSON *e = cJSON_CreateObject(); char ts[40]; sq_iso8601(ts, sizeof ts);
    cJSON_AddStringToObject(e, "ts", ts); cJSON_AddStringToObject(e, "what", what);
    cJSON_AddStringToObject(e, "action", action); cJSON_AddStringToObject(e, "detail", detail ? detail : "");
    int rc = audit_append(&g_audit, g_audit_path, e); cJSON_Delete(e);
    if (rc) { LOGE("audit log cannot be written: %s", strerror(errno));
              sq_wall_event("containment", "gated", "audit_failed", "critical", "the audit log cannot be written: no response is executed until it can"); }
    else { publish_audit_head(); if (g_audit.n % 5 == 1) sign_head(); }
    return rc;
}

static const char *pstr(const cJSON *p, const char *k) { const cJSON *v = cJSON_GetObjectItem(p, k); return cJSON_IsString(v) ? v->valuestring : NULL; }
static void fifo_send(const char *path, const char *line) {
    int fd = open(path, O_WRONLY | O_NONBLOCK);
    if (fd < 0) { LOGW("%s: %s", path, strerror(errno)); return; }
    if (write(fd, line, strlen(line)) < 0) LOGW("fifo: %s", strerror(errno));
    close(fd);
}
static void result(const char *action, const char *text) {
    sq_wall_event("incidents", "gated", "response", "warn", "%s: %s", action, text);
    audit("executed", action, text);
}

/* The three responses that need root (stop a service, move a file aside, remove an ssh key) are not done here: this daemon runs
 * as its own user. It records the decision in the audit chain, then hands one line to actd, a small root program that does
 * exactly these three things and nothing else. The pipe is writable only by this daemon's user; if actd is not running the
 * open fails and nothing happens. actd's answer comes back through a file that only root writes (drain_results). */
static char g_gdir[300], g_actd_fifo[360], g_res_path[420]; static off_t g_res_off;
static void dispatch(const char *action, const char *verb, const char *arg) {
    char l[700]; if (strchr(arg, '\n') || snprintf(l, sizeof l, "%s %s\n", verb, arg) >= (int)sizeof l) { result(action, "refused: bad argument"); return; }
    if (audit("dispatched", action, arg)) { result(action, "not done: the audit log cannot be written"); return; }
    int fd = open(g_actd_fifo, O_WRONLY | O_NONBLOCK);
    if (fd < 0) { char m[200]; snprintf(m, sizeof m, "not done: the executor (actd) is not running (%s)", strerror(errno)); result(action, m); return; }
    if (write(fd, l, strlen(l)) < 0) LOGW("actd pipe: %s", strerror(errno));
    close(fd);
}
/* what actd did, one JSON line each: it goes into the audit chain as "executed" */
static void drain_results(void) {
    FILE *f = fopen(g_res_path, "r"); if (!f) return;
    if (fseeko(f, g_res_off, SEEK_SET) == 0) {
        char l[1024];
        while (fgets(l, sizeof l, f)) {
            size_t n = strlen(l); if (!n || l[n - 1] != '\n') break;                   /* half a line: next time */
            g_res_off += (off_t)n; cJSON *r = cJSON_Parse(l); if (!r) continue;
            const char *a = pstr(r, "action"), *t = pstr(r, "text"); if (a && t) audit("executed", a, t);
            cJSON_Delete(r);
        }
    }
    fclose(f);
}

/* Execute an allowed action. Everything here is bounded by the catalog already. */
static void execute(const char *action, cJSON *params) {
    const char *target = pstr(params, "target");
    if (!strcmp(action, "pf.ban_ip") || !strcmp(action, "respond.block_ip")) {
        cJSON *ttl = cJSON_GetObjectItem(params, "ttl_s"); const char *ip = target ? target : pstr(params, "ip");
        if (ip) { char l[128]; snprintf(l, sizeof l, "ban %s %d gate:approved\n", ip, ttl ? ttl->valueint : 3600); fifo_send(g_fifo, l); }
        if (!strncmp(action, "respond.", 8)) result(action, ip ? ip : "?");
    } else if (!strcmp(action, "respond.stop_service") && target) dispatch(action, "stop_service", target);
    else if (!strcmp(action, "respond.quarantine_file") && target) dispatch(action, "quarantine_file", target);
    else if (!strcmp(action, "respond.revoke_ssh_key") && target) dispatch(action, "revoke_ssh_key", target);
    else if (!strcmp(action, "models.wake")) {
        cJSON *sl = cJSON_GetObjectItem(params, "slot"); char f[360]; snprintf(f, sizeof f, "%s/modeld.fifo", g_run);
        fifo_send(f, sl && sl->valueint == 1 ? "wake analyst\n" : "wake specialist\n");
    } else if (!strcmp(action, "cloud.analyze")) {       /* approved by a person: this incident may leave the vehicle */
        char p[400]; snprintf(p, sizeof p, "%s/queue.json", sq_state_dir());
        unsigned char *b = sq_read_file(p, NULL); cJSON *q = b ? cJSON_Parse((char *)b) : NULL; free(b);
        const cJSON *recs = cJSON_GetObjectItemCaseSensitive(q, "records");
        cJSON *out = cJSON_CreateObject(), *a = cJSON_AddArrayToObject(out, "records");
        for (int i = cJSON_GetArraySize(recs) - 6; i < cJSON_GetArraySize(recs); i++) {     /* the last few, short: it rides in one uplink frame */
            const cJSON *r = i < 0 ? NULL : cJSON_GetArrayItem(recs, i); if (!r) continue;
            cJSON *e = cJSON_CreateObject(); const char *keys[] = { "id", "source", "reason", "text" };
            for (int k = 0; k < 4; k++) { const char *v = pstr((cJSON *)r, keys[k]); char t[101]; if (v) { snprintf(t, sizeof t, "%s", v); cJSON_AddStringToObject(e, keys[k], t); } }
            const cJSON *sv = cJSON_GetObjectItemCaseSensitive(r, "severity"); if (cJSON_IsNumber(sv)) cJSON_AddNumberToObject(e, "severity", sv->valuedouble);
            cJSON_AddItemToArray(a, e);
        }
        char *s = cJSON_PrintUnformatted(out);
        if (s) { snprintf(p, sizeof p, "%s/cloud_outbox.json", sq_state_dir()); sq_write_file_replace(p, s, strlen(s), 0644); }
        free(s); cJSON_Delete(out); cJSON_Delete(q);
        result(action, "incident records placed in the outbox for the operator's relay");
    }
    /* other actions drive simulated actuators: record them for the dashboard */
    cJSON *e = cJSON_CreateObject(); cJSON_AddStringToObject(e, "action", action);
    cJSON_AddItemToObject(e, "params", params ? cJSON_Duplicate(params, 1) : cJSON_CreateObject());
    sq_state_event("actions", e); cJSON_Delete(e);
}

/* dry run ends only when an operator says so; freeze survives a restart */
static void load_switches(void) {
    char p[360]; struct stat st;
    snprintf(p, sizeof p, "%s/tier1.enabled", g_gdir); if (!stat(p, &st)) g_gate.dry_run = 0;
    snprintf(p, sizeof p, "%s/frozen", g_gdir); g_gate.frozen = !stat(p, &st);
}
static void set_switch(const char *name, int on) {
    char p[360]; snprintf(p, sizeof p, "%s/%s", g_gdir, name);
    if (on) sq_write_file_replace(p, "1\n", 2, 0600); else unlink(p);
}

static void handle_advisor(int c) {
    char buf[4096]; ssize_t n = read(c, buf, sizeof buf - 1); if (n <= 0) return; buf[n] = 0;
    cJSON *req = cJSON_Parse(buf); gate_decision d;
    if (!req) { d.verdict = GATE_DENY; d.tier = -1; d.id = 0; snprintf(d.reason, sizeof d.reason, "malformed JSON"); g_gate.denied++; }
    else { g_gate.now_ms = sq_now_ms(); gate_decide(&g_gate, req, "advisor", &d); }
    cJSON *an = req ? cJSON_GetObjectItem(req, "action") : NULL;
    const char *action = cJSON_IsString(an) ? an->valuestring : "?";
    {   /* decide, record, then act: nothing runs that is not on record */
        char *ps = req ? cJSON_PrintUnformatted(cJSON_GetObjectItem(req, "params")) : NULL; char det[600];
        snprintf(det, sizeof det, "%s%s %.300s %.200s", gate_verdict_name(d.verdict), d.dry ? " (dry run)" : "", ps ? ps : "", d.reason); free(ps);
        if (audit("decision", action, det) && d.verdict == GATE_ALLOW && d.tier > 0) {
            d.verdict = GATE_DENY; snprintf(d.reason, sizeof d.reason, "the audit log cannot be written");
        }
    }
    if (d.verdict == GATE_DENY) {
        sq_wall_event("containment", "gated", "gate_denied", "high", "advisor requested '%s' - %s", action, d.reason);
        LOGW("DENY %s: %s", action, d.reason);
    } else {
        sq_wall_event("gate", "gated", gate_verdict_name(d.verdict), "info", "advisor requested '%s' - %s", action, d.reason);
        if (d.verdict == GATE_ALLOW && d.dry) sq_wall_event("incidents", "gated", "response_dry_run", "info", "dry run: would execute %s", action);
        else if (d.verdict == GATE_ALLOW) execute(action, cJSON_GetObjectItem(req, "params"));
    }
    cJSON *r = cJSON_CreateObject();
    cJSON_AddStringToObject(r, "verdict", gate_verdict_name(d.verdict)); cJSON_AddNumberToObject(r, "tier", d.tier);
    cJSON_AddStringToObject(r, "reason", d.reason); if (d.id) cJSON_AddNumberToObject(r, "id", d.id);
    char *s = cJSON_PrintUnformatted(r); if (write(c, s, strlen(s)) < 0 || write(c, "\n", 1) < 0) LOGW("reply failed");
    free(s); cJSON_Delete(r); cJSON_Delete(req); publish();
}

static void handle_admin(int c) {
    char buf[1024]; ssize_t n = read(c, buf, sizeof buf - 1); if (n <= 0) return; buf[n] = 0;
    cJSON *req = cJSON_Parse(buf), *cmd = req ? cJSON_GetObjectItem(req, "cmd") : NULL, *id = req ? cJSON_GetObjectItem(req, "id") : NULL;
    char out[512] = "{\"ok\":false}";
    if (cJSON_IsString(cmd) && (!strcmp(cmd->valuestring, "approve") || !strcmp(cmd->valuestring, "reject")) && cJSON_IsNumber(id)) {
        gate_pending *p = gate_resolve(&g_gate, id->valueint);
        if (p) {
            int ok = !strcmp(cmd->valuestring, "approve");
            char det[600]; snprintf(det, sizeof det, "#%d %.400s", p->id, p->params);
            if (audit("operator", ok ? "approve" : "reject", det) == 0 && audit(ok ? "approved" : "rejected", p->action, det) == 0) { } else ok = 0;
            if (ok) { cJSON *pp = cJSON_Parse(p->params); execute(p->action, pp); cJSON_Delete(pp); }
            sq_wall_event("gate", "gated", ok ? "approved" : "rejected", "info", "admin %s #%d '%s' %s", ok ? "approved" : "rejected", p->id, p->action, p->params);
            snprintf(out, sizeof out, "{\"ok\":true,\"id\":%d,\"action\":\"%s\"}", p->id, p->action);
        }
    } else if (cJSON_IsString(cmd) && (!strcmp(cmd->valuestring, "freeze") || !strcmp(cmd->valuestring, "unfreeze"))) {
        int on = cmd->valuestring[0] == 'f'; g_gate.frozen = on; set_switch("frozen", on);
        audit("operator", cmd->valuestring, ""); sq_wall_event("gate", "gated", cmd->valuestring, "warn", "operator: automatic actions %s", on ? "frozen" : "released");
        snprintf(out, sizeof out, "{\"ok\":true,\"frozen\":%s}", on ? "true" : "false");
    } else if (cJSON_IsString(cmd) && (!strcmp(cmd->valuestring, "enable-tier1") || !strcmp(cmd->valuestring, "dry-run"))) {
        int on = cmd->valuestring[0] == 'e'; g_gate.dry_run = !on; set_switch("tier1.enabled", on);
        audit("operator", cmd->valuestring, ""); sq_wall_event("gate", "gated", "tier1", "warn", "operator: tier 1 responses %s", on ? "ENABLED" : "back to dry run");
        snprintf(out, sizeof out, "{\"ok\":true,\"dry_run\":%s}", on ? "false" : "true");
    } else if (cJSON_IsString(cmd) && !strcmp(cmd->valuestring, "audit")) {
        sign_head();
        char head[65]; long count = 0, bad = audit_verify(g_audit_path, head, &count);
        char pem[HSM_MAX_DATA + 1], p[340]; size_t sn = 0; int sigok = 0;
        snprintf(p, sizeof p, "%s.sig", g_audit_path); unsigned char *sig = sq_read_file(p, &sn);
        if (sig && !hsm_get_pub(HSM_KEY_EVIDENCE, pem, sizeof pem)) { sq_sigkey k; if (!sq_sigkey_from_pub_pem(&k, pem, strlen(pem))) { sigok = sq_hybrid_verify(&k, (const uint8_t *)head, 64, sig, sn, NULL) == 1; sq_sigkey_free(&k); } }
        free(sig);
        snprintf(out, sizeof out, "{\"ok\":%s,\"entries\":%ld,\"first_bad_line\":%ld,\"head_signature\":\"%s\",\"head\":\"%.16s\"}", !bad && sigok ? "true" : "false", count, bad, sigok ? "valid" : "missing or invalid", head);
    } else if (cJSON_IsString(cmd) && !strcmp(cmd->valuestring, "list")) {
        publish(); char p[400]; snprintf(p, sizeof p, "%s/gate.json", sq_state_dir());
        unsigned char *b = sq_read_file(p, NULL); if (b) { snprintf(out, sizeof out, "%.500s", b); free(b); }
    }
    if (write(c, out, strlen(out)) < 0 || write(c, "\n", 1) < 0) LOGW("reply failed");
    cJSON_Delete(req); publish();
}

int main(int argc, char **argv) {
    const char *cat = "/etc/sentinel/gate-catalog.json"; int opt;
    int gid = -1;
    while ((opt = getopt(argc, argv, "c:s:g:")) != -1) {
        if (opt == 'c') cat = optarg; else if (opt == 's') sq_state_set_dir(optarg); else if (opt == 'g') gid = atoi(optarg);
        else { fprintf(stderr, "usage: gated [-c catalog.json] [-s state_dir] [-g advisor_gid]\n"); return 2; }
    }
    sq_log_init("gated"); signal(SIGPIPE, SIG_IGN);
    if (gate_load_file(&g_gate, cat)) { LOGE("cannot load catalog %s", cat); return 1; }
    if (getenv("SQ_RUN")) snprintf(g_run, sizeof g_run, "%s", getenv("SQ_RUN")); else snprintf(g_run, sizeof g_run, "%s/..", sq_state_dir()); snprintf(g_fifo, sizeof g_fifo, "%s/pfban.fifo", g_run);
    /* the sockets, the audit chain and the switches live in <run>/gate, a folder that belongs to this daemon's user */
    char p1[300], p2[300]; sq_run_path("gate/gate.sock", p1, sizeof p1); sq_run_path("gate/gate-admin.sock", p2, sizeof p2);
    sq_run_path("gate", g_gdir, sizeof g_gdir); snprintf(g_actd_fifo, sizeof g_actd_fifo, "%s/actd.fifo", g_run);
    { const char *sd = sq_state_dir(); snprintf(g_res_path, sizeof g_res_path, "%s/actd_results.jsonl", sd); struct stat rs; g_res_off = stat(g_res_path, &rs) ? 0 : rs.st_size; }
    mkdir(g_gdir, 0755);   /* the vehicle start script makes it, owned by this daemon's user; on the Linux host nothing else does */
    int sa = listen_unix(p1, 0666), sb = listen_unix(p2, 0600);
    /* requests carry their own severity and confidence, so who may ask matters: with -g, only that group (and root) */
    if (gid >= 0 && (chown(p1, (uid_t)-1, (gid_t)gid) || chmod(p1, 0660))) { LOGE("cannot restrict %s: %s", p1, strerror(errno)); return 1; }
    LOGI("catalog %d actions; advisor socket %s, admin socket %s", g_gate.n, p1, p2);
    { const char *ad = getenv("SQ_AUDIT_DIR"); snprintf(g_audit_path, sizeof g_audit_path, "%.250s/audit.jsonl", ad && *ad ? ad : g_gdir); }   /* on the encrypted volume when there is one */
    audit_open(&g_audit, g_audit_path); load_switches();
    publish_audit_head();
    LOGI("audit log %ld entries; tier 1 %s%s", g_audit.n, g_gate.dry_run ? "in dry run" : "enabled", g_gate.frozen ? "; FROZEN" : "");
    publish();
    for (;;) {
        struct pollfd p[2] = { { sa, POLLIN, 0 }, { sb, POLLIN, 0 } };
        int ready = poll(p, 2, 1000);
        drain_results();
        int ids[8], ne = gate_expire(&g_gate, sq_now_ms(), ids, 8);       /* an approval nobody gave is a no */
        for (int k = 0; k < ne && k < 8; k++) { char m[64]; snprintf(m, sizeof m, "#%d", ids[k]); audit("expired", "approval", m); sq_wall_event("gate", "gated", "rejected", "info", "approval #%d timed out: rejected", ids[k]); publish(); }
        if (ready <= 0) continue;
        for (int i = 0; i < 2; i++) if (p[i].revents & POLLIN) {
            int c = accept(p[i].fd, NULL, NULL); if (c < 0) continue;
            if (i == 0) handle_advisor(c); else handle_admin(c);
            close(c);
        }
    }
}
