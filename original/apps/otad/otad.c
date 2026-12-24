/* otad - hybrid-verified A/B OTA installer with health check and rollback.
 * See docs/design/ota.md.
 *
 *   otad -k ota_vendor.pub -i /mydata/ota/inbox -S /mydata/slots [-t 10] [-s state_dir] [-1]
 *
 * Holds no private key. Accepts a bundle only if BOTH signature halves
 * (Ed25519 and ML-DSA-65) verify. */
#include "ota_core.h"
#include "sq_common.h"
#include "sq_crypto.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0            /* VERIFY-ON-TARGET: QNX 8 should define it */
#endif

extern char **environ;
static sq_sigkey g_pub;
static const char *g_inbox = "/mydata/ota/inbox", *g_slots = "/mydata/slots";
static int g_timeout_s = 10;
static char g_last_bundle[256], g_last_ed[8] = "-", g_last_pq[8] = "-", g_last_verdict[32] = "-", g_last_ts[40];

static void read_active(char out[2]) {
    char p[512], t[64]; snprintf(p, sizeof p, "%s/active", g_slots);
    ssize_t n = readlink(p, t, sizeof t - 1);
    out[0] = (n > 0 && t[n - 1] == 'B') ? 'B' : 'A'; out[1] = 0;
}

static void slot_version(const char *slot, char *out, size_t n) {
    char p[512]; snprintf(p, sizeof p, "%s/%s/.version", g_slots, slot);
    unsigned char *b = sq_read_file(p, NULL);
    snprintf(out, n, "%s", b ? (char *)b : "empty"); free(b);
    out[strcspn(out, "\r\n")] = 0;
}

static void publish(void) {
    char act[2], va[64], vb[64]; read_active(act); slot_version("A", va, sizeof va); slot_version("B", vb, sizeof vb);
    cJSON *o = cJSON_CreateObject(); cJSON_AddStringToObject(o, "active", act);
    cJSON *s = cJSON_AddObjectToObject(o, "slots");
    cJSON_AddStringToObject(cJSON_AddObjectToObject(s, "A"), "version", va);
    cJSON_AddStringToObject(cJSON_AddObjectToObject(s, "B"), "version", vb);
    cJSON *l = cJSON_AddObjectToObject(o, "last");
    cJSON_AddStringToObject(l, "bundle", g_last_bundle); cJSON_AddStringToObject(l, "ed25519", g_last_ed);
    cJSON_AddStringToObject(l, "mldsa65", g_last_pq); cJSON_AddStringToObject(l, "verdict", g_last_verdict);
    cJSON_AddStringToObject(l, "ts", g_last_ts);
    sq_state_snapshot("ota", o); cJSON_Delete(o);
}

static void verdict(const char *bundle, const char *v, const char *sev, const char *fmt, const char *detail) {
    snprintf(g_last_bundle, sizeof g_last_bundle, "%s", bundle);
    snprintf(g_last_verdict, sizeof g_last_verdict, "%s", v); sq_iso8601(g_last_ts, sizeof g_last_ts);
    sq_wall_event("ota", "otad", v, sev, fmt, bundle, detail);
    if (strcmp(v, "installed")) sq_wall_event("incidents", "otad", v, sev, fmt, bundle, detail);
    publish();
}

/* atomically point <slots>/active at <slot> */
static int set_active(const char *slot) {
    char tmp[512], dst[512];
    snprintf(tmp, sizeof tmp, "%s/.active.tmp", g_slots); snprintf(dst, sizeof dst, "%s/active", g_slots);
    unlink(tmp);
    if (symlink(slot, tmp) || rename(tmp, dst)) { LOGE("flip active -> %s: %s", slot, strerror(errno)); return -1; }
    return 0;
}

static int rm_tree(const char *path) {
    struct stat st; if (lstat(path, &st)) return errno == ENOENT ? 0 : -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path); if (!d) return -1; struct dirent *e;
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            char c[1024]; snprintf(c, sizeof c, "%s/%s", path, e->d_name); rm_tree(c);
        }
        closedir(d); return rmdir(path);
    }
    return unlink(path);
}

static int extract(const ota_bundle *b, const char *slotdir) {
    if (rm_tree(slotdir) || sq_mkdirs(slotdir, 0755)) return -1;
    for (int i = 0; i < b->nfiles; i++) {
        char p[1024]; snprintf(p, sizeof p, "%s/%s", slotdir, b->files[i].path);
        char *slash = strrchr(p, '/'); *slash = 0; sq_mkdirs(p, 0755); *slash = '/';
        int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, b->files[i].mode);
        if (fd < 0) { LOGE("create %s: %s", p, strerror(errno)); return -1; }
        size_t left = b->files[i].size; const uint8_t *d = b->files[i].data;
        while (left) { ssize_t w = write(fd, d, left); if (w <= 0) { close(fd); return -1; } d += w; left -= (size_t)w; }
        fchmod(fd, b->files[i].mode); close(fd);
    }
    char v[700]; snprintf(v, sizeof v, "%s/.version", slotdir);
    return sq_write_file_atomic(v, b->version, strlen(b->version), 0644);
}

/* run <slotdir>/health.sh with a timeout; returns its exit code, or -1 on timeout/spawn error */
static int run_health(const char *slotdir) {
    char script[700], dir[600], sh[] = "/bin/sh";
    snprintf(script, sizeof script, "%s/health.sh", slotdir); snprintf(dir, sizeof dir, "%s", slotdir);
    char *argv[] = { sh, script, dir, NULL };      /* $1 = slot dir (no portable spawn-chdir) */
    pid_t pid; int rc = posix_spawn(&pid, "/bin/sh", NULL, NULL, argv, environ);
    if (rc) { LOGE("spawn health.sh: %s", strerror(rc)); return -1; }
    uint64_t deadline = sq_now_ms() + (uint64_t)g_timeout_s * 1000;
    for (;;) {
        int st; pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        if (sq_now_ms() >= deadline) { kill(pid, SIGKILL); waitpid(pid, &st, 0); LOGW("health.sh timed out"); return -1; }
        usleep(100 * 1000);
    }
}

static void move_to(const char *path, const char *sub) {
    char d[512], dst[1024]; snprintf(d, sizeof d, "%s/%s", g_inbox, sub); sq_mkdirs(d, 0755);
    snprintf(dst, sizeof dst, "%s/%s", d, sq_basename(path)); rename(path, dst);
    char s1[1100], s2[1100]; snprintf(s1, sizeof s1, "%s.sig", path); snprintf(s2, sizeof s2, "%s.sig", dst); rename(s1, s2);
}

static void process(const char *path) {
    const char *name = sq_basename(path);
    char sigp[1024]; snprintf(sigp, sizeof sigp, "%s.sig", path);
    size_t blen = 0, slen = 0;
    unsigned char *buf = sq_read_file(path, &blen), *sig = sq_read_file(sigp, &slen);
    if (!buf || !sig || blen > OTA_MAX_BYTES) { free(buf); free(sig); verdict(name, "rejected", "high", "%s: %s", "unreadable or too large"); move_to(path, "rejected"); return; }

    uint8_t d[32], m[OTA_SIG_MSG_LEN]; sq_sha256(buf, blen, d); ota_sig_message(d, m);
    sq_verify_result vr = {0};
    int ok = sq_hybrid_verify(&g_pub, m, sizeof m, sig, slen, &vr); free(sig);
    snprintf(g_last_ed, sizeof g_last_ed, "%s", vr.ed_ok ? "OK" : "FAIL");
    snprintf(g_last_pq, sizeof g_last_pq, "%s", vr.pq_ok ? "OK" : "FAIL");
    char detail[160]; snprintf(detail, sizeof detail, "Ed25519 %s, ML-DSA-65 %s", g_last_ed, g_last_pq);
    LOGI("%s: %s", name, detail);
    if (!ok) { free(buf); verdict(name, "rejected", "high", "%s: %s - rejected, active slot unchanged", detail); move_to(path, "rejected"); return; }

    ota_bundle *b = calloc(1, sizeof *b); char err[160];
    if (!b || ota_parse(buf, blen, sq_sha256, b, err, sizeof err)) {
        verdict(name, "rejected", "high", "%s: signature OK but bundle invalid (%s)", b ? err : "oom");
        free(b); free(buf); move_to(path, "rejected"); return;
    }
    char act[2]; read_active(act);
    const char *target = ota_other_slot(act);
    char slotdir[600]; snprintf(slotdir, sizeof slotdir, "%s/%s", g_slots, target);
    if (extract(b, slotdir)) { verdict(name, "rejected", "high", "%s: %s", "extraction failed"); free(b); free(buf); move_to(path, "rejected"); return; }
    sq_wall_event("ota", "otad", "staged", "info", "%s %s written to slot %s, switching", b->name, b->version, target);
    set_active(target); publish();
    int hrc = run_health(slotdir);
    char hd[512];
    if (hrc == 0) {
        snprintf(hd, sizeof hd, "%s %s active in slot %s (%s)", b->name, b->version, target, detail);
        verdict(name, "installed", "info", "%s: %s", hd); move_to(path, "done");
    } else {
        set_active(act);
        snprintf(hd, sizeof hd, "%s %s in slot %s failed health.sh (rc %d), rolled back to %s", b->name, b->version, target, hrc, act);
        verdict(name, "rolled_back", "high", "%s: %s", hd); move_to(path, "failed");
    }
    free(b); free(buf);
}

static void scan_inbox(void) {
    static char pend[64][512]; static off_t pend_size[64]; static int npend;
    DIR *d = opendir(g_inbox); if (!d) return; struct dirent *e;
    while ((e = readdir(d))) {
        size_t l = strlen(e->d_name);
        if (l < 7 || strcmp(e->d_name + l - 6, ".sqpkg")) continue;
        char p[512], s[530]; snprintf(p, sizeof p, "%s/%s", g_inbox, e->d_name); snprintf(s, sizeof s, "%s.sig", p);
        struct stat st, ss; if (stat(p, &st) || stat(s, &ss)) continue;
        /* wait until the size is stable for one poll (scp finished) */
        int k; for (k = 0; k < npend; k++) if (!strcmp(pend[k], p)) break;
        if (k == npend) { if (npend < 64) { snprintf(pend[npend], sizeof pend[0], "%s", p); pend_size[npend++] = st.st_size; } continue; }
        if (pend_size[k] != st.st_size) { pend_size[k] = st.st_size; continue; }
        pend[k][0] = 0; memmove(&pend[k], &pend[k + 1], (size_t)(npend - k - 1) * sizeof pend[0]);
        memmove(&pend_size[k], &pend_size[k + 1], (size_t)(npend - k - 1) * sizeof pend_size[0]); npend--;
        process(p);
    }
    closedir(d);
}

int main(int argc, char **argv) {
    const char *pub = "/mydata/sentinel/etc/ota_vendor.pub"; int once = 0, opt;
    while ((opt = getopt(argc, argv, "k:i:S:t:s:1")) != -1) {
        switch (opt) {
        case 'k': pub = optarg; break;
        case 'i': g_inbox = optarg; break;
        case 'S': g_slots = optarg; break;
        case 't': g_timeout_s = atoi(optarg); break;
        case 's': sq_state_set_dir(optarg); break;
        case '1': once = 1; break;
        default: fprintf(stderr, "usage: otad -k vendor.pub -i inbox -S slots [-t timeout_s] [-s state] [-1]\n"); return 2;
        }
    }
    sq_log_init("otad");
    if (sq_sigkey_load(&g_pub, pub, 0)) { LOGE("cannot load vendor public key %s", pub); return 1; }
    sq_mkdirs(g_inbox, 0755); sq_mkdirs(g_slots, 0755);
    char a[512]; snprintf(a, sizeof a, "%s/A", g_slots); sq_mkdirs(a, 0755);
    snprintf(a, sizeof a, "%s/active", g_slots); struct stat st;
    if (lstat(a, &st)) set_active("A");
    publish();
    LOGI("otad: inbox %s, slots %s, vendor key %s (hybrid verify: Ed25519 AND ML-DSA-65)", g_inbox, g_slots, pub);
    for (;;) {
        scan_inbox();
        if (once) { usleep(1100 * 1000); scan_inbox(); return 0; }   /* -1: two polls so stable files get processed */
        sleep(1);
    }
}
