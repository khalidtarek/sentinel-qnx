/* intcheck - signed file-integrity baseline (AIDE replacement). See docs/design/intcheck.md.
 *
 *   intcheck init   -l intcheck.list -o <dir>
 *   intcheck verify -l intcheck.list -o <dir> [-k integrity.pub] [-i seconds]
 *
 * init signs the baseline through /dev/hsm (key "integrity", ability
 * hsm/sign-integrity). verify checks that signature BEFORE trusting any line. */
#include "intcheck_core.h"
#include "hsm_client.h"
#include "sq_common.h"
#include "sq_crypto.h"
#include <errno.h>
#include <glob.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { RC_CLEAN = 0, RC_DRIFT = 1, RC_BADSIG = 2, RC_ERR = 3 };

typedef struct { ic_entry *e; int n, cap; } vec;

static int vec_push(vec *v, const ic_entry *e) {
    if (v->n == v->cap) {
        int nc = v->cap ? v->cap * 2 : 64;
        ic_entry *ne = realloc(v->e, (size_t)nc * sizeof *ne); if (!ne) return -1;
        v->e = ne; v->cap = nc;
    }
    v->e[v->n++] = *e; return 0;
}

/* A watched file that cannot be read is not watched: say so (once per path), never skip it silently. */
static void unreadable(const char *path, const char *why) {
    static char seen[32][IC_PATH_MAX]; static int n;
    for (int i = 0; i < n; i++) if (!strcmp(seen[i], path)) return;
    if (n < 32) snprintf(seen[n++], IC_PATH_MAX, "%s", path);
    LOGW("cannot hash %s: %s", path, why);
    sq_wall_event("incidents", "intcheck", "integrity_unreadable", "high", "a watched file cannot be read and is NOT protected: %s", path);
}

/* keep a size-capped text copy of a changed file for the script and configuration reviews (never binaries or links) */
static void keep_copy(const char *path) {
    struct stat st; if (lstat(path, &st) || !S_ISREG(st.st_mode)) return;
    int fd = open(path, O_RDONLY | O_NOFOLLOW); if (fd < 0) return;
    char buf[4001]; ssize_t n = read(fd, buf, sizeof buf - 1); close(fd);
    if (n <= 0 || memchr(buf, 0, (size_t)n)) return;
    char name[IC_PATH_MAX], out[900]; snprintf(name, sizeof name, "%s", path);
    for (char *c = name; *c; c++) if (*c == '/') *c = '_';
    snprintf(out, sizeof out, "%s/changed", sq_state_dir()); sq_mkdirs(out, 0755);
    snprintf(out, sizeof out, "%s/changed/%s", sq_state_dir(), name);
    sq_write_file_replace(out, buf, (size_t)n, 0600);    /* some watched files are root-only */
}

/* scan every glob in the list file; regular files only (symlinks are not followed) */
static int scan(const char *list, vec *out) {
    FILE *f = fopen(list, "r"); if (!f) { LOGE("cannot open list %s: %s", list, strerror(errno)); return -1; }
    char line[512];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        char *p = line; while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') continue;
        glob_t g; memset(&g, 0, sizeof g);
        if (glob(p, 0, NULL, &g) != 0) { globfree(&g); continue; }
        for (size_t i = 0; i < g.gl_pathc; i++) {
            const char *path = g.gl_pathv[i]; struct stat st;
            if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
            if (strlen(path) >= IC_PATH_MAX || strpbrk(path, " \n\r")) { LOGW("skipping awkward path %s", path); continue; }
            ic_entry e; memset(&e, 0, sizeof e);
            uint8_t d[32]; if (sq_sha256_file(path, d)) { unreadable(path, strerror(errno)); continue; }
            sq_hex(d, 32, e.sha256);
            e.mode = st.st_mode & 07777; e.size = (long long)st.st_size; e.uid = st.st_uid;
            snprintf(e.path, sizeof e.path, "%s", path);
            if (vec_push(out, &e)) { globfree(&g); fclose(f); return -1; }
        }
        globfree(&g);
    }
    fclose(f);
    qsort(out->e, (size_t)out->n, sizeof *out->e, ic_cmp_path);
    /* the same file can match two globs: drop duplicates */
    int w = 0;
    for (int i = 0; i < out->n; i++) if (!w || strcmp(out->e[w - 1].path, out->e[i].path)) out->e[w++] = out->e[i];
    out->n = w;
    return 0;
}

static int cmd_init(const char *list, const char *dir) {
    vec v = {0};
    if (scan(list, &v)) return RC_ERR;
    size_t cap = 64 + (size_t)v.n * (IC_PATH_MAX + 100), len = 0;
    char *buf = malloc(cap); if (!buf) return RC_ERR;
    len += (size_t)snprintf(buf, cap, "%s\n", IC_HEADER);
    for (int i = 0; i < v.n; i++) { int w = ic_format_line(&v.e[i], buf + len, cap - len); if (w > 0) len += (size_t)w; }
    uint8_t d[32], msg[IC_SIG_MSG_LEN], sig[SQ_HYBRID_SIG_MAX]; size_t siglen = sizeof sig;
    sq_sha256(buf, len, d); ic_sig_message(d, msg);
    int rc = hsm_sign(HSM_KEY_INTEGRITY, msg, sizeof msg, sig, &siglen);
    if (rc) {
        LOGE("hsm_sign(integrity) failed: %s%s", strerror(rc), rc == EPERM ? " (needs ability hsm/sign-integrity)" : "");
        free(buf); free(v.e); return RC_ERR;
    }
    char p[512]; sq_mkdirs(dir, 0755);
    snprintf(p, sizeof p, "%s/baseline.txt", dir);
    if (sq_write_file_atomic(p, buf, len, 0644)) { LOGE("write %s failed", p); free(buf); free(v.e); return RC_ERR; }
    snprintf(p, sizeof p, "%s/baseline.sig", dir);
    if (sq_write_file_atomic(p, sig, siglen, 0644)) { LOGE("write %s failed", p); free(buf); free(v.e); return RC_ERR; }
    LOGI("baseline: %d files, signed by hsmd key 'integrity' (%zu-byte hybrid signature)", v.n, siglen);
    printf("baseline: %d files -> %s\n", v.n, dir);
    free(buf); free(v.e); return RC_CLEAN;
}

static int load_pub(const char *keyfile, sq_sigkey *pub) {
    if (keyfile) return sq_sigkey_load(pub, keyfile, 0);
    char pem[HSM_MAX_DATA + 1];
    int rc = hsm_get_pub(HSM_KEY_INTEGRITY, pem, sizeof pem);
    if (rc) { LOGE("hsm_get_pub(integrity): %s", strerror(rc)); return -1; }
    return sq_sigkey_from_pub_pem(pub, pem, strlen(pem));
}

static void snapshot(const char *sigstate, int files, const ic_report *r) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "baseline_sig", sigstate);
    cJSON_AddNumberToObject(o, "files", files);
    static const char *names[3] = { "modified", "missing", "new" };
    for (int k = 0; k < 3; k++) {
        cJSON *a = cJSON_AddArrayToObject(o, names[k]);
        for (int i = 0; r && i < r->n[k]; i++) cJSON_AddItemToArray(a, cJSON_CreateString(r->paths[k][i]));
    }
    char ts[40]; sq_iso8601(ts, sizeof ts); cJSON_AddStringToObject(o, "last_check", ts);
    sq_state_snapshot("integrity", o); cJSON_Delete(o);
}

/* one verify pass; *last_sig / *last_hash remember the previous result to avoid repeating incidents */
static int verify_once(const char *list, const char *dir, const char *keyfile, int *last_rc, uint64_t *last_hash) {
    char p[512]; size_t blen = 0, slen = 0;
    snprintf(p, sizeof p, "%s/baseline.txt", dir); unsigned char *base = sq_read_file(p, &blen);
    snprintf(p, sizeof p, "%s/baseline.sig", dir); unsigned char *sig = sq_read_file(p, &slen);
    if (!base || !sig) {
        free(base); free(sig); snapshot("missing", 0, NULL);
        if (*last_rc != RC_ERR) sq_wall_event("incidents", "intcheck", "baseline_missing", "warn", "no baseline in %s (run intcheck init)", dir);
        *last_rc = RC_ERR; return RC_ERR;
    }
    sq_sigkey pub; int rc;
    if (load_pub(keyfile, &pub)) { free(base); free(sig); return RC_ERR; }
    uint8_t d[32], msg[IC_SIG_MSG_LEN]; sq_sha256(base, blen, d); ic_sig_message(d, msg);
    sq_verify_result vr = {0};
    int ok = sq_hybrid_verify(&pub, msg, sizeof msg, sig, slen, &vr);
    sq_sigkey_free(&pub); free(sig);
    if (!ok) {
        snapshot("invalid", 0, NULL);
        if (*last_rc != RC_BADSIG)
            sq_wall_event("incidents", "intcheck", "baseline_sig_invalid", "high",
                          "baseline signature invalid (Ed25519 %s, ML-DSA-65 %s) - baseline not trusted",
                          vr.ed_ok ? "OK" : "FAIL", vr.pq_ok ? "OK" : "FAIL");
        free(base); *last_rc = RC_BADSIG; return RC_BADSIG;
    }
    vec b = {0}, c = {0};
    char *save = NULL;
    for (char *line = strtok_r((char *)base, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        ic_entry e; int pr = ic_parse_line(line, &e);
        if (pr == 0) vec_push(&b, &e);
        else if (pr < 0) LOGW("malformed baseline line ignored");
    }
    free(base);
    qsort(b.e, (size_t)b.n, sizeof *b.e, ic_cmp_path);
    if (scan(list, &c)) { free(b.e); return RC_ERR; }
    ic_report r; int drift = ic_compare(b.e, b.n, c.e, c.n, &r);
    snapshot("ok", c.n, &r);
    /* fingerprint of the drift set, so the loop reports each change once */
    uint64_t h = 1469598103934665603ull;
    for (int k = 0; k < 3; k++) for (int i = 0; i < r.n[k]; i++)
        for (const char *s = r.paths[k][i]; *s; s++) h = (h ^ (uint8_t)*s) * 1099511628211ull ^ (uint64_t)k;
    if (drift > 0 && (h != *last_hash || *last_rc != RC_DRIFT)) {
        static const char *names[3] = { "modified", "missing", "new" };
        for (int k = 0; k < 3; k++) for (int i = 0; i < r.n[k]; i++)
            { const char *pth = r.paths[k][i];     /* persistence points (startup scripts, onboot, ssh keys and drop-ins) get their own kind and tag */
              int boot = strstr(pth, "/startup/") || strstr(pth, "onboot") || strstr(pth, "authorized_keys") || strstr(pth, "sshd_config.d") || strstr(pth, "profile") || strstr(pth, "kshrc");
              if (k != 1) keep_copy(pth);
              sq_wall_event("incidents", "intcheck", boot && k != 1 ? "startup_modified" : names[k], "high", "%s: %s", names[k], pth); }
    } else if (drift == 0 && *last_rc == RC_DRIFT) {
        sq_wall_event("incidents", "intcheck", "clean", "info", "all %d watched files match the signed baseline", c.n);
    }
    rc = drift > 0 ? RC_DRIFT : drift == 0 ? RC_CLEAN : RC_ERR;
    printf("intcheck: %d files, %d modified, %d missing, %d new\n", c.n, r.n[0], r.n[1], r.n[2]);
    *last_rc = rc; *last_hash = h;
    ic_report_free(&r); free(b.e); free(c.e);
    return rc;
}

static void usage(void) {
    fprintf(stderr, "usage: intcheck init|verify -l list -o dir [-k integrity.pub] [-i seconds] [-s state_dir]\n");
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(); return RC_ERR; }
    const char *cmd = argv[1], *list = "original/config/intcheck.list", *dir = "/mydata/sentinel/baseline", *key = NULL;
    int interval = 0, opt;
    optind = 2;
    while ((opt = getopt(argc, argv, "l:o:k:i:s:")) != -1) {
        switch (opt) {
        case 'l': list = optarg; break;
        case 'o': dir = optarg; break;
        case 'k': key = optarg; break;
        case 'i': interval = atoi(optarg); break;
        case 's': sq_state_set_dir(optarg); break;
        default: usage(); return RC_ERR;
        }
    }
    sq_log_init("intcheck");
    if (!strcmp(cmd, "init")) return cmd_init(list, dir);
    if (strcmp(cmd, "verify")) { usage(); return RC_ERR; }
    int last_rc = -1; uint64_t last_hash = 0;
    for (;;) {
        int rc = verify_once(list, dir, key, &last_rc, &last_hash);
        if (interval <= 0) return rc;
        sleep((unsigned)interval);
    }
}
