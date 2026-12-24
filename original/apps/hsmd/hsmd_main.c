/* hsmd - virtual HSM.
 *
 * QNX:  resource manager at /dev/hsm. Private-key operations require the
 *       caller to hold a custom ability (hsm/sign-uplink, ...) checked with
 *       iofunc_client_info_able(). Keys never leave this process.
 * Host: UNIX socket server with a uid ACL (laptop tests only).
 *
 * usage: hsmd [-k keydir] [-A acl_file] [-s state_dir] [-f]
 *   -A acl_file  uid-based fallback ("<uid> <ability> [<ability>...]"), used on
 *                host always, and on QNX if custom abilities are unavailable.
 */
#include "hsm_core.h"
#include "sq_common.h"
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

/* ---------------- uid ACL (host, and QNX fallback) ---------------- */
#define ACL_MAX 32
static struct { int uid; unsigned mask; } g_acl[ACL_MAX];
static int g_nacl;
static int acl_load(const char *path) {
    FILE *f = fopen(path, "r"); if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof line, f) && g_nacl < ACL_MAX) {
        if (line[0] == '#' || line[0] == '\n') continue;
        char *save, *tok = strtok_r(line, " \t\r\n", &save); if (!tok) continue;
        g_acl[g_nacl].uid = atoi(tok); g_acl[g_nacl].mask = 0;
        while ((tok = strtok_r(NULL, " \t\r\n", &save)))
            for (int k = 0; k < HSM_KEY_COUNT; k++) if (!strcmp(tok, hsm_keys[k].ability)) g_acl[g_nacl].mask |= 1u << k;
        g_nacl++;
    }
    fclose(f); return 0;
}
static int acl_allows(int uid, int key) {
    for (int i = 0; i < g_nacl; i++) if (g_acl[i].uid == uid) return (g_acl[i].mask >> key) & 1;
    return 0;
}

#ifdef __QNXNTO__
/* ======================= QNX resource manager ======================= */
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>
#include <sys/neutrino.h>
#include <fcntl.h>

static resmgr_connect_funcs_t g_cfuncs;
static resmgr_io_funcs_t g_iofuncs;
static iofunc_attr_t g_attr;
static int g_able_id[HSM_KEY_COUNT];
static int g_use_acl;

static void caller_name(int pid, char *out, size_t n) {
    char p[64]; snprintf(p, sizeof p, "/proc/%d/exefile", pid);
    FILE *f = fopen(p, "r");
    if (f && fgets(out, (int)n, f)) { out[strcspn(out, "\n")] = 0; const char *b = sq_basename(out); memmove(out, b, strlen(b) + 1); }
    else snprintf(out, n, "pid%d", pid);
    if (f) fclose(f);
}

static int qnx_has_ability(void *ctx, int key) {
    resmgr_context_t *ctp = ctx;
    if (g_use_acl) {
        struct _client_info *info = NULL; int uid = -1;
        if (iofunc_client_info_ext(ctp, 0, &info, 0) == EOK && info) { uid = (int)info->cred.euid; iofunc_client_info_ext_free(&info); }
        return acl_allows(uid, key);
    }
    /* VERIFY-ON-TARGET: semantics per "Creating abilities" (SDP 8.0 prog guide). */
    struct _client_able able = { .ability = (uint32_t)g_able_id[key], .flags = 0, .range_lo = 0, .range_hi = INT_MAX };
    struct _client_info *info = NULL;
    if (iofunc_client_info_able(ctp, 0, &info, 0, &able, 1) != EOK || !info) return 0;
    int ok = !(info->flags & _NTO_CI_UNABLE);
    iofunc_client_info_ext_free(&info);
    return ok;
}

static struct hsm_msg g_m;      /* single-threaded dispatch: one buffer is enough */

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int st = iofunc_devctl_default(ctp, msg, ocb);
    if (st != _RESMGR_DEFAULT) return st;
    if (msg->i.dcmd != DCMD_HSM_CALL) return ENOSYS;
    size_t hdr = offsetof(struct hsm_msg, data);
    if (msg->i.nbytes < hdr) return EINVAL;
    size_t n = msg->i.nbytes > sizeof g_m ? sizeof g_m : msg->i.nbytes;
    memset(&g_m, 0, sizeof g_m);
    if (resmgr_msgread(ctp, &g_m, n, sizeof(msg->i)) < (ssize_t)hdr) return EFAULT;

    hsm_caller c = { .pid = ctp->info.pid, .uid = -1, .ctx = ctp, .has_ability = qnx_has_ability };
    struct _client_info *ci = NULL;     /* uid for the audit log only; the decision is the ability check */
    if (iofunc_client_info_ext(ctp, 0, &ci, 0) == EOK && ci) { c.uid = (int)ci->cred.euid; iofunc_client_info_ext_free(&ci); }
    caller_name(c.pid, c.name, sizeof c.name);
    hsm_core_handle(&c, &g_m);

    memset(&msg->o, 0, sizeof msg->o);
    msg->o.ret_val = 0;                         /* hsm status travels inside the struct */
    msg->o.nbytes = (uint32_t)sizeof g_m;
    SETIOV(ctp->iov + 0, &msg->o, sizeof msg->o);
    SETIOV(ctp->iov + 1, &g_m, sizeof g_m);
    return _RESMGR_NPARTS(2);
}

static int run_qnx(void) {
    /* Custom abilities: one per key. hsmd needs PROCMGR_AID_ABLE_CREATE (secpol or root). */
    for (int k = 0; k < HSM_KEY_COUNT; k++) {
        g_able_id[k] = procmgr_ability_create(hsm_keys[k].ability, 0);   /* VERIFY-ON-TARGET: default domains */
        if (g_able_id[k] < 0) {
            LOGW("procmgr_ability_create(%s) failed (%d); falling back to uid ACL", hsm_keys[k].ability, g_able_id[k]);
            g_use_acl = 1;
        }
    }
    dispatch_t *dpp = dispatch_create();
    if (!dpp) { LOGE("dispatch_create: %s", strerror(errno)); return 1; }
    resmgr_attr_t rattr; memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max = 2;
    rattr.msg_max_size = sizeof(io_devctl_t) + sizeof(struct hsm_msg) + 64;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_cfuncs, _RESMGR_IO_NFUNCS, &g_iofuncs);
    g_iofuncs.devctl = io_devctl;
    /* 0666: anyone may OPEN; the per-key ability is the real gate (that's the demo). */
    iofunc_attr_init(&g_attr, S_IFCHR | 0666, NULL, NULL);
    if (resmgr_attach(dpp, &rattr, "/dev/hsm", _FTYPE_ANY, 0, &g_cfuncs, &g_iofuncs, &g_attr) == -1) {
        LOGE("resmgr_attach /dev/hsm: %s (need root or PROCMGR_AID_PATHSPACE)", strerror(errno)); return 1;
    }
    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    LOGI("serving /dev/hsm (abilities: %s)", g_use_acl ? "uid ACL fallback" : "custom abilities");
    for (;;) {
        if (!(ctp = dispatch_block(ctp))) { LOGE("dispatch_block: %s", strerror(errno)); return 1; }
        dispatch_handler(ctp);
    }
}
#else
/* ======================= host: UNIX socket ======================= */
#include <sys/socket.h>
#include <sys/un.h>

static int host_has_ability(void *ctx, int key) { return acl_allows(*(int *)ctx, key); }

static int readn(int fd, void *b, size_t n) { size_t g = 0; while (g < n) { ssize_t r = read(fd, (char *)b + g, n - g); if (r <= 0) return -1; g += (size_t)r; } return 0; }
static int writen(int fd, const void *b, size_t n) { size_t g = 0; while (g < n) { ssize_t r = write(fd, (const char *)b + g, n - g); if (r <= 0) return -1; g += (size_t)r; } return 0; }

static int run_host(void) {
    const char *path = getenv("SQ_HSM_SOCK"); char def[256];
    if (!path) { snprintf(def, sizeof def, "%s/../hsm.sock", sq_state_dir()); path = def; }
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    if (s < 0 || snprintf(a.sun_path, sizeof a.sun_path, "%s", path) >= (int)sizeof a.sun_path) { LOGE("hsm.sock: bad socket or path too long: %s", path); if (s >= 0) close(s); return 1; }
    unlink(path);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 8)) { LOGE("bind %s: %s", path, strerror(errno)); return 1; }
    chmod(path, 0666);
    LOGI("host mode: serving %s", path);
    static struct hsm_msg m;
    for (;;) {
        int c = accept(s, NULL, NULL); if (c < 0) continue;
        struct ucred cr; socklen_t cl = sizeof cr; int uid = -1, pid = 0;
        if (!getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &cl)) { uid = (int)cr.uid; pid = (int)cr.pid; }
        while (readn(c, &m, sizeof m) == 0) {
            hsm_caller hc = { .pid = pid, .uid = uid, .ctx = &uid, .has_ability = host_has_ability };
            char p[64]; snprintf(p, sizeof p, "/proc/%d/comm", pid);
            FILE *f = fopen(p, "r"); if (f && fgets(hc.name, sizeof hc.name, f)) hc.name[strcspn(hc.name, "\n")] = 0; else snprintf(hc.name, sizeof hc.name, "pid%d", pid);
            if (f) fclose(f);
            hsm_core_handle(&hc, &m);
            if (writen(c, &m, sizeof m)) break;
        }
        close(c);
    }
}
#endif

int main(int argc, char **argv) {
    const char *keydir = "/mydata/sentinel/hsm", *acl = NULL; int opt;
    while ((opt = getopt(argc, argv, "k:A:s:")) != -1) {
        if (opt == 'k') keydir = optarg; else if (opt == 'A') acl = optarg; else if (opt == 's') sq_state_set_dir(optarg);
        else { fprintf(stderr, "usage: hsmd [-k keydir] [-A acl] [-s state_dir]\n"); return 2; }
    }
    sq_log_init("hsmd");
    signal(SIGPIPE, SIG_IGN);
    umask(077);
    if (acl && acl_load(acl)) { LOGE("cannot read ACL %s", acl); return 1; }
    if (hsm_core_init(keydir)) return 1;
    umask(022);
#ifdef __QNXNTO__
    if (acl) g_use_acl = 1;
    return run_qnx();
#else
    return run_host();
#endif
}
