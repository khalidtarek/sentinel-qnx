#include "hsm_client.h"
#include "sq_common.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __QNXNTO__
#include <devctl.h>
int hsm_call(struct hsm_msg *m) {
    const char *dev = getenv("SQ_HSM_DEV"); if (!dev) dev = "/dev/hsm";
    int fd = open(dev, O_RDWR); if (fd < 0) return errno;
    int rc = devctl(fd, DCMD_HSM_CALL, m, sizeof *m, NULL);
    close(fd);
    return rc != EOK ? rc : m->status;
}
#else
#include <sys/socket.h>
#include <sys/un.h>
int hsm_call(struct hsm_msg *m) {
    const char *path = getenv("SQ_HSM_SOCK"); char def[256];
    if (!path) { snprintf(def, sizeof def, "%s/../hsm.sock", sq_state_dir()); path = def; }
    int s = socket(AF_UNIX, SOCK_STREAM, 0); if (s < 0) return errno;
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    if (snprintf(a.sun_path, sizeof a.sun_path, "%s", path) >= (int)sizeof a.sun_path) { close(s); return ENAMETOOLONG; }
    if (connect(s, (struct sockaddr *)&a, sizeof a)) { int e = errno; close(s); return e; }
    size_t g = 0; while (g < sizeof *m) { ssize_t w = write(s, (char *)m + g, sizeof *m - g); if (w <= 0) { close(s); return EIO; } g += (size_t)w; }
    g = 0; while (g < sizeof *m) { ssize_t r = read(s, (char *)m + g, sizeof *m - g); if (r <= 0) { close(s); return EIO; } g += (size_t)r; }
    close(s); return m->status;
}
#endif

int hsm_sign(int key, const void *msg, size_t len, uint8_t *sig, size_t *siglen) {
    if (len > HSM_MAX_DATA) return E2BIG;
    struct hsm_msg *m = calloc(1, sizeof *m); if (!m) return ENOMEM;
    m->op = HSM_OP_SIGN; m->key = (uint32_t)key; m->len = (uint32_t)len; memcpy(m->data, msg, len);
    int rc = hsm_call(m);
    if (!rc) { if (m->len > *siglen) rc = E2BIG; else { memcpy(sig, m->data, m->len); *siglen = m->len; } }
    free(m); return rc;
}
int hsm_get_pub(int key, char *pem, size_t max) {
    struct hsm_msg *m = calloc(1, sizeof *m); if (!m) return ENOMEM;
    m->op = HSM_OP_GET_PUB; m->key = (uint32_t)key;
    int rc = hsm_call(m);
    if (!rc) { if (m->len + 1 > max) rc = E2BIG; else { memcpy(pem, m->data, m->len); pem[m->len] = 0; } }
    free(m); return rc;
}
int hsm_kem_decaps(const uint8_t *ct, size_t ctlen, uint8_t key[32]) {
    struct hsm_msg *m = calloc(1, sizeof *m); if (!m) return ENOMEM;
    m->op = HSM_OP_KEM_DECAPS; m->key = HSM_KEY_KEM; m->len = (uint32_t)ctlen; memcpy(m->data, ct, ctlen);
    int rc = hsm_call(m); if (!rc) memcpy(key, m->data, 32);
    free(m); return rc;
}
int hsm_list(char *json, size_t max) {
    struct hsm_msg *m = calloc(1, sizeof *m); if (!m) return ENOMEM;
    m->op = HSM_OP_LIST;
    int rc = hsm_call(m);
    if (!rc) { size_t n = m->len < max - 1 ? m->len : max - 1; memcpy(json, m->data, n); json[n] = 0; }
    free(m); return rc;
}
