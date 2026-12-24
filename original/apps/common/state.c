#include "sq_common.h"
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static char g_dir[256];

void sq_state_set_dir(const char *dir) { snprintf(g_dir, sizeof g_dir, "%s", dir); sq_mkdirs(g_dir, 0755); }
const char *sq_state_dir(void) {
    if (!g_dir[0]) { const char *e = getenv("SQ_STATE_DIR"); sq_state_set_dir(e ? e : "/tmp/sentinel/state"); }
    return g_dir;
}
int sq_run_path(const char *name, char *out, size_t n) {
    char up[600], real[PATH_MAX]; snprintf(up, sizeof up, "%s/..", sq_state_dir());
    const char *dir = realpath(up, real) ? real : up;
    int w = snprintf(out, n, "%s/%s", dir, name);
    return (w < 0 || (size_t)w >= n) ? -1 : 0;
}

int sq_state_snapshot(const char *name, cJSON *obj) {
    char path[512]; snprintf(path, sizeof path, "%s/%s.json", sq_state_dir(), name);
    char *s = cJSON_PrintUnformatted(obj); if (!s) return -1;
    int rc = sq_write_file_replace(path, s, strlen(s), 0644); free(s); return rc;
}
int sq_state_event(const char *name, cJSON *obj) {
    char path[512], old[520]; snprintf(path, sizeof path, "%s/%s.jsonl", sq_state_dir(), name);
    struct stat st;
    if (stat(path, &st) == 0 && st.st_size > 256 * 1024) { snprintf(old, sizeof old, "%s.1", path); rename(path, old); }
    { cJSON *k = cJSON_GetObjectItem(obj, "kind"); const char *tg = cJSON_IsString(k) ? sq_attack_tag(k->valuestring) : NULL;
      if (tg && !cJSON_GetObjectItem(obj, "attack")) cJSON_AddStringToObject(obj, "attack", tg); }
    if (!cJSON_GetObjectItem(obj, "ts")) { char ts[40]; sq_iso8601(ts, sizeof ts); cJSON_AddStringToObject(obj, "ts", ts); }
    char *s = cJSON_PrintUnformatted(obj); if (!s) return -1;
    /* never follow a link planted in the shared (group-writable, sticky) state dir */
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0664);
    FILE *f = fd >= 0 ? fdopen(fd, "a") : NULL; if (!f) { if (fd >= 0) close(fd); free(s); return -1; }
    fprintf(f, "%s\n", s); fclose(f); free(s); return 0;
}
int sq_wall_event(const char *stream, const char *src, const char *kind, const char *severity, const char *fmt, ...) {
    char msg[768]; va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "src", src); cJSON_AddStringToObject(o, "kind", kind);
    cJSON_AddStringToObject(o, "sev", severity); cJSON_AddStringToObject(o, "msg", msg);
    int rc = sq_state_event(stream, o); cJSON_Delete(o); return rc;
}
