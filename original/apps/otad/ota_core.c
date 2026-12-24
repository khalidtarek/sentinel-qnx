#include "ota_core.h"
#include "cJSON.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void ota_sig_message(const uint8_t digest[32], uint8_t out[OTA_SIG_MSG_LEN]) {
    memcpy(out, OTA_SIG_DOMAIN, sizeof OTA_SIG_DOMAIN);    /* includes NUL separator */
    memcpy(out + sizeof OTA_SIG_DOMAIN, digest, 32);
}

int ota_path_ok(const char *p, size_t len) {
    if (len == 0 || len > OTA_MAX_PATH || p[0] == '/') return 0;
    size_t seg = 0;
    for (size_t i = 0; i <= len; i++) {
        char c = i < len ? p[i] : '/';
        if (i < len && (c == '\\' || c == 0 || (unsigned char)c < 32 || c == 127)) return 0;
        if (c == '/') {
            if (seg == 0) return 0;                                       /* empty component */
            const char *s = p + i - seg;
            if ((seg == 1 && s[0] == '.') || (seg == 2 && s[0] == '.' && s[1] == '.')) return 0;
            seg = 0;
        } else seg++;
    }
    return 1;
}

const char *ota_other_slot(const char *a) { return (a && a[0] == 'A') ? "B" : "A"; }

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

#define FAIL(...) do { snprintf(err, errlen, __VA_ARGS__); return -1; } while (0)

int ota_parse(const uint8_t *buf, size_t len, ota_sha256_fn sha, ota_bundle *b, char *err, size_t errlen) {
    memset(b, 0, sizeof *b);
    if (len > OTA_MAX_BYTES) FAIL("bundle larger than %u bytes", OTA_MAX_BYTES);
    if (len < OTA_MAGIC_LEN + 8 || memcmp(buf, OTA_MAGIC, OTA_MAGIC_LEN)) FAIL("not an SQPK1 bundle");
    size_t off = OTA_MAGIC_LEN;
    uint32_t ml = be32(buf + off); off += 4;
    if (ml == 0 || ml > 64 * 1024 || ml > len - off - 4) FAIL("bad manifest length");
    char *mj = malloc(ml + 1); if (!mj) FAIL("out of memory");
    memcpy(mj, buf + off, ml); mj[ml] = 0; off += ml;
    cJSON *m = cJSON_Parse(mj); free(mj);
    if (!m) FAIL("manifest is not JSON");
    cJSON *nm = cJSON_GetObjectItem(m, "name"), *ver = cJSON_GetObjectItem(m, "version"),
          *ph = cJSON_GetObjectItem(m, "payload_sha256"), *nf = cJSON_GetObjectItem(m, "files");
    int ok = cJSON_IsString(nm) && cJSON_IsString(ver) && cJSON_IsString(ph) && cJSON_IsNumber(nf)
             && strlen(nm->valuestring) < sizeof b->name && strlen(ver->valuestring) < sizeof b->version
             && strlen(ph->valuestring) == 64;
    if (ok) {
        snprintf(b->name, sizeof b->name, "%s", nm->valuestring);
        snprintf(b->version, sizeof b->version, "%s", ver->valuestring);
        for (int i = 0; i < 32 && ok; i++) {
            unsigned v; if (sscanf(ph->valuestring + 2 * i, "%2x", &v) != 1) ok = 0; else b->payload_sha256[i] = (uint8_t)v;
        }
    }
    int declared = ok ? nf->valueint : -1;
    cJSON_Delete(m);
    if (!ok) FAIL("manifest missing name/version/payload_sha256/files");

    uint8_t h[32];
    if (sha(buf + off, len - off, h) || memcmp(h, b->payload_sha256, 32)) FAIL("payload_sha256 mismatch");
    uint32_t n = be32(buf + off); off += 4;
    if (n > OTA_MAX_FILES || (int)n != declared) FAIL("bad file count %u", n);
    for (uint32_t i = 0; i < n; i++) {
        if (len - off < 2) FAIL("truncated at file %u", i);
        uint16_t pl = (uint16_t)(buf[off] << 8 | buf[off + 1]); off += 2;
        if (pl > len - off) FAIL("truncated path");
        if (!ota_path_ok((const char *)buf + off, pl)) FAIL("unsafe path in bundle");
        ota_file *f = &b->files[i];
        memcpy(f->path, buf + off, pl); f->path[pl] = 0; off += pl;
        if (len - off < 8) FAIL("truncated header of %s", f->path);
        uint32_t mode = be32(buf + off), size = be32(buf + off + 4); off += 8;
        if (size > len - off) FAIL("truncated data of %s", f->path);
        f->mode = (mode & 0111) ? 0755 : 0644;
        f->data = buf + off; f->size = size; off += size;
        for (uint32_t j = 0; j < i; j++) if (!strcmp(b->files[j].path, f->path)) FAIL("duplicate path %s", f->path);
        if (!strcmp(f->path, "health.sh")) b->has_health = 1;
    }
    if (off != len) FAIL("trailing bytes after last file");
    b->nfiles = (int)n;
    if (!b->has_health) FAIL("bundle has no health.sh");
    return 0;
}
