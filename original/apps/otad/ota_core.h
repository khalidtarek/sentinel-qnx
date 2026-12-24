/* OTA bundle container + signature message (pure, host-tested). See docs/design/ota.md. */
#ifndef OTA_CORE_H
#define OTA_CORE_H
#include <stddef.h>
#include <stdint.h>

#define OTA_MAGIC "SQPK1\n"
#define OTA_MAGIC_LEN 6
#define OTA_SIG_DOMAIN "sentinel-qnx ota v1"
#define OTA_SIG_MSG_LEN (sizeof OTA_SIG_DOMAIN + 32)
#define OTA_MAX_FILES 256
#define OTA_MAX_PATH 200
#define OTA_MAX_BYTES (64u * 1024 * 1024)

typedef struct {
    char path[OTA_MAX_PATH + 1];
    unsigned mode;                 /* already masked to 0755 / 0644 */
    const uint8_t *data;           /* view into the bundle buffer */
    uint32_t size;
} ota_file;

typedef struct {
    char name[64], version[64];
    uint8_t payload_sha256[32];
    int nfiles;
    ota_file files[OTA_MAX_FILES];
    int has_health;
} ota_bundle;

void ota_sig_message(const uint8_t digest[32], uint8_t out[OTA_SIG_MSG_LEN]);
int  ota_path_ok(const char *p, size_t len);
/* 0 ok; otherwise -1 and err gets a short reason. Checks container, paths,
 * manifest fields and payload_sha256 (computed with sha256 callback). */
typedef int (*ota_sha256_fn)(const void *d, size_t n, uint8_t out[32]);
int  ota_parse(const uint8_t *buf, size_t len, ota_sha256_fn sha, ota_bundle *b, char *err, size_t errlen);
const char *ota_other_slot(const char *active);    /* "A" <-> "B" */
#endif
