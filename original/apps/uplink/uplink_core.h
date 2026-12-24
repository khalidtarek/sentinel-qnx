/* Telemetry uplink wire format (see docs/design/uplink.md). */
#ifndef UPLINK_CORE_H
#define UPLINK_CORE_H
#include <stddef.h>
#include <stdint.h>
#include "sq_crypto.h"

#define UP_MAGIC "SQU1"
#define UP_SIG_DOMAIN "sentinel-qnx uplink v1"
#define UP_NONCE_PREFIX 4
#define UP_HELLO_MAX (4 + 1 + 1 + 16 + 2 + SQ_KEM_CT_MAX + UP_NONCE_PREFIX + 2 + SQ_HYBRID_SIG_MAX)
#define UP_FRAME_MAX 4096                       /* plaintext limit */

typedef struct {
    uint8_t mode;                               /* SQ_KEM_MODE_HYBRID / SQ_KEM_MODE_LEGACY */
    char fp[17];
    uint8_t ct[SQ_KEM_CT_MAX]; size_t ctlen;
    uint8_t nonce_prefix[UP_NONCE_PREFIX];
    uint8_t sig[SQ_HYBRID_SIG_MAX]; size_t siglen;
} up_hello;

/* message the vehicle signs: domain\0 || ct || nonce_prefix; returns length (buf >= sizeof domain + ct + 4) */
size_t up_sig_message(const up_hello *h, uint8_t *out, size_t max);
size_t up_hello_build(const up_hello *h, uint8_t *out, size_t max);              /* 0 on error */
/* parse from the start of buf; returns bytes consumed, 0 if incomplete, -1 if malformed */
long   up_hello_parse(const uint8_t *buf, size_t len, up_hello *h);
void   up_nonce(const uint8_t prefix[UP_NONCE_PREFIX], uint64_t seq, uint8_t nonce[12]);
/* frame = u32 len | u64 seq | ct||tag ; returns total bytes or 0 */
size_t up_frame_seal(const uint8_t key[32], const uint8_t prefix[UP_NONCE_PREFIX], uint64_t seq,
                     const uint8_t *pt, size_t ptlen, uint8_t *out, size_t max);
/* parse one frame at buf; returns bytes consumed (>0), 0 if incomplete, -1 malformed/auth fail.
 * pt gets the plaintext (NUL-terminated, ptmax >= UP_FRAME_MAX+1). */
long   up_frame_open(const uint8_t key[32], const uint8_t prefix[UP_NONCE_PREFIX], const uint8_t *buf, size_t len,
                     uint64_t *seq, char *pt, size_t ptmax);
/* frame header only (for hex dumps of undecryptable traffic) */
long   up_frame_peek(const uint8_t *buf, size_t len, uint64_t *seq, const uint8_t **ct, size_t *ctlen);
#endif
