#include "uplink_core.h"
#include <string.h>

static void be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void be32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (24 - 8 * i)); }
static void be64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i)); }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t rd64(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v = v << 8 | p[i]; return v; }

size_t up_sig_message(const up_hello *h, uint8_t *out, size_t max) {
    size_t need = sizeof UP_SIG_DOMAIN + h->ctlen + UP_NONCE_PREFIX;
    if (need > max) return 0;
    memcpy(out, UP_SIG_DOMAIN, sizeof UP_SIG_DOMAIN);
    memcpy(out + sizeof UP_SIG_DOMAIN, h->ct, h->ctlen);
    memcpy(out + sizeof UP_SIG_DOMAIN + h->ctlen, h->nonce_prefix, UP_NONCE_PREFIX);
    return need;
}

size_t up_hello_build(const up_hello *h, uint8_t *o, size_t max) {
    size_t fl = strlen(h->fp);
    size_t need = 4 + 1 + 1 + fl + 2 + h->ctlen + UP_NONCE_PREFIX + 2 + h->siglen;
    if (need > max || fl > 16 || h->ctlen > SQ_KEM_CT_MAX || h->siglen > SQ_HYBRID_SIG_MAX) return 0;
    size_t n = 0;
    memcpy(o, UP_MAGIC, 4); n += 4; o[n++] = h->mode; o[n++] = (uint8_t)fl; memcpy(o + n, h->fp, fl); n += fl;
    be16(o + n, (uint16_t)h->ctlen); n += 2; memcpy(o + n, h->ct, h->ctlen); n += h->ctlen;
    memcpy(o + n, h->nonce_prefix, UP_NONCE_PREFIX); n += UP_NONCE_PREFIX;
    be16(o + n, (uint16_t)h->siglen); n += 2; memcpy(o + n, h->sig, h->siglen); n += h->siglen;
    return n;
}

long up_hello_parse(const uint8_t *b, size_t len, up_hello *h) {
    memset(h, 0, sizeof *h);
    size_t n = 0;
    if (len < 6) return 0;
    if (memcmp(b, UP_MAGIC, 4)) return -1;
    h->mode = b[4]; size_t fl = b[5]; n = 6;
    if (h->mode != SQ_KEM_MODE_HYBRID && h->mode != SQ_KEM_MODE_LEGACY) return -1;
    if (fl > 16) return -1;
    if (len < n + fl + 2) return 0;
    memcpy(h->fp, b + n, fl); h->fp[fl] = 0; n += fl;
    h->ctlen = rd16(b + n); n += 2;
    if (h->ctlen > SQ_KEM_CT_MAX || h->ctlen < 33) return -1;
    if (len < n + h->ctlen + UP_NONCE_PREFIX + 2) return 0;
    memcpy(h->ct, b + n, h->ctlen); n += h->ctlen;
    memcpy(h->nonce_prefix, b + n, UP_NONCE_PREFIX); n += UP_NONCE_PREFIX;
    h->siglen = rd16(b + n); n += 2;
    if (h->siglen > SQ_HYBRID_SIG_MAX) return -1;
    if (len < n + h->siglen) return 0;
    memcpy(h->sig, b + n, h->siglen); n += h->siglen;
    return (long)n;
}

void up_nonce(const uint8_t prefix[UP_NONCE_PREFIX], uint64_t seq, uint8_t nonce[12]) {
    memcpy(nonce, prefix, UP_NONCE_PREFIX); be64(nonce + UP_NONCE_PREFIX, seq);
}

size_t up_frame_seal(const uint8_t key[32], const uint8_t prefix[UP_NONCE_PREFIX], uint64_t seq,
                     const uint8_t *pt, size_t ptlen, uint8_t *out, size_t max) {
    if (ptlen > UP_FRAME_MAX || max < 4 + 8 + ptlen + SQ_AEAD_TAG_LEN) return 0;
    uint8_t nonce[12]; up_nonce(prefix, seq, nonce);
    be32(out, (uint32_t)(8 + ptlen + SQ_AEAD_TAG_LEN)); be64(out + 4, seq);
    if (sq_aead_seal(key, nonce, out + 4, 8, pt, ptlen, out + 12)) return 0;
    return 12 + ptlen + SQ_AEAD_TAG_LEN;
}

long up_frame_peek(const uint8_t *b, size_t len, uint64_t *seq, const uint8_t **ct, size_t *ctlen) {
    if (len < 12) return 0;
    uint32_t fl = rd32(b);
    if (fl < 8 + SQ_AEAD_TAG_LEN || fl > 8 + UP_FRAME_MAX + SQ_AEAD_TAG_LEN) return -1;
    if (len < 4 + (size_t)fl) return 0;
    *seq = rd64(b + 4); *ct = b + 12; *ctlen = fl - 8;
    return 4 + (long)fl;
}

long up_frame_open(const uint8_t key[32], const uint8_t prefix[UP_NONCE_PREFIX], const uint8_t *b, size_t len,
                   uint64_t *seq, char *pt, size_t ptmax) {
    const uint8_t *ct; size_t ctlen;
    long n = up_frame_peek(b, len, seq, &ct, &ctlen);
    if (n <= 0) return n;
    if (ctlen - SQ_AEAD_TAG_LEN + 1 > ptmax) return -1;
    uint8_t nonce[12]; up_nonce(prefix, *seq, nonce);
    if (sq_aead_open(key, nonce, b + 4, 8, ct, ctlen, (uint8_t *)pt)) return -1;
    pt[ctlen - SQ_AEAD_TAG_LEN] = 0;
    return n;
}
