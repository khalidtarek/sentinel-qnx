#include "someip.h"
#include <string.h>
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
int someip_parse(const uint8_t *b, size_t n, someip_msg *m) {
    if (n < SOMEIP_HDR) return -1;
    m->service = rd16(b); m->method = rd16(b + 2); m->length = rd32(b + 4);
    m->client = rd16(b + 8); m->session = rd16(b + 10);
    m->proto = b[12]; m->iface = b[13]; m->type = b[14]; m->rc = b[15];
    if (m->proto != 0x01) return -1;                    /* SOME/IP protocol version 1 */
    if (m->length < 8 || (size_t)m->length + 8 != n) return -1;
    m->payload = b + SOMEIP_HDR; m->payload_len = n - SOMEIP_HDR;
    return 0;
}
size_t someip_build(uint8_t *o, size_t max, uint16_t svc, uint16_t meth, uint16_t client, uint16_t session,
                    uint8_t type, const uint8_t *payload, size_t plen) {
    if (max < SOMEIP_HDR + plen) return 0;
    uint32_t len = (uint32_t)(8 + plen);
    o[0] = svc >> 8; o[1] = svc & 255; o[2] = meth >> 8; o[3] = meth & 255;
    o[4] = len >> 24; o[5] = (len >> 16) & 255; o[6] = (len >> 8) & 255; o[7] = len & 255;
    o[8] = client >> 8; o[9] = client & 255; o[10] = session >> 8; o[11] = session & 255;
    o[12] = 1; o[13] = 1; o[14] = type; o[15] = 0;
    if (plen) memcpy(o + SOMEIP_HDR, payload, plen);
    return SOMEIP_HDR + plen;
}
