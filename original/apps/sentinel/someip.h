/* Minimal SOME/IP (AUTOSAR) header codec - the vehicle bus is simulated as
 * SOME/IP over UDP on Ethernet (no CAN hardware on the Pi 5). */
#ifndef SOMEIP_H
#define SOMEIP_H
#include <stddef.h>
#include <stdint.h>
#define SOMEIP_HDR 16
enum { SOMEIP_REQUEST = 0x00, SOMEIP_REQUEST_NO_RETURN = 0x01, SOMEIP_NOTIFICATION = 0x02, SOMEIP_RESPONSE = 0x80 };
typedef struct {
    uint16_t service, method;
    uint32_t length;                 /* bytes after the length field (8 + payload) */
    uint16_t client, session;        /* session = freshness counter in this demo */
    uint8_t  proto, iface, type, rc;
    const uint8_t *payload; size_t payload_len;
} someip_msg;
int    someip_parse(const uint8_t *buf, size_t len, someip_msg *m);   /* 0 ok, -1 malformed */
size_t someip_build(uint8_t *out, size_t max, uint16_t service, uint16_t method, uint16_t client,
                    uint16_t session, uint8_t type, const uint8_t *payload, size_t plen);
#endif
