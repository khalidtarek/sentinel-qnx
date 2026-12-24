/* Wire protocol of the virtual HSM.
 *  QNX:  devctl(fd("/dev/hsm"), DCMD_HSM_CALL, struct hsm_msg)  (one message in, same struct out)
 *  Host: the same struct over a UNIX stream socket ($SQ_HSM_SOCK) for laptop tests. */
#ifndef HSM_PROTO_H
#define HSM_PROTO_H
#include <stdint.h>
#ifdef __QNXNTO__
#include <devctl.h>
#endif

#define HSM_MAX_DATA 8000

enum hsm_op {
    HSM_OP_GET_PUB    = 1,   /* data out: public PEM of key                     (no ability) */
    HSM_OP_SIGN       = 2,   /* data in: message (<= HSM_MAX_DATA); out: hybrid sig   */
    HSM_OP_KEM_DECAPS = 3,   /* data in: hybrid KEM ciphertext; out: 32-byte key       */
    HSM_OP_LIST       = 4,   /* data out: JSON inventory                         (no ability) */
};

/* Keys held by hsmd. Each private-key operation needs its own custom ability. */
enum hsm_key {
    HSM_KEY_VEHICLE   = 0,   /* hybrid sig: uplink session auth        ability hsm/sign-uplink    */
    HSM_KEY_INTEGRITY = 1,   /* hybrid sig: file-integrity baseline    ability hsm/sign-integrity */
    HSM_KEY_EVIDENCE  = 2,   /* hybrid sig: incident evidence reports  ability hsm/sign-evidence  */
    HSM_KEY_KEM       = 3,   /* hybrid KEM: downlink decapsulation     ability hsm/kem-decaps     */
    HSM_KEY_COUNT
};

struct hsm_msg {
    uint32_t op;
    uint32_t key;
    int32_t  status;         /* 0 or errno (EPERM = missing ability) */
    uint32_t len;            /* bytes valid in data */
    uint8_t  data[HSM_MAX_DATA];
};

#ifdef __QNXNTO__
#define DCMD_HSM_CALL __DIOTF(_DCMD_MISC, 0x51, struct hsm_msg)
#endif

#endif
