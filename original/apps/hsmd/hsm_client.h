#ifndef HSM_CLIENT_H
#define HSM_CLIENT_H
#include <stddef.h>
#include <stdint.h>
#include "hsm_proto.h"
/* All return 0 or a positive errno (EPERM = caller lacks the key's ability). */
int hsm_call(struct hsm_msg *m);
int hsm_sign(int key, const void *msg, size_t len, uint8_t *sig, size_t *siglen);
int hsm_get_pub(int key, char *pem, size_t pemmax);
int hsm_kem_decaps(const uint8_t *ct, size_t ctlen, uint8_t key[32]);
int hsm_list(char *json, size_t max);
#endif
