#ifndef HSM_CORE_H
#define HSM_CORE_H
#include "hsm_proto.h"

typedef struct {
    int   pid;
    int   uid;
    char  name[64];                                  /* caller executable, for the log */
    void *ctx;                                       /* transport context */
    int (*has_ability)(void *ctx, int key);          /* 1 = allowed */
} hsm_caller;

struct hsm_key_info { const char *name, *ability, *alg, *purpose; int is_kem; };
extern const struct hsm_key_info hsm_keys[HSM_KEY_COUNT];

/* load keys from dir, generating any that are missing. 0 on success. */
int  hsm_core_init(const char *keydir);
void hsm_core_handle(const hsm_caller *c, struct hsm_msg *m);
void hsm_core_shutdown(void);
#endif
