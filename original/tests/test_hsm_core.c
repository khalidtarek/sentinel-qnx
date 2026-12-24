#include "hsm_core.h"
#include "sq_crypto.h"
#include "sq_common.h"
#include "sq_test.h"
#include <errno.h>
#include <string.h>

static int allow_vehicle_only(void *ctx, int key) { return key == HSM_KEY_VEHICLE; }

int main(void) {
    sq_state_set_dir("t_hsm_state");
    CHECK(hsm_core_init("t_hsm_keys") == 0);
    hsm_caller uplink = { .pid = 10, .uid = 100, .name = "uplinkd", .has_ability = allow_vehicle_only };
    hsm_caller advisor = { .pid = 11, .uid = 200, .name = "advisor", .has_ability = NULL };
    static struct hsm_msg m;

    memset(&m, 0, sizeof m); m.op = HSM_OP_GET_PUB; m.key = HSM_KEY_VEHICLE;
    hsm_core_handle(&advisor, &m); CHECK(m.status == 0 && m.len > 100);
    sq_sigkey pub; CHECK(sq_sigkey_from_pub_pem(&pub, (char *)m.data, m.len) == 0);

    memset(&m, 0, sizeof m); m.op = HSM_OP_SIGN; m.key = HSM_KEY_VEHICLE; m.len = 5; memcpy(m.data, "hello", 5);
    hsm_core_handle(&uplink, &m); CHECK(m.status == 0);
    CHECK(sq_hybrid_verify(&pub, (uint8_t *)"hello", 5, m.data, m.len, NULL) == 1);

    /* advisor has no abilities: every private-key op is EPERM */
    memset(&m, 0, sizeof m); m.op = HSM_OP_SIGN; m.key = HSM_KEY_VEHICLE; m.len = 5; memcpy(m.data, "evil!", 5);
    hsm_core_handle(&advisor, &m); CHECK(m.status == EPERM && m.len == 0);
    /* uplinkd may not use the integrity key */
    memset(&m, 0, sizeof m); m.op = HSM_OP_SIGN; m.key = HSM_KEY_INTEGRITY; m.len = 1;
    hsm_core_handle(&uplink, &m); CHECK(m.status == EPERM);
    /* wrong op for key type */
    memset(&m, 0, sizeof m); m.op = HSM_OP_SIGN; m.key = HSM_KEY_KEM; m.len = 1;
    hsm_core_handle(&uplink, &m); CHECK(m.status == EINVAL);
    memset(&m, 0, sizeof m); m.op = HSM_OP_LIST;
    hsm_core_handle(&advisor, &m); CHECK(m.status == 0 && strstr((char *)m.data, "ML-DSA-65"));
    /* restart keeps the same identity */
    hsm_core_shutdown(); CHECK(hsm_core_init("t_hsm_keys") == 0);
    memset(&m, 0, sizeof m); m.op = HSM_OP_SIGN; m.key = HSM_KEY_VEHICLE; m.len = 5; memcpy(m.data, "hello", 5);
    hsm_core_handle(&uplink, &m); CHECK(sq_hybrid_verify(&pub, (uint8_t *)"hello", 5, m.data, m.len, NULL) == 1);
    /* containment wall got the denials */
    size_t n; unsigned char *w = sq_read_file("t_hsm_state/containment.jsonl", &n);
    CHECK(w && strstr((char *)w, "hsm_denied"));
    TEST_END();
}
