/* Transport-independent HSM logic: key store, ability policy, operations, audit. */
#include "hsm_core.h"
#include "sq_crypto.h"
#include "sq_common.h"
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>

const struct hsm_key_info hsm_keys[HSM_KEY_COUNT] = {
    [HSM_KEY_VEHICLE]   = { "vehicle",   "hsm/sign-uplink",    "Ed25519+ML-DSA-65",  "uplink session authentication", 0 },
    [HSM_KEY_INTEGRITY] = { "integrity", "hsm/sign-integrity", "Ed25519+ML-DSA-65",  "file-integrity baseline",       0 },
    [HSM_KEY_EVIDENCE]  = { "evidence",  "hsm/sign-evidence",  "Ed25519+ML-DSA-65",  "incident evidence reports",     0 },
    [HSM_KEY_KEM]       = { "kem",       "hsm/kem-decaps",     "X25519+ML-KEM-768",  "downlink key exchange",         1 },
};

static sq_sigkey g_sig[HSM_KEY_COUNT];
static sq_kemkey g_kem;
static char *g_pub[HSM_KEY_COUNT];
static unsigned long g_count[HSM_KEY_COUNT], g_denied[HSM_KEY_COUNT];

static int load_or_gen(const char *dir, int i) {
    char priv[512], pub[512];
    snprintf(priv, sizeof priv, "%s/%s.key", dir, hsm_keys[i].name);
    snprintf(pub, sizeof pub, "%s/%s.pub", dir, hsm_keys[i].name);
    if (hsm_keys[i].is_kem) {
        if (sq_kemkey_load(&g_kem, priv, 1) != 0) {
            LOGI("generating %s key (%s)", hsm_keys[i].name, hsm_keys[i].alg);
            if (sq_kemkey_generate(&g_kem) || sq_kemkey_save(&g_kem, priv, pub)) return -1;
        }
        g_pub[i] = sq_kemkey_pub_pem(&g_kem);
    } else {
        if (sq_sigkey_load(&g_sig[i], priv, 1) != 0) {
            LOGI("generating %s key (%s)", hsm_keys[i].name, hsm_keys[i].alg);
            if (sq_sigkey_generate(&g_sig[i]) || sq_sigkey_save(&g_sig[i], priv, pub)) return -1;
        }
        g_pub[i] = sq_sigkey_pub_pem(&g_sig[i]);
    }
    return g_pub[i] ? 0 : -1;
}

int hsm_core_init(const char *keydir) {
    if (sq_mkdirs(keydir, 0700)) { LOGE("cannot create %s", keydir); return -1; }
    chmod(keydir, 0700);
    for (int i = 0; i < HSM_KEY_COUNT; i++) if (load_or_gen(keydir, i)) { LOGE("key %s failed", hsm_keys[i].name); return -1; }
    LOGI("hsm ready: %d keys, %s", HSM_KEY_COUNT, sq_crypto_version());
    return 0;
}
void hsm_core_shutdown(void) {
    for (int i = 0; i < HSM_KEY_COUNT; i++) { if (!hsm_keys[i].is_kem) sq_sigkey_free(&g_sig[i]); free(g_pub[i]); g_pub[i] = NULL; }
    sq_kemkey_free(&g_kem);
}

static void publish(void) {
    cJSON *o = cJSON_CreateObject(), *a = cJSON_AddArrayToObject(o, "keys");
    for (int i = 0; i < HSM_KEY_COUNT; i++) {
        cJSON *k = cJSON_CreateObject(); char fp[17]; sq_fingerprint(g_pub[i], fp);
        cJSON_AddStringToObject(k, "name", hsm_keys[i].name);
        cJSON_AddStringToObject(k, "alg", hsm_keys[i].alg);
        cJSON_AddStringToObject(k, "ability", hsm_keys[i].ability);
        cJSON_AddStringToObject(k, "purpose", hsm_keys[i].purpose);
        cJSON_AddStringToObject(k, "fingerprint", fp);
        cJSON_AddStringToObject(k, "quantum", "hybrid (classical + PQC)");
        cJSON_AddNumberToObject(k, "ops", (double)g_count[i]);
        cJSON_AddNumberToObject(k, "denied", (double)g_denied[i]);
        cJSON_AddItemToArray(a, k);
    }
    cJSON_AddStringToObject(o, "holder", "hsmd (/dev/hsm)");
    sq_state_snapshot("hsm", o); cJSON_Delete(o);
}

static void reply_err(struct hsm_msg *m, int e) { m->status = e; m->len = 0; }

void hsm_core_handle(const hsm_caller *c, struct hsm_msg *m) {
    static const char *opn[] = { "?", "get_pub", "sign", "kem_decaps", "list" };
    const char *op = m->op <= HSM_OP_LIST ? opn[m->op] : "?";
    if (m->len > HSM_MAX_DATA) { reply_err(m, EINVAL); return; }

    if (m->op == HSM_OP_LIST) {
        cJSON *a = cJSON_CreateArray();
        for (int i = 0; i < HSM_KEY_COUNT; i++) {
            cJSON *k = cJSON_CreateObject(); char fp[17]; sq_fingerprint(g_pub[i], fp);
            cJSON_AddStringToObject(k, "name", hsm_keys[i].name); cJSON_AddStringToObject(k, "alg", hsm_keys[i].alg);
            cJSON_AddStringToObject(k, "ability", hsm_keys[i].ability); cJSON_AddStringToObject(k, "fingerprint", fp);
            cJSON_AddStringToObject(k, "purpose", hsm_keys[i].purpose);
            cJSON_AddItemToArray(a, k);
        }
        char *s = cJSON_PrintUnformatted(a); cJSON_Delete(a);
        size_t n = strlen(s); if (n >= HSM_MAX_DATA) n = HSM_MAX_DATA - 1;
        memcpy(m->data, s, n); m->data[n] = 0; m->len = (uint32_t)n; m->status = 0; free(s); return;
    }
    if (m->key >= HSM_KEY_COUNT) { reply_err(m, EINVAL); return; }
    int k = (int)m->key;

    if (m->op == HSM_OP_GET_PUB) {
        size_t n = strlen(g_pub[k]); if (n >= HSM_MAX_DATA) { reply_err(m, E2BIG); return; }
        memcpy(m->data, g_pub[k], n + 1); m->len = (uint32_t)n; m->status = 0; return;
    }

    /* private-key operations: the caller must hold the key's custom ability */
    int ok_op = (m->op == HSM_OP_SIGN && !hsm_keys[k].is_kem) || (m->op == HSM_OP_KEM_DECAPS && hsm_keys[k].is_kem);
    if (!ok_op) { reply_err(m, EINVAL); return; }
    if (!c->has_ability || !c->has_ability(c->ctx, k)) {
        g_denied[k]++;
        LOGW("DENY %s key=%s pid=%d uid=%d (%s): missing ability %s", op, hsm_keys[k].name, c->pid, c->uid, c->name, hsm_keys[k].ability);
        sq_wall_event("containment", "hsmd", "hsm_denied", "high",
                      "%s (pid %d) asked /dev/hsm to %s with key '%s' - denied, missing ability %s",
                      c->name, c->pid, op, hsm_keys[k].name, hsm_keys[k].ability);
        publish(); reply_err(m, EPERM); return;
    }
    if (m->op == HSM_OP_SIGN) {
        uint8_t sig[SQ_HYBRID_SIG_MAX]; size_t sl = sizeof sig;
        if (sq_hybrid_sign(&g_sig[k], m->data, m->len, sig, &sl)) { reply_err(m, EIO); return; }
        memcpy(m->data, sig, sl); m->len = (uint32_t)sl;
    } else {
        uint8_t key[32];
        if (sq_hybrid_decaps(&g_kem, m->data, m->len, key)) { reply_err(m, EBADMSG); return; }
        memcpy(m->data, key, 32); m->len = 32;
    }
    m->status = 0; g_count[k]++;
    LOGI("OK %s key=%s pid=%d (%s)", op, hsm_keys[k].name, c->pid, c->name);
    sq_wall_event("hsm", "hsmd", "hsm_op", "info", "%s used key '%s' for %s", c->name, hsm_keys[k].name, op);
    publish();
}
