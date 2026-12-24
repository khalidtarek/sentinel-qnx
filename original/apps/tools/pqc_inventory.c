/* pqc-inventory - which keys exist on the vehicle, who holds them, and
 * whether they survive a (simulated) Q-day. Reads hsmd's inventory, crypto.json
 * and the OTA vendor public key. Requirement INV-1. Runs on the vehicle.
 *
 *   pqc-inventory [-k /mydata/sentinel/etc/ota_vendor.pub] [-s state_dir] [--json] */
#include "hsm_client.h"
#include "sq_common.h"
#include "sq_crypto.h"

/* string value of a JSON item, or dflt (portable stand-in for GNU "?:") */
static const char *sv(const cJSON *it, const char *dflt) { const char *v = cJSON_GetStringValue(it); return v ? v : dflt; }
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void row(int json, cJSON *arr, const char *key, const char *alg, const char *owner, const char *ability, const char *status) {
    if (json) {
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "key", key); cJSON_AddStringToObject(o, "algorithm", alg); cJSON_AddStringToObject(o, "owner", owner);
        cJSON_AddStringToObject(o, "ability", ability); cJSON_AddStringToObject(o, "quantum", status); cJSON_AddItemToArray(arr, o);
    } else printf("%-22s %-24s %-22s %-20s %s\n", key, alg, owner, ability, status);
}

int main(int argc, char **argv) {
    const char *vendor = "/mydata/sentinel/etc/ota_vendor.pub"; int json = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-k") && i + 1 < argc) vendor = argv[++i];
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) sq_state_set_dir(argv[++i]);
        else if (!strcmp(argv[i], "--json")) json = 1;
        else { fprintf(stderr, "usage: pqc-inventory [-k vendor.pub] [-s state_dir] [--json]\n"); return 2; }
    }
    sq_log_init("pqc-inventory");
    cJSON *arr = cJSON_CreateArray();
    if (!json) printf("%-22s %-24s %-22s %-20s %s\n%s\n", "KEY", "ALGORITHM", "HELD BY", "ABILITY NEEDED", "AFTER Q-DAY",
                      "--------------------------------------------------------------------------------------------------------");
    char inv[HSM_MAX_DATA + 1];
    int rc = hsm_list(inv, sizeof inv);
    cJSON *h = rc ? NULL : cJSON_Parse(inv), *k;
    cJSON *keys = h ? cJSON_GetObjectItem(h, "keys") : NULL;
    if (!keys && h && cJSON_IsArray(h)) keys = h;
    cJSON_ArrayForEach(k, keys) {
        char kn[64]; snprintf(kn, sizeof kn, "hsm:%s", sv(cJSON_GetObjectItem(k, "name"), "?"));
        row(json, arr, kn, sv(cJSON_GetObjectItem(k, "alg"), "?"), "hsmd (/dev/hsm)",
            sv(cJSON_GetObjectItem(k, "ability"), "-"), "safe (hybrid)");
    }
    if (rc) row(json, arr, "hsm:*", "?", "hsmd unreachable", "-", strerror(rc));
    cJSON_Delete(h);

    sq_sigkey v;
    if (!sq_sigkey_load(&v, vendor, 0)) {
        char *pem = sq_sigkey_pub_pem(&v); char fp[17]; sq_fingerprint(pem, fp); free(pem); sq_sigkey_free(&v);
        char kn[64]; snprintf(kn, sizeof kn, "ota_vendor.pub %.8s", fp);
        row(json, arr, kn, "Ed25519+ML-DSA-65", "otad (verify only)", "-", "safe (hybrid, AND)");
    } else row(json, arr, "ota_vendor.pub", "?", "missing", "-", vendor);

    char p[512]; snprintf(p, sizeof p, "%s/crypto.json", sq_state_dir());
    unsigned char *b = sq_read_file(p, NULL); cJSON *c = b ? cJSON_Parse((char *)b) : NULL, *ch; free(b);
    cJSON *chans = c ? cJSON_GetObjectItem(c, "channels") : NULL;
    cJSON_ArrayForEach(ch, chans) {
        const char *mode = cJSON_GetStringValue(cJSON_GetObjectItem(ch, "mode"));
        int legacy = mode && !strcmp(mode, "legacy");
        row(json, arr, sv(cJSON_GetObjectItem(ch, "name"), "channel"), sv(cJSON_GetObjectItem(ch, "kem"), "?"),
            "uplinkd (session key)", "-", legacy ? "BROKEN: recorded traffic readable" : "safe (hybrid KEM)");
    }
    cJSON_Delete(c);
    row(json, arr, "sshd host key", "Ed25519 (SDP OpenSSH)", "sshd", "-", "vulnerable: classical only (out of scope)");
    if (json) { char *s = cJSON_Print(arr); printf("%s\n", s); free(s); }
    cJSON_Delete(arr);
    return 0;
}
