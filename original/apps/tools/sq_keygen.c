/* sq-keygen - make hybrid key pairs on the laptop (private keys never go in git).
 *
 *   sq-keygen sig <name>     -> <name>.key (0600, Ed25519+ML-DSA-65) + <name>.pub
 *   sq-keygen kem <name>     -> <name>.key (0600, X25519+ML-KEM-768)  + <name>.pub */
#include "sq_common.h"
#include "sq_crypto.h"
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[1], "sig") && strcmp(argv[1], "kem"))) {
        fprintf(stderr, "usage: sq-keygen sig|kem <name>\n"); return 2;
    }
    char priv[512], pub[512];
    snprintf(priv, sizeof priv, "%s.key", argv[2]); snprintf(pub, sizeof pub, "%s.pub", argv[2]);
    int rc;
    if (!strcmp(argv[1], "sig")) {
        sq_sigkey k; if (sq_sigkey_generate(&k)) { fprintf(stderr, "keygen failed\n"); return 1; }
        rc = sq_sigkey_save(&k, priv, pub); sq_sigkey_free(&k);
    } else {
        sq_kemkey k; if (sq_kemkey_generate(&k)) { fprintf(stderr, "keygen failed\n"); return 1; }
        rc = sq_kemkey_save(&k, priv, pub); sq_kemkey_free(&k);
    }
    if (rc) { fprintf(stderr, "cannot write %s / %s\n", priv, pub); return 1; }
    printf("wrote %s (private, keep off git) and %s\n", priv, pub);
    return 0;
}
