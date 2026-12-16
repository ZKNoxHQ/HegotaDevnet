/* Host harness of the device core: keygen / sign, hex in, hex out. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shrincs.h"

static int unhex(const char *h, uint8_t *o, size_t max) {
    size_t n = strlen(h) / 2;
    if (n > max) return -1;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (uint8_t) v; }
    return (int) n;
}
static void hex(const uint8_t *d, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", d[i]); printf("\n"); }

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: %s keygen|sign seed48hex shape depth [ctr|-1 msghex]\n", argv[0]); return 2; }
    uint8_t seed[48], msg[1024], pk[48];
    static uint8_t sig[SHRINCS_SL_SIG_SIZE + 70000];
    if (unhex(argv[2], seed, 48) != 48) return 2;
    shrincs_key_t k;
    if (!shrincs_key_init(&k, seed, (uint8_t) atoi(argv[3]), (uint8_t) atoi(argv[4]))) { fprintf(stderr, "bad structure\n"); return 3; }
    shrincs_compute_sl_root(&k);
    shrincs_compute_sf_root(&k);
    shrincs_public_key(&k, pk);
    if (!strcmp(argv[1], "keygen")) { hex(pk, 48); return 0; }
    if (argc < 7) return 2;
    long ctr = atol(argv[5]);
    int ml = unhex(argv[6], msg, sizeof msg);
    size_t n = ctr < 0 ? shrincs_sign_sl(&k, msg, ml, NULL, 0, NULL, sig)
                       : shrincs_sign_sf(&k, (uint32_t) ctr, msg, ml, NULL, 0, sig);
    if (!n) { fprintf(stderr, "sign failed\n"); return 4; }
    hex(sig, n);
    return 0;
}
