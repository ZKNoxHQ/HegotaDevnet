/* SHRINCS seed of a slot: SLIP-10 ed25519 node of the HARD-CODED path
 * m/44'/9005'/0'/0'/slot' with the HMAC key "SHRINCS seed" (in place of
 * "ed25519 seed"), then
 *   seed48 = SHA-256("ZKNOX-SHRINCS" || 0x00 || k || c) || SHA-256("ZKNOX-SHRINCS" || 0x01 || k || c)[0:16]
 * with (k, c) the node's private key and chain code. seed48 = sk_seed || sk_prf || pk_seed. */
#include <string.h>
#include "os.h"
#include "cx.h"
#include "derive.h"
#include "shrincs/sh_sha256.h"

int shrincs_derive_seed(uint8_t slot, uint8_t seed48[48]) {
    static const uint8_t modifier[] = "SHRINCS seed";
    static const uint8_t label[] = "ZKNOX-SHRINCS";
    uint8_t priv[64]; /* the syscall writes up to 64 bytes; SLIP-10 k = priv[0:32] */
    uint8_t node[64]; /* k || c */
    uint8_t h[32];
    uint32_t path[5] = {44u | 0x80000000u, 9005u | 0x80000000u, 0x80000000u, 0x80000000u,
                        (uint32_t) slot | 0x80000000u};
    if (os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10, CX_CURVE_Ed25519, path, 5, priv, node + 32,
                                           (unsigned char *) modifier, sizeof(modifier) - 1) != CX_OK) {
        explicit_bzero(priv, sizeof priv);
        explicit_bzero(node, sizeof node);
        return 0;
    }
    memcpy(node, priv, 32);
    explicit_bzero(priv, sizeof priv);
    for (uint8_t i = 0; i < 2; i++) {
        sh_sha256_t s;
        sh_sha256_init(&s);
        sh_sha256_update(&s, label, sizeof(label) - 1);
        sh_sha256_update(&s, &i, 1);
        sh_sha256_update(&s, node, 64);
        sh_sha256_final(&s, h);
        memcpy(seed48 + 32 * i, h, i == 0 ? 32 : 16);
    }
    explicit_bzero(node, sizeof node);
    explicit_bzero(h, sizeof h);
    return 1;
}
