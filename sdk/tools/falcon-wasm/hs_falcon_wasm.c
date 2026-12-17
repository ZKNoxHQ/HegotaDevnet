/* HybridSigner Falcon-1024 for the software signer (WebAssembly): the device's own keygen and signer.
   - hs_falcon1024_keygen(): seed (32 B) -> fgF (f | g | F, int8, 3n) || h (u16 LE, n), with the same
     fndsa_keygen_seeded_temp() call and decoding as HybridSigner src/signers/pq_falcon.c falcon_build().
   - hs_falcon1024_sign(): fgF + hash (32 B) + rnd (40 B) -> nonce (40) || s2 (i16 LE, n), as falcon_sign().
   Signing also runs here (the device signer, byte for byte the same code) rather than in noble. */
#include <stdint.h>
#include <stddef.h>
#include "fndsa.h"
#include "fndsa_inner.h"

#define LOGN 10
#define N (1u << LOGN)
#define KG_TMP (22u * N + 31u)
#define SG_TMP (20u * N + 31u)
static uint8_t tmp[KG_TMP + 32u];
static uint8_t sk[FNDSA_SIGN_KEY_SIZE(LOGN)];
static uint8_t vk[FNDSA_VRFY_KEY_SIZE(LOGN)];
static uint8_t seed_buf[32];
static uint8_t fgf_buf[3u * N];
static uint8_t hash_buf[32];
static uint8_t rnd_buf[40];
static uint8_t out[3u * N + 2u * N + 41u];

uint8_t *hs_seed_ptr(void) { return seed_buf; }
uint8_t *hs_fgf_ptr(void) { return fgf_buf; }
uint8_t *hs_hash_ptr(void) { return hash_buf; }
uint8_t *hs_rnd_ptr(void) { return rnd_buf; }
uint8_t *hs_out_ptr(void) { return out; }

static void wipe(void *p, size_t n) { volatile uint8_t *q = p; while (n--) *q++ = 0; }
static uint8_t *area(void) { return (uint8_t *) (((uintptr_t) tmp + 31) & ~(uintptr_t) 31); }

int hs_falcon1024_keygen(void) {
    int ok = 0;
    if (fndsa_keygen_seeded_temp(LOGN, seed_buf, 32, sk, vk, area(), KG_TMP)) {
        int8_t *f = (int8_t *) out, *g = f + N, *F = g + N;
        uint16_t h[N];
        unsigned nbits = fg_nbits(LOGN);
        size_t flen = (nbits << LOGN) >> 3;
        trim_i8_decode(LOGN, sk + 1, f, nbits);
        trim_i8_decode(LOGN, sk + 1 + flen, g, nbits);
        for (size_t i = 0; i < N; i++) F[i] = (int8_t) sk[1 + 2 * flen + i];
        mqpoly_decode(LOGN, vk + 1, h);
        mqpoly_ext_to_int(LOGN, h);
        mqpoly_ntt_to_int(LOGN, h);
        mqpoly_int_to_ext(LOGN, h);
        uint8_t *hp = out + 3u * N;
        for (size_t i = 0; i < N; i++) { hp[2 * i] = (uint8_t) h[i]; hp[2 * i + 1] = (uint8_t) (h[i] >> 8); }
        ok = 1;
    }
    wipe(sk, sizeof sk);
    wipe(tmp, sizeof tmp);
    wipe(seed_buf, sizeof seed_buf);
    return ok;
}

/* returns 40 + 2n on success (out = nonce || s2), 0 otherwise */
int hs_falcon1024_sign(void) {
    size_t r = fndsa_falcon_sign_seeded_temp(LOGN, (const int8_t *) fgf_buf, hash_buf, 32, rnd_buf, 40, out,
                                             41u + 2u * N, area(), SG_TMP);
    wipe(tmp, sizeof tmp);
    wipe(fgf_buf, sizeof fgf_buf);
    wipe(rnd_buf, sizeof rnd_buf);
    if (r != 41u + 2u * N) return 0;
    for (size_t i = 0; i < 40u + 2u * N; i++) out[i] = out[i + 1];
    return (int) (40u + 2u * N);
}
