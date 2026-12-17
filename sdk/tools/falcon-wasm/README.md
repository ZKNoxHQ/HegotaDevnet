# Falcon-1024 of the HybridSigner Ledger app, for the software signer

HybridSigner derives a Falcon-1024 key with `fndsa_keygen_seeded_temp(10, seed32)` (Pornin's c-fn-dsa-alt core),
seed32 = SLIP-10 ed25519-mode key of the hardened path with the HMAC key `"Falcon-1024 seed"`. noble's
`falcon1024.keygen(seed)` expands the seed differently (another key), and the FN-DSA signing-key bytes are not
the NIST secret-key layout noble reads. So this folder compiles the device code itself
(unchanged C files of HybridSigner `src/crypto/falcon/`, same defines as its Makefile: `FNDSA_FALCON_R3=1
FNDSA_SAMPLER_PROTECT=1`) to WebAssembly: the browser gets the SAME key and the same signer as the Ledger.

- `hs_falcon_wasm.c`: entry points, same calls and decoding as HybridSigner `src/signers/pq_falcon.c`.
- `shim.c`, `inc/string.h`: memcpy/memset/memmove/memcmp and `__multi3` for the freestanding wasm32 build;
  `fndsa_sysrng` always fails (only seeded functions are called; the 40-byte nonce comes from the host RNG).
- `./build.sh` regenerates `sdk/src/vendor/falcon-wasm.ts` (clang + wasm-ld 18 here). Test: `npx vitest run
  test/hybrid-soft.test.ts` (key of the "yellow x 12" phrase = ZKNOX-HW-FALCON / HybridSigner vector).

Licences : fichiers `fndsa/` du domaine public (c-fn-dsa-alt, Thomas Pornin) tels que repris dans HybridSigner
(Apache-2.0) ; `hs_falcon_wasm.c` reprend la logique de `src/signers/pq_falcon.c` de HybridSigner (Apache-2.0).
