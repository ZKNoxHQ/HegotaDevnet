import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { falcon1024 } from "@noble/post-quantum/falcon.js";
import { assertLen } from "./bytes.js";
import { withMldsa65Hint } from "./mldsa65hint.js";
import type { PQSigner, Scheme } from "./types.js";

export interface NobleSignerOptions {
  /**
   * Deterministic signatures (tests, vectors). ML-DSA-65: rnd = 0^32 (FIPS 204 deterministic variant).
   * Falcon-1024: noble's Deterministic Falcon (fixed salt). Default false: hedged / random.
   */
  deterministic?: boolean;
}

/** Key seed sizes: ML-DSA-65 xi = 32 bytes, Falcon-1024 = 48 bytes (noble keygen seed). */
export const NOBLE_SEED_BYTES: Record<Exclude<Scheme, "hss">, number> = { mldsa65: 32, falcon1024: 48, shrincs: 48, mldsa65p: 32, ethshrincs: 48 };

/**
 * Software signer on @noble/post-quantum 0.8.0. `seed` gives a reproducible key (32 B for ML-DSA-65,
 * 48 B for Falcon-1024); random otherwise. The secret key stays in the closure.
 */
export function nobleSigner(scheme: Scheme, seed?: Uint8Array, opts: NobleSignerOptions = {}): PQSigner {
  if (seed !== undefined) assertLen(seed, (NOBLE_SEED_BYTES as Record<string, number>)[scheme], `${scheme} seed`);
  if (scheme === "mldsa65" || scheme === "mldsa65p") {
    const { publicKey, secretKey } = ml_dsa65.keygen(seed);
    const signer: PQSigner = {
      scheme,
      kind: "noble",
      async getPublicKey() {
        return Uint8Array.from(publicKey);
      },
      async signHash(hash: Uint8Array) {
        assertLen(hash, 32, "hash");
        // pure FIPS 204, empty context: M' = 0x00 || 0x00 || hash
        return ml_dsa65.sign(hash, secretKey, {
          context: new Uint8Array(0),
          ...(opts.deterministic ? { extraEntropy: false as const } : {}),
        });
      },
    };
    return scheme === "mldsa65p" ? withMldsa65Hint(signer) : signer;
  }
  if (scheme === "falcon1024") {
    const { publicKey, secretKey } = falcon1024.keygen(seed);
    return {
      scheme,
      kind: "noble",
      async getPublicKey() {
        return Uint8Array.from(publicKey); // NIST 1793 bytes, header 0x0A
      },
      async signHash(hash: Uint8Array) {
        assertLen(hash, 32, "hash");
        // Round 3: c = HashToPoint(SHAKE256(salt || hash)); detached compressed 0x3A || salt || comp(s2)
        return falcon1024.sign(hash, secretKey, opts.deterministic ? { extraEntropy: false } : {});
      },
    };
  }
  if (scheme === "shrincs")
    throw new Error("SHRINCS is stateful: use shrincsSigner(seed, { state }) with a persistent state store");
  if (scheme === "ethshrincs")
    throw new Error("ETHSHRINCS is stateful: use ethshrincsSigner(seed, { state }) with a persistent state store");
  throw new Error(`unknown scheme ${scheme as string}`);
}
