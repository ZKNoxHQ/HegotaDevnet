// ETHSHRINCS (scheme 6): SHRINCS (draft BIP, shrincs-bip v0.2.0) with Keccak-256 instead of SHA-256, verified on
// chain by ZKNOX_ethshrincs (KECCAK256 opcode, ~26.6k gas for the first stateful signature instead of ~67.3k).
// Software signer on the noble-post-quantum fork vendored in ./vendor/noble-ethshrincs (export `ethshrincs`);
// sdk/src/shrincs.ts with SHRINCS_KECCAK is a second, independent implementation (byte-for-byte equal).
//
// STATE: same rules as shrincsSigner. A stateful leaf must never sign twice: the next counter is committed to the
// store BEFORE the signature that uses the current one; without a store, every signature is stateless (5,777 B).
import { ethshrincs } from "./vendor/noble-ethshrincs/ethshrincs.js";
import { assertLen } from "./bytes.js";
import { shrincsLeafSelect, type ShrincsSignerOptions, type ShrincsStructure } from "./shrincs.js";
import type { PQSigner } from "./types.js";

export { ethshrincs as nobleEthshrincs };

/** ETHSHRINCS verification (noble fork): pk = pk_seed || sl_root || sf_root (48 B), empty context. */
export function ethshrincsVerify(pk: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    return ethshrincs.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

/** ETHSHRINCS key from a 48-byte seed (sk_seed || sk_prf || pk_seed), as shrincsKeygen. */
export function ethshrincsKeygen(seed: Uint8Array, structure: ShrincsStructure): { publicKey: Uint8Array; secretKey: Uint8Array } {
  assertLen(seed, 48, "ETHSHRINCS seed");
  return ethshrincs.keygen(seed, { shape: structure.shape === 1 ? "balanced" : "unbalanced", depth: structure.depth });
}

/**
 * Software ETHSHRINCS signer (noble fork). Default tree: unbalanced, depth 32 (33 stateful signatures, 548 B for
 * the first, +16 B per signature), then stateless signatures (5,777 B). Stateful signatures only with
 * `opts.state`; without it, every signature is stateless (safe, larger).
 */
export function ethshrincsSigner(seed: Uint8Array, opts: ShrincsSignerOptions = {}): PQSigner & {
  structure: ShrincsStructure;
  secretKey: Uint8Array;
} {
  const structure: ShrincsStructure = { shape: opts.shape ?? 0, depth: opts.depth ?? 32 };
  if (structure.depth < 1 || structure.depth > (structure.shape === 0 ? 32 : 16)) throw new Error(`ETHSHRINCS: depth ${structure.depth} out of range`);
  const { publicKey, secretKey } = ethshrincsKeygen(seed, structure);
  const state = opts.state;
  let queue: Promise<unknown> = Promise.resolve();
  return {
    scheme: "ethshrincs",
    kind: "software",
    structure,
    secretKey,
    async getPublicKey() {
      return Uint8Array.from(publicKey);
    },
    signHash(hash: Uint8Array) {
      assertLen(hash, 32, "hash");
      const run = queue.then(async () => {
        const ctr = opts.stateless || !state ? undefined : await state.load();
        if (ctr !== undefined && shrincsLeafSelect(structure, ctr)) {
          await state!.save(ctr + 1);
          opts.onSign?.(ctr);
          return ethshrincs.sign(hash, secretKey, { stateCounter: ctr });
        }
        opts.onSign?.(undefined);
        return ethshrincs.sign(hash, secretKey);
      });
      queue = run.catch(() => undefined);
      return run;
    },
  };
}
