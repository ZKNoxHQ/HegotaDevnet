import { concat, keccak256, toBytes } from "viem";

/** Octets pseudo-aléatoires déterministes (keccak en mode compteur). Pour le mock seulement. */
export function expand(seed: Uint8Array, tag: string, length: number): Uint8Array {
  const out = new Uint8Array(length);
  const base = concat([toBytes(tag), seed]);
  for (let i = 0, off = 0; off < length; i++, off += 32) {
    const block = keccak256(concat([base, toBytes(i, { size: 4 })]), "bytes");
    out.set(block.subarray(0, Math.min(32, length - off)), off);
  }
  return out;
}
