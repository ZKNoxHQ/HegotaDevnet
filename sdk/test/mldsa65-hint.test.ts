// Hints of the hinted DFQ65 verifiers against hinted/hint.mjs of ETHDILITHIUM (fixtures/mldsa65_hints.json).
import { readFileSync } from "node:fs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes, hybridSoftSigner, mldsa65Hint, MLDSA65P_SIG_BYTES, nobleSigner, toVerifierSig, withMldsa65Hint } from "../src/index.js";

const ref = JSON.parse(readFileSync(new URL("./fixtures/mldsa65_hints.json", import.meta.url), "utf8")) as {
  vectors: { seed: number; hash: string; sig: string; hint: string }[];
};

describe("ML-DSA-65p hint", () => {
  it("equals the reference tool", () => {
    for (const v of ref.vectors) {
      const { publicKey } = ml_dsa65.keygen(new Uint8Array(32).fill(v.seed));
      expect(bytesToHex(mldsa65Hint(publicKey, hexToBytes(v.hash), hexToBytes(v.sig)))).toBe(v.hint);
    }
  });
  it("every mldsa65p signer returns signature || hint; mldsa65 signers are unchanged", async () => {
    const hash = new Uint8Array(32).fill(5);
    for (const s of [nobleSigner("mldsa65p", new Uint8Array(32).fill(1)), await hybridSoftSigner(new Uint8Array(64).fill(2), "mldsa65p")]) {
      const pk = await s.getPublicKey();
      const out = toVerifierSig("mldsa65p", await s.signHash(hash));
      expect(out.length).toBe(MLDSA65P_SIG_BYTES);
      const sig = out.slice(0, 3309);
      expect(ml_dsa65.verify(sig, hash, pk)).toBe(true);
      expect(out.slice(3309)).toEqual(mldsa65Hint(pk, hash, sig));
    }
    const plain = nobleSigner("mldsa65", new Uint8Array(32).fill(1));
    const raw = await plain.signHash(hash);
    expect(raw.length).toBe(3309);
    expect((await withMldsa65Hint(plain).signHash(hash)).length).toBe(MLDSA65P_SIG_BYTES);
    expect(() => toVerifierSig("mldsa65p", raw)).toThrow(/hint/); // a missing hint never reaches the chain
  });
  it("throws on an invalid signature, another hash or another key", async () => {
    const v = ref.vectors[0];
    const { publicKey } = ml_dsa65.keygen(new Uint8Array(32).fill(v.seed));
    const [hash, sig] = [hexToBytes(v.hash), hexToBytes(v.sig)];
    for (const at of [0, 100, 3300, 3308]) {
      const bad = sig.slice();
      bad[at] ^= 1;
      expect(() => mldsa65Hint(publicKey, hash, bad)).toThrow(/not valid/);
    }
    expect(() => mldsa65Hint(publicKey, new Uint8Array(32), sig)).toThrow(/not valid/);
    expect(() => mldsa65Hint(ml_dsa65.keygen(new Uint8Array(32).fill(99)).publicKey, hash, sig)).toThrow(/not valid/);
    expect(() => mldsa65Hint(publicKey, hash, sig.slice(1))).toThrow();
  });
});
