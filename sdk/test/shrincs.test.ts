// SHRINCS software signer: byte-for-byte against the reference implementation (vectors/shrincs_vectors.json,
// generated with SHRINCS/shrincs-bip impl/shrincs.py), state handling, verifier.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import {
  shrincsKeygen,
  shrincsSignStateful,
  shrincsSignStateless,
  shrincsVerify,
  shrincsSigner,
  memoryShrincsState,
  shrincsLeafDepth,
  shrincsSfSigBytes,
  toVerifierPk,
  toVerifierSig,
  hexToBytes,
  bytesToHex,
} from "../src/index.js";

const V = JSON.parse(readFileSync(new URL("../vectors/shrincs_vectors.json", import.meta.url), "utf8")).vectors as {
  seed: string;
  shape: 0 | 1;
  depth: number;
  pk: string;
  sigs: { ctr: number | null; msg: string; sig: string }[];
}[];
const h = (s: string) => hexToBytes(s.startsWith("0x") ? s : `0x${s}`);

describe("SHRINCS vs the reference implementation", () => {
  for (const v of V) {
    it(`shape ${v.shape} depth ${v.depth}: key and signatures`, () => {
      const { publicKey, secretKey } = shrincsKeygen(h(v.seed), { shape: v.shape, depth: v.depth });
      expect(bytesToHex(publicKey).slice(2)).toBe(v.pk);
      for (const s of v.sigs) {
        const sig = s.ctr === null ? shrincsSignStateless(secretKey, h(s.msg)) : shrincsSignStateful(secretKey, s.ctr, h(s.msg));
        expect(bytesToHex(sig).slice(2)).toBe(s.sig);
        expect(shrincsVerify(publicKey, h(s.msg), sig)).toBe(true);
        const bad = Uint8Array.from(sig);
        bad[bad.length - 1] ^= 1;
        expect(shrincsVerify(publicKey, h(s.msg), bad)).toBe(false);
        expect(shrincsVerify(publicKey, new Uint8Array(32), sig)).toBe(false);
      }
    });
  }
});

describe("shrincsSigner", () => {
  it("audit 2026-12-16: without a state store, two signers of one seed never share a stateful leaf", async () => {
    const seed = new Uint8Array(48).fill(7);
    const a = shrincsSigner(seed, { depth: 2 });
    const b = shrincsSigner(seed, { depth: 2 }); // "after a restart"
    const pk = await a.getPublicKey();
    const s1 = await a.signHash(new Uint8Array(32).fill(1));
    const s2 = await b.signHash(new Uint8Array(32).fill(2));
    expect(s1.length).toBe(5_777); // stateless only
    expect(s2.length).toBe(5_777);
    expect(shrincsVerify(pk, new Uint8Array(32).fill(1), s1)).toBe(true);
  });
  it("commits the counter before signing, then falls back to stateless", async () => {
    const seed = new Uint8Array(48).fill(7);
    const state = memoryShrincsState();
    const s = shrincsSigner(seed, { depth: 2, state });
    const pk = await s.getPublicKey();
    expect(toVerifierPk("ethshrincs", pk)).toEqual(pk);
    const lens: number[] = [];
    for (let i = 0; i < 4; i++) {
      const msg = new Uint8Array(32).fill(i);
      const sig = toVerifierSig("ethshrincs", await s.signHash(msg));
      expect(shrincsVerify(pk, msg, sig)).toBe(true);
      lens.push(sig.length);
    }
    expect(lens).toEqual([548, 564, 564, 5777]);
    expect(state.value()).toBe(3);
    expect(shrincsLeafDepth(new Uint8Array(564).fill(253))).toBe(2);
    expect(shrincsSfSigBytes(32)).toBe(548 + 31 * 16 + 3);
  });

  it("a state that fails to save prevents the signature", async () => {
    const s = shrincsSigner(new Uint8Array(48).fill(9), {
      depth: 1,
      state: { load: () => 0, save: () => Promise.reject(new Error("disk full")) },
    });
    await expect(s.signHash(new Uint8Array(32))).rejects.toThrow("disk full");
  });

  it("concurrent signHash calls never share a counter", async () => {
    const state = memoryShrincsState();
    const s = shrincsSigner(new Uint8Array(48).fill(3), { depth: 4, state });
    const sigs = await Promise.all([0, 1, 2].map((i) => s.signHash(new Uint8Array(32).fill(i))));
    expect(new Set(sigs.map((x) => x[0])).size).toBe(3); // three different leaf heights
    expect(state.value()).toBe(3);
  });
});
