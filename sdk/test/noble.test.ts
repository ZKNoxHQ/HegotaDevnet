import { describe, expect, it } from "vitest";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { falcon1024 } from "@noble/post-quantum/falcon.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { nobleSigner, toVerifierPk, toVerifierSig, pkHash, falconDecodeSig, falconEncodeSig, bytesToHex } from "../src/index.js";

const hash = keccak_256(new TextEncoder().encode("round trip"));

describe("nobleSigner ML-DSA-65", () => {
  it("signs the 32-byte hash, pure FIPS 204, empty context; noble verifies", async () => {
    const s = nobleSigner("mldsa65");
    expect(s.scheme).toBe("mldsa65");
    expect(s.kind).toBe("noble");
    const pk = await s.getPublicKey();
    expect(pk.length).toBe(1952);
    const sig = await s.signHash(hash);
    expect(sig.length).toBe(3309);
    expect(ml_dsa65.verify(sig, hash, pk)).toBe(true);
    expect(ml_dsa65.verify(sig, hash, pk, { context: new Uint8Array([0]) })).toBe(false);
    const other = hash.slice();
    other[0] ^= 1;
    expect(ml_dsa65.verify(sig, other, pk)).toBe(false);
    expect(toVerifierPk("mldsa65", pk).length).toBe(38112);
    expect(toVerifierSig("mldsa65", sig)).toEqual(sig);
  });
  it("is reproducible from a seed (deterministic option)", async () => {
    const seed = new Uint8Array(32).fill(7);
    const a = nobleSigner("mldsa65", seed, { deterministic: true });
    const b = nobleSigner("mldsa65", seed, { deterministic: true });
    expect(await a.getPublicKey()).toEqual(await b.getPublicKey());
    expect(await a.signHash(hash)).toEqual(await b.signHash(hash));
    // hedged by default
    const c = nobleSigner("mldsa65", seed);
    expect(await c.signHash(hash)).not.toEqual(await c.signHash(hash));
  });
  it("rejects bad seeds and hashes", async () => {
    expect(() => nobleSigner("mldsa65", new Uint8Array(31))).toThrow();
    await expect(nobleSigner("mldsa65").signHash(new Uint8Array(33))).rejects.toThrow();
  });
});

describe("nobleSigner Falcon-1024", () => {
  it("Round 3 signature of the 32-byte hash; noble verifies; decodes to salt + s2", async () => {
    const s = nobleSigner("falcon1024");
    const pk = await s.getPublicKey();
    expect(pk.length).toBe(1793);
    expect(pk[0]).toBe(0x0a);
    const sig = await s.signHash(hash);
    expect(sig[0]).toBe(0x3a);
    expect(falcon1024.verify(sig, hash, pk)).toBe(true);
    const { salt, s2 } = falconDecodeSig(sig);
    expect(salt.length).toBe(40);
    expect(falconEncodeSig(salt, s2)).toEqual(sig); // canonical re-encoding
    const vs = toVerifierSig("falcon1024", sig);
    expect(vs.length).toBe(2088);
    expect(vs.subarray(0, 40)).toEqual(salt);
    expect(toVerifierPk("falcon1024", pk).length).toBe(2048);
    expect(pkHash(toVerifierPk("falcon1024", pk))).toBe(bytesToHex(keccak_256(toVerifierPk("falcon1024", pk))));
  });
  it("is reproducible from a 48-byte seed", async () => {
    const seed = new Uint8Array(48).fill(9);
    const a = nobleSigner("falcon1024", seed, { deterministic: true });
    const b = nobleSigner("falcon1024", seed, { deterministic: true });
    expect(await a.getPublicKey()).toEqual(await b.getPublicKey());
    expect(await a.signHash(hash)).toEqual(await b.signHash(hash));
    expect(() => nobleSigner("falcon1024", new Uint8Array(32))).toThrow();
  });
});
