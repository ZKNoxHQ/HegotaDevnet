import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  SHRINCS_KECCAK,
  bytesToHex,
  ethshrincsKeygen,
  ethshrincsSigner,
  ethshrincsVerify,
  hexToBytes,
  memoryShrincsState,
  nobleEthshrincs,
  shrincsKeygen,
  shrincsSignStateful,
  shrincsSignStateless,
  shrincsVerify,
} from "../src/index.js";

const seed = new Uint8Array(48).map((_, i) => (i * 37 + 11) & 255);
const msg = new Uint8Array(32).fill(7);

describe("ETHSHRINCS (SHRINCS with Keccak-256)", () => {
  it("noble fork and sdk/src/shrincs.ts (SHRINCS_KECCAK) agree byte for byte", () => {
    const n = ethshrincsKeygen(seed, { shape: 0, depth: 5 });
    const o = shrincsKeygen(seed, { shape: 0, depth: 5 }, SHRINCS_KECCAK);
    expect(bytesToHex(n.publicKey)).toBe(bytesToHex(o.publicKey));
    for (const ctr of [0, 1, 4, 5]) {
      const a = nobleEthshrincs.sign(msg, n.secretKey, { stateCounter: ctr });
      const b = shrincsSignStateful(o.secretKey, ctr, msg, undefined, SHRINCS_KECCAK);
      expect(bytesToHex(a)).toBe(bytesToHex(b));
      expect(ethshrincsVerify(o.publicKey, msg, a)).toBe(true);
    }
    const a = nobleEthshrincs.sign(msg, n.secretKey, { extraEntropy: false });
    const b = shrincsSignStateless(o.secretKey, msg, undefined, undefined, SHRINCS_KECCAK);
    expect(a.length).toBe(5777);
    expect(bytesToHex(a)).toBe(bytesToHex(b));
  });

  it("is a different key and signature family than SHRINCS (SHA-256)", () => {
    const e = shrincsKeygen(seed, { shape: 0, depth: 3 }, SHRINCS_KECCAK);
    const s = shrincsKeygen(seed, { shape: 0, depth: 3 });
    expect(bytesToHex(e.publicKey.subarray(0, 16))).toBe(bytesToHex(s.publicKey.subarray(0, 16))); // pk_seed
    expect(bytesToHex(e.publicKey)).not.toBe(bytesToHex(s.publicKey));
    const sig = shrincsSignStateful(s.secretKey, 0, msg);
    expect(shrincsVerify(s.publicKey, msg, sig)).toBe(true);
    expect(ethshrincsVerify(s.publicKey, msg, sig)).toBe(false);
  });

  it("accepts the vectors of contracts/test/EthShrincs.t.sol and rejects modified ones", () => {
    const v = JSON.parse(readFileSync(new URL("../../contracts/test/vectors/ethshrincs_vectors.json", import.meta.url), "utf8"));
    const pk = hexToBytes(v.verifierPk);
    for (const x of [...v.vectors, v.stateless]) {
      const h = hexToBytes(x.hash);
      const sig = hexToBytes(x.sig);
      expect(ethshrincsVerify(pk, h, sig)).toBe(true);
      expect(shrincsVerify(pk, h, sig, undefined, SHRINCS_KECCAK)).toBe(true);
      const bad = Uint8Array.from(sig);
      bad[bad.length - 1] ^= 1;
      expect(ethshrincsVerify(pk, h, bad)).toBe(false);
    }
  });

  it("signer: stateful with a store, then stateless; stateless only without a store", async () => {
    const st = memoryShrincsState();
    const s = ethshrincsSigner(seed, { depth: 2, state: st });
    expect(s.scheme).toBe("ethshrincs");
    const pk = await s.getPublicKey();
    const lens: number[] = [];
    for (let i = 0; i < 4; i++) {
      const sig = await s.signHash(msg);
      expect(ethshrincsVerify(pk, msg, sig)).toBe(true);
      lens.push(sig.length);
    }
    expect(lens).toEqual([548, 564, 564, 5777]);
    expect(st.value()).toBe(3);
    const free = ethshrincsSigner(seed, { depth: 2 });
    expect((await free.signHash(msg)).length).toBe(5777);
  });
});
