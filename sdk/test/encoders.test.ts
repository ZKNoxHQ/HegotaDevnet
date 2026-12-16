import { describe, expect, it } from "vitest";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { falcon1024, falcon1024padded } from "@noble/post-quantum/falcon.js";
import {
  toVerifierPk,
  toVerifierSig,
  pkHash,
  hexToBytes,
  bytesToHex,
  nobleSigner,
  falconDecodeNistPk,
  falconEncodeNistPk,
  falconDecodeSig,
  falconEncodeSig,
  NOBLE_SEED_BYTES,
} from "../src/index.js";
import type { Scheme } from "../src/index.js";
import { fixture, vectors, wordsHex } from "./helpers.js";

describe("ML-DSA-65 verifierPk = publicKeyToBlob65 (ETHDILITHIUM perf/dot-kernels)", () => {
  it("matches the ecml-signer device vectors byte for byte", () => {
    const d = fixture("ecml_device_vectors.json");
    for (const v of d.vectors) {
      expect(bytesToHex(toVerifierPk("mldsa65", hexToBytes(v.pk)))).toBe(v.blob.toLowerCase());
      // the device signature is the verifierSig and verifies as pure FIPS 204 of the hash
      expect(ml_dsa65.verify(toVerifierSig("mldsa65", hexToBytes(v.sig)), hexToBytes(v.hash), hexToBytes(v.pk))).toBe(true);
    }
  });
  it("matches the 26 distinct keys of the ACVP / KAT vectors", () => {
    const d = fixture("ethdilithium_mldsa65_blobs.json");
    expect(d.keys.length).toBe(26);
    for (const k of d.keys) expect(bytesToHex(toVerifierPk("mldsa65", hexToBytes(k.pk)))).toBe(k.blob.toLowerCase());
  });
  it("rejects wrong lengths", () => {
    expect(() => toVerifierPk("mldsa65", new Uint8Array(1951))).toThrow();
    expect(() => toVerifierSig("mldsa65", new Uint8Array(3308))).toThrow();
  });
});

describe("Falcon-1024 verifierPk / verifierSig (ETHFALCON exp/pq-verifier-gas)", () => {
  const kat = fixture("ethfalcon_falcon1024_kat.json").kat;
  it("100 NIST KAT keys -> ntth (subring_key + pack_key) of test/falcon1024_vectors.json", () => {
    expect(kat.length).toBe(100);
    for (const v of kat) expect(bytesToHex(toVerifierPk("falcon1024", hexToBytes(v.pk)))).toBe(wordsHex(v.ntth));
  });
  it("100 NIST KAT signatures -> salt || compacted s2", () => {
    for (const v of kat) {
      expect(bytesToHex(toVerifierSig("falcon1024", hexToBytes(v.sig)))).toBe(v.salt + wordsHex(v.s2).slice(2));
      expect(falcon1024.verify(hexToBytes(v.sig), hexToBytes(v.msg), hexToBytes(v.pk))).toBe(true);
    }
  });
  it("Python reference (pythonref replay.py / gen_falcon_vectors.py) agrees on noble and Ledger vectors, norms accepted", () => {
    const py = fixture("falcon_pyref.json");
    const cross = vectors().falcon1024;
    expect(py.entries.length).toBe(cross.length);
    py.entries.forEach((e: any, i: number) => {
      expect(bytesToHex(toVerifierPk("falcon1024", hexToBytes(e.rawPk)))).toBe(e.verifierPk);
      e.signatures.forEach((s: any, j: number) => {
        expect(s.accepted).toBe(true);
        expect(bytesToHex(toVerifierSig("falcon1024", hexToBytes(cross[i].signatures[j].rawSig)))).toBe(s.verifierSig);
      });
    });
  });
  it("Ledger raw key (2048 B uint16 LE) and NIST key of the same h give the same verifierPk", () => {
    const pk = hexToBytes(kat[3].pk);
    const h = falconDecodeNistPk(pk);
    const le = new Uint8Array(2048);
    h.forEach((x, i) => {
      le[2 * i] = x & 0xff;
      le[2 * i + 1] = x >> 8;
    });
    expect(toVerifierPk("falcon1024", le)).toEqual(toVerifierPk("falcon1024", pk));
    expect(falconEncodeNistPk(h)).toEqual(pk);
    le[1] = 0xff; // coefficient >= q
    expect(() => toVerifierPk("falcon1024", le)).toThrow();
    expect(() => toVerifierPk("falcon1024", new Uint8Array(1792))).toThrow();
  });
  it("accepts the padded Round 3 format and rejects malformed signatures", async () => {
    const { secretKey, publicKey } = falcon1024padded.keygen(new Uint8Array(48).fill(3));
    const msg = new Uint8Array(32).fill(1);
    const padded = falcon1024padded.sign(msg, secretKey);
    expect(padded.length).toBe(1280);
    expect(falcon1024padded.verify(padded, msg, publicKey)).toBe(true);
    const vs = toVerifierSig("falcon1024", padded);
    const { salt, s2 } = falconDecodeSig(padded);
    const unpadded = falconEncodeSig(salt, s2)!;
    expect(falcon1024.verify(unpadded, msg, publicKey)).toBe(true);
    expect(toVerifierSig("falcon1024", unpadded)).toEqual(vs);
    expect(vs.subarray(0, 40)).toEqual(padded.subarray(1, 41));
    const bad = padded.slice();
    bad[0] = 0x2a;
    expect(() => toVerifierSig("falcon1024", bad)).toThrow();
    const trailing = new Uint8Array([...hexToBytes(kat[0].sig), 0]);
    expect(() => toVerifierSig("falcon1024", trailing)).toThrow();
    expect(() => falconDecodeSig(new Uint8Array(41).fill(0x3a))).toThrow();
  });
});

describe("vectors/cross_vectors.json", () => {
  const v = vectors();
  for (const scheme of ["mldsa65", "falcon1024"] as Scheme[]) {
    it(`${scheme}: noble entries are reproducible and every entry is consistent`, async () => {
      for (const e of v[scheme]) {
        const rawPk = hexToBytes(e.rawPk);
        const vpk = toVerifierPk(scheme, rawPk);
        expect(bytesToHex(vpk)).toBe(e.verifierPk);
        expect(pkHash(vpk)).toBe(e.pkHash);
        expect(vpk.length).toBe(v.sizes[scheme].verifierPk);
        if (e.signer === "noble") {
          expect(hexToBytes(e.seed).length).toBe(NOBLE_SEED_BYTES[scheme]);
          const s = nobleSigner(scheme, hexToBytes(e.seed), { deterministic: true });
          expect(bytesToHex(await s.getPublicKey())).toBe(e.rawPk);
          for (const x of e.signatures) expect(bytesToHex(await s.signHash(hexToBytes(x.hash)))).toBe(x.rawSig);
        }
        for (const x of e.signatures) {
          const raw = hexToBytes(x.rawSig);
          const vs = toVerifierSig(scheme, raw);
          expect(bytesToHex(vs)).toBe(x.verifierSig);
          expect(vs.length).toBe(v.sizes[scheme].verifierSig);
          const nistPk = scheme === "falcon1024" && rawPk.length === 2048 ? leToNist(rawPk) : rawPk;
          const ok = scheme === "mldsa65" ? ml_dsa65.verify(raw, hexToBytes(x.hash), rawPk) : falcon1024.verify(raw, hexToBytes(x.hash), nistPk);
          expect(ok).toBe(true);
        }
      }
    });
  }
});

function leToNist(le: Uint8Array): Uint8Array {
  const h = Array.from({ length: 1024 }, (_, i) => le[2 * i] | (le[2 * i + 1] << 8));
  return falconEncodeNistPk(h);
}
