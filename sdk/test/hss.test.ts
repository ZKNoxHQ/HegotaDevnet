import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import {
  HSS,
  HssKey,
  HssExhaustedError,
  bytesToHex,
  hexToBytes,
  hssSignatureIndex,
  hssVerify,
  lmsVerify,
  memoryHssStore,
  softHssSigner,
  toVerifierPk,
  toVerifierSig,
} from "../src/index.js";
import { openHssKeystore } from "../src/node/hss-keystore.js";

export const records = (name: string) =>
  readFileSync(fileURLToPath(new URL(`../vectors/hss/${name}`, import.meta.url)), "utf8")
    .split(/\n\s*\n/)
    .map((b) =>
      Object.fromEntries(
        b
          .split("\n")
          .filter((l) => l.trim() && !l.startsWith("#"))
          .map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()]),
      ),
    )
    .filter((r) => Object.keys(r).length > 0) as Record<string, string>[];

const kat = records("card_kat.txt");
const KAT_SEED = hexToBytes(kat[0].seed);
const katMessage = (q: number) => {
  const r = kat.find((x) => Number(x.q) === q);
  return r ? hexToBytes(r.message) : new TextEncoder().encode(`message ${q}`);
};

describe("HSS verifier (RFC 8554, RFC 9858, NIST ACVP)", () => {
  for (const r of records("verify.txt")) {
    it(r.name, () => {
      const f = r.kind === "hss" ? hssVerify : lmsVerify;
      expect(f(hexToBytes(r.public_key), hexToBytes(r.message), hexToBytes(r.signature))).toBe(r.valid === "true");
    });
  }
});

describe("HssKey = keycard-hss applet in test mode (vectors/hss/card_kat.txt)", () => {
  const key = new HssKey(KAT_SEED);
  const pk = key.publicKey();
  it("public key", () => expect(bytesToHex(pk)).toBe(`0x${kat[0].public_key}`));
  for (const r of kat.slice(1)) {
    it(`signature ${r.q}`, () => {
      const sig = key.sign(Number(r.q), hexToBytes(r.message));
      expect(bytesToHex(sig)).toBe(`0x${r.signature}`);
      expect(hssSignatureIndex(sig)).toBe(Number(r.q));
      expect(hssVerify(pk, hexToBytes(r.message), sig)).toBe(true);
      const bad = Uint8Array.from(sig);
      bad[3000] ^= 1;
      expect(hssVerify(pk, hexToBytes(r.message), bad)).toBe(false);
    });
  }
  it("SHA-256 of the 1024 signatures", () => {
    const h = sha256.create();
    for (let q = 0; q < 1024; q++) h.update(key.sign(q, katMessage(q)));
    expect(bytesToHex(h.digest())).toBe(`0x${kat[0].all_signatures_sha256}`);
  });
  it("verifier encoders keep the raw bytes", () => {
    expect(toVerifierPk("hss", pk)).toEqual(pk);
    const s = key.sign(5, new Uint8Array(32));
    expect(toVerifierSig("hss", s)).toEqual(s);
    expect(s.length).toBe(HSS.SIG_BYTES);
  });
});

describe("softHssSigner: the counter moves before the signature", () => {
  it("signs with 0, 1, 2… and never twice with one index", async () => {
    const store = memoryHssStore();
    const s = softHssSigner(KAT_SEED, store);
    const pk = await s.getPublicKey();
    const h = new Uint8Array(32).fill(7);
    const [a, b] = await Promise.all([s.signHash(h), s.signHash(h)]); // concurrent calls are serialized
    expect([hssSignatureIndex(a), hssSignatureIndex(b)]).toEqual([0, 1]);
    expect(hssVerify(pk, h, a) && hssVerify(pk, h, b)).toBe(true);
    expect(await store.read()).toBe(2);
    expect(await s.remaining()).toBe(1022);
  });
  it("burns the index when the signature is lost after the write", async () => {
    let next = 0;
    const s = softHssSigner(KAT_SEED, {
      read: async () => next,
      write: async (n) => {
        next = n;
      },
    });
    await s.signHash(new Uint8Array(32));
    expect(next).toBe(1);
  });
  it("does not sign if the counter cannot be written", async () => {
    const s = softHssSigner(KAT_SEED, {
      read: async () => 3,
      write: async () => {
        throw new Error("disk full");
      },
    });
    await expect(s.signHash(new Uint8Array(32))).rejects.toThrow("disk full");
  });
  it("stops at 1024", async () => {
    const s = softHssSigner(KAT_SEED, memoryHssStore(1023));
    expect(hssSignatureIndex(await s.signHash(new Uint8Array(32)))).toBe(1023);
    await expect(s.signHash(new Uint8Array(32))).rejects.toBeInstanceOf(HssExhaustedError);
  });
});

describe("openHssKeystore (seed and counter in one file)", () => {
  it("creates, signs, reopens at the next index, refuses a counter that goes back", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hss-ks-"));
    const path = join(dir, "k.json");
    const ks = openHssKeystore(path, { create: true, seed: KAT_SEED });
    expect(bytesToHex(ks.publicKey)).toBe(`0x${kat[0].public_key}`);
    await ks.signer.signHash(new Uint8Array(32));
    await ks.signer.signHash(new Uint8Array(32));
    const again = openHssKeystore(path);
    expect(hssSignatureIndex(await again.signer.signHash(new Uint8Array(32)))).toBe(2);
    expect(JSON.parse(readFileSync(path, "utf8")).next).toBe(3);
    await expect(ks.store.write(3)).rejects.toThrow("counter would go back");
    writeFileSync(`${path}.lock`, "1");
    await expect(again.signer.signHash(new Uint8Array(32))).rejects.toThrow("another process");
    expect(() => openHssKeystore(join(dir, "none.json"))).toThrow("no HSS keystore");
  });
  it("refuses a file whose seed does not give its public key", () => {
    const dir = mkdtempSync(join(tmpdir(), "hss-ks-"));
    const path = join(dir, "k.json");
    openHssKeystore(path, { create: true });
    const j = JSON.parse(readFileSync(path, "utf8"));
    j.seed = bytesToHex(KAT_SEED);
    writeFileSync(path, JSON.stringify(j));
    expect(() => openHssKeystore(path)).toThrow("does not match");
  });
});
