// Live test against the HybridSigner app (github.com/ZKNoxHQ/HybridSigner) under Speculos: Nano S+, TEST_INS=1
// build, mnemonic "yellow" x12. Skipped unless SPECULOS_HYBRID_APDU_PORT is set (SPECULOS_API, default
// http://127.0.0.1:5055). Start a FRESH Speculos for each run (SHRINCS slots and the HSS key live in its storage).
//
//   make BOLOS_SDK=$NANOSP_SDK TARGET=nanos2 TEST_INS=1
//   speculos --model nanosp --display headless --api-port 5055 --apdu-port 9999 \
//     --seed "yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow" build/nanos2/bin/app.elf &
//   SPECULOS_HYBRID_APDU_PORT=9999 npx vitest run test/speculos-hybrid.test.ts
//
// What it shows: the keys are the ones of the old apps (ecml-signer, ZKNOX-HW-FALCON, ledger-shrincs) for the
// same seed and default paths, so accounts keep their pkHash; every signature verifies with the host verifiers.
import { describe, expect, it } from "vitest";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  ledgerHybridSigner,
  hybridAppName,
  hybridListSigners,
  shrincsLedgerSeed,
  shrincsKeygen,
  shrincsSignStateful,
  shrincsVerify,
  SHRINCS_KECCAK,
  hssVerify,
  hssSignatureIndex,
  toVerifierPk,
  toVerifierSig,
  LedgerUserRejectedError,
  HS_DEFAULT_PATH,
} from "../src/index.js";
import { SpeculosTransport, screen, press } from "../scripts/speculos-lib.js";

const port = process.env.SPECULOS_HYBRID_APDU_PORT;
const MNEMONIC = Array(12).fill("yellow").join(" ");
const bip39 = pbkdf2(sha512, new TextEncoder().encode(MNEMONIC), new TextEncoder().encode("mnemonic"), { c: 2048, dkLen: 64 });

/** SLIP-10 ed25519 mode with a custom HMAC key, every component hardened (ecml-signer / HybridSigner). */
function slip10(hmacKey: string, path: number[]): Uint8Array {
  let I = hmac(sha512, new TextEncoder().encode(hmacKey), bip39);
  for (const c of path) {
    const idx = new Uint8Array(4);
    new DataView(idx.buffer).setUint32(0, (c | 0x80000000) >>> 0);
    I = hmac(sha512, I.subarray(32), Uint8Array.from([0, ...I.subarray(0, 32), ...idx]));
  }
  return I.subarray(0, 32);
}

/** Walks the review on the Nano S+ screens of HybridSigner; `accept` approves, else rejects. */
async function walk(done: () => boolean, accept: boolean) {
  for (let i = 0; i < 80 && !done(); i++) {
    const s = (await screen()).toLowerCase();
    if (accept && s.startsWith("allow one-time sigs from")) await press("right");
    else if (accept && (s.startsWith("allow, key is new") || /accept risk/.test(s))) await press("both");
    else if (accept && (s.startsWith("sign with") || s.startsWith("create key") || s.startsWith("hold to sign") || s.startsWith("sign transaction"))) {
      await press("both"); // a key creation may go on with the stateful-leaves choice: keep walking until done
      await new Promise((r) => setTimeout(r, 500));
    } else if (!accept && s.startsWith("reject")) {
      await press("both");
      return;
    } else await press("right");
  }
}

/** Runs `f` while walking the device review. */
async function reviewed<T>(f: () => Promise<T>, accept = true, delay = 1200): Promise<T> {
  let done = false;
  const p = f().finally(() => (done = true));
  p.catch(() => undefined);
  await new Promise((r) => setTimeout(r, delay));
  await walk(() => done, accept);
  return p;
}

describe.skipIf(!port)("HybridSigner under Speculos (live)", () => {
  it("every pq-hegota scheme: keys of the old apps, verified signatures, reject", { timeout: 900_000 }, async () => {
    const t = await SpeculosTransport.connect(Number(port));
    try {
      expect(await hybridAppName(t as any)).toBe("HybridSigner");
      const ids = (await hybridListSigners(t as any)).map((s) => s.id);
      expect(ids).toEqual(expect.arrayContaining([0x01, 0x11, 0x20, 0x30, 0x31]));
      await t.send(0xe0, 0x0d, 0x00, 0x01, Buffer.alloc(0), [0x9000]); // Blind signing ON (TEST_INS)

      // ML-DSA-65: same key as ecml-signer (SLIP-10 "ML-DSA-65 seed", m/44'/60'/0'/0/0 hardened)
      const ml = ledgerHybridSigner(t as any, "mldsa65");
      const mlPk = await ml.getPublicKey();
      expect(mlPk).toEqual(ml_dsa65.keygen(slip10("ML-DSA-65 seed", [44, 60, 0, 0, 0])).publicKey);
      const h1 = new Uint8Array(32).fill(0x11);
      const mlSig = await reviewed(() => ml.signHash(h1));
      expect(ml_dsa65.verify(mlSig, h1, mlPk, { context: new Uint8Array(0) })).toBe(true);
      expect(toVerifierSig("mldsa65", mlSig).length).toBe(3309);

      // reject: 0x6985 -> LedgerUserRejectedError
      await expect(reviewed(() => ml.signHash(new Uint8Array(32).fill(0x12)), false)).rejects.toBeInstanceOf(LedgerUserRejectedError);

      // Falcon-1024 on the ZKNOX-HW-FALCON path: device keygen (seconds), compressed sig verified by noble in the signer
      const fa = ledgerHybridSigner(t as any, "falcon1024");
      const faPk = await fa.getPublicKey();
      expect(faPk.length).toBe(2048);
      const h2 = new Uint8Array(32).fill(0x22);
      const faSig = await reviewed(() => fa.signHash(h2));
      expect(faSig[0]).toBe(0x3a);
      expect(toVerifierPk("falcon1024", faPk).length).toBe(2048);
      expect(toVerifierSig("falcon1024", faSig).length).toBe(2088);

      // SHRINCS slot on m/44'/9005'/0'/0'/1' (ledger-shrincs slot 1): same key, byte-equal stateful signatures
      const sh = ledgerHybridSigner(t as any, "shrincs", { path: "m/44'/9005'/0'/0'/1'", depth: 3 });
      const shPk = await reviewed(() => sh.getPublicKey(), true, 1500);
      const { publicKey, secretKey } = shrincsKeygen(shrincsLedgerSeed(bip39, 1), { shape: 0, depth: 3 });
      expect(shPk).toEqual(publicKey);
      for (let ctr = 0; ctr < 2; ctr++) {
        const h = new Uint8Array(32).fill(0x30 + ctr);
        const sig = await reviewed(() => sh.signHash(h));
        expect(sig).toEqual(shrincsSignStateful(secretKey, ctr, h));
        expect(shrincsVerify(shPk, h, sig)).toBe(true);
      }
      expect(await sh.remaining()).toBe(4 - 2);
      const st = ledgerHybridSigner(t as any, "shrincs", { path: "m/44'/9005'/0'/0'/1'", depth: 3, stateless: true });
      const h3 = new Uint8Array(32).fill(0x33);
      const sl = await reviewed(() => st.signHash(h3));
      expect(sl.length).toBe(5777);
      expect(shrincsVerify(shPk, h3, sl)).toBe(true);

      // ETHSHRINCS (Keccak-256, PQ id 0x31) on the SAME path: its own slot and seed label, another key
      const ek = ledgerHybridSigner(t as any, "ethshrincs", { path: "m/44'/9005'/0'/0'/1'", depth: 3 });
      const ekPk = await reviewed(() => ek.getPublicKey(), true, 1500);
      const kk = shrincsKeygen(shrincsLedgerSeed(bip39, 1, "ethshrincs"), { shape: 0, depth: 3 }, SHRINCS_KECCAK);
      expect(ekPk).toEqual(kk.publicKey);
      expect(ekPk).not.toEqual(shPk);
      for (let ctr = 0; ctr < 3; ctr++) {
        const h = new Uint8Array(32).fill(0x50 + ctr);
        const sig = await reviewed(() => ek.signHash(h));
        expect(sig).toEqual(shrincsSignStateful(kk.secretKey, ctr, h, undefined, SHRINCS_KECCAK));
        expect(shrincsVerify(ekPk, h, sig, undefined, SHRINCS_KECCAK)).toBe(true);
        expect(shrincsVerify(ekPk, h, sig)).toBe(false); // not a SHRINCS (SHA-256) signature
      }
      expect(await ek.remaining()).toBe(4 - 3);
      expect(await sh.remaining()).toBe(4 - 2); // the SHRINCS slot of the same path is untouched
      const est = ledgerHybridSigner(t as any, "ethshrincs", { path: "m/44'/9005'/0'/0'/1'", depth: 3, stateless: true });
      const h5 = new Uint8Array(32).fill(0x55);
      const esl = await reviewed(() => est.signHash(h5));
      expect(esl.length).toBe(5777);
      expect(shrincsVerify(ekPk, h5, esl, undefined, SHRINCS_KECCAK)).toBe(true);

      // HSS: deterministic test key (TEST_INS), signatures verify and follow the device counter
      const hs = ledgerHybridSigner(t as any, "hss", { hssTestSeed: new Uint8Array(32).fill(7) });
      const hsPk = await reviewed(() => hs.getPublicKey(), true, 1500);
      expect(hsPk.length).toBe(52);
      for (let q = 0; q < 2; q++) {
        const h = new Uint8Array(32).fill(0x40 + q);
        const sig = await reviewed(() => hs.signHash(h));
        expect(sig.length).toBe(5212);
        expect(hssSignatureIndex(sig)).toBe(q);
        expect(hssVerify(hsPk, h, sig)).toBe(true);
      }
      expect(await hs.remaining()).toBe(1024 - 2);
      expect(HS_DEFAULT_PATH.falcon1024).toBe("m/44'/9004'/0'/0/0");
    } finally {
      await t.close();
    }
  });
});
