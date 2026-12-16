// Live test against the ZKNOX SHRINCS app (ledger-shrincs/) under Speculos (Nano S+, TEST_INS=1 build, mnemonic
// "yellow" x12), skipped unless SPECULOS_SHRINCS_APDU_PORT is set (SPECULOS_API, default http://127.0.0.1:5055).
// Uses slot SPECULOS_SHRINCS_SLOT (default 1, must be empty: restart Speculos to reuse it).
import { describe, expect, it } from "vitest";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha512 } from "@noble/hashes/sha2.js";
import {
  ledgerShrincsSigner,
  shrincsLedgerSeed,
  shrincsKeygen,
  shrincsSignStateful,
  shrincsVerify,
  LedgerUserRejectedError,
} from "../src/index.js";
import { SpeculosTransport, screen, press } from "../scripts/speculos-lib.js";

const port = process.env.SPECULOS_SHRINCS_APDU_PORT;
const slot = Number(process.env.SPECULOS_SHRINCS_SLOT ?? 1);

async function walk(done: () => boolean, accept: boolean) {
  for (let i = 0; i < 60 && !done(); i++) {
    const s = await screen();
    if (accept && /accept risk/i.test(s)) await press("both");
    else if (accept && /^(Sign hash with|Create this)/i.test(s)) {
      await press("both");
      return;
    } else if (!accept && /^Reject/i.test(s)) {
      await press("both");
      return;
    } else await press("right");
  }
}

describe.skipIf(!port)("ZKNOX SHRINCS under Speculos (live)", () => {
  it("keygen review, stateful signatures following the device counter, reject", async () => {
    const t = await SpeculosTransport.connect(Number(port));
    try {
      await t.send(0xe0, 0x0d, 0x00, 0x01, Buffer.alloc(0), [0x9000, 0x6d00]); // Blind signing ON (TEST_INS)
      const s = ledgerShrincsSigner(t as any, { slot, depth: 3 });
      let done = false;
      const pkP = s.getPublicKey().finally(() => (done = true));
      await new Promise((r) => setTimeout(r, 1500));
      await walk(() => done, true);
      const pk = await pkP;
      const bip39 = pbkdf2(sha512, new TextEncoder().encode(Array(12).fill("yellow").join(" ")), new TextEncoder().encode("mnemonic"), { c: 2048, dkLen: 64 });
      const { publicKey, secretKey } = shrincsKeygen(shrincsLedgerSeed(bip39, slot), { shape: 0, depth: 3 });
      expect(pk).toEqual(publicKey);
      for (let ctr = 0; ctr < 2; ctr++) {
        const hash = new Uint8Array(32).fill(0x40 + ctr);
        done = false;
        const p = s.signHash(hash).finally(() => (done = true));
        await new Promise((r) => setTimeout(r, 1000));
        await walk(() => done, true);
        const sig = await p;
        expect(sig).toEqual(shrincsSignStateful(secretKey, ctr, hash));
        expect(shrincsVerify(pk, hash, sig)).toBe(true);
      }
      expect((await s.info()).nextCounter).toBe(2);
      done = false;
      const q = s
        .signHash(new Uint8Array(32))
        .catch((e) => e)
        .finally(() => (done = true));
      await new Promise((r) => setTimeout(r, 1000));
      await walk(() => done, false);
      expect(await q).toBeInstanceOf(LedgerUserRejectedError);
      expect((await s.info()).nextCounter).toBe(2);
    } finally {
      await t.close();
    }
  }, 300_000);
});
