// Live test against ZKNOX-HW-FALCON >= 2.4.0 under Speculos (Nano S+), skipped unless
// SPECULOS_FALCON_APDU_PORT is set (and SPECULOS_API, default http://127.0.0.1:5055). Start Speculos with a
// TEST_INS=1 build (Blind signing is turned on with SET_SETTING) or enable Blind signing in Settings first.
// The test approves and rejects the on-device review through the Speculos button API.
import { describe, expect, it } from "vitest";
import { falcon1024 } from "@noble/post-quantum/falcon.js";
import { ledgerFalconSigner, falconEncodeNistPk, falconDecodeLedgerPk, LedgerUserRejectedError } from "../src/index.js";
import { SpeculosTransport, approve, reject } from "../scripts/speculos-lib.js";

const port = process.env.SPECULOS_FALCON_APDU_PORT;

describe.skipIf(!port)("ZKNOX-HW-FALCON under Speculos (live)", () => {
  it("signHash: review approved (signature verifies), then rejected (0x6985)", async () => {
    const t = await SpeculosTransport.connect(Number(port));
    try {
      await t.send(0xe0, 0x0d, 0x00, 0x01, Buffer.alloc(0), [0x9000, 0x6d00]); // SET_SETTING if compiled in
      let reviews = 0;
      const s = ledgerFalconSigner(t as any, { onConfirmationRequest: () => reviews++ });
      const pk = falconEncodeNistPk(falconDecodeLedgerPk(await s.getPublicKey()));
      const hash = new Uint8Array(32).fill(0x5a);
      let done = false;
      const p = s.signHash(hash).finally(() => (done = true));
      await new Promise((r) => setTimeout(r, 1000));
      await approve(() => done);
      expect(falcon1024.verify(await p, hash, pk)).toBe(true);
      done = false;
      const q = s
        .signHash(hash)
        .catch((e) => e)
        .finally(() => (done = true));
      await new Promise((r) => setTimeout(r, 1000));
      await reject(() => done);
      const err = await q;
      expect(err).toBeInstanceOf(LedgerUserRejectedError);
      expect(err.statusCode).toBe(0x6985);
      expect(reviews).toBe(2);
    } finally {
      await t.close();
    }
  }, 300_000);
});
