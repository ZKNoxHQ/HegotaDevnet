// Live test against ecml-signer under Speculos; skipped unless SPECULOS_APDU_PORT is set
// (and SPECULOS_API, default http://127.0.0.1:5055). Blind signing must be enabled in the app settings.
import { describe, expect, it } from "vitest";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ledgerEcmlSigner, toVerifierPk } from "../src/index.js";
import { SpeculosTransport, approve } from "../scripts/speculos-lib.js";

const port = process.env.SPECULOS_APDU_PORT;

describe.skipIf(!port)("ecml-signer under Speculos (live)", () => {
  it("getPublicKey + signHash with on-screen approval", async () => {
    const t = await SpeculosTransport.connect(Number(port));
    try {
      const s = ledgerEcmlSigner(t as any);
      const pk = await s.getPublicKey();
      expect(toVerifierPk("mldsa65", pk).length).toBe(38112);
      const hash = new Uint8Array(32).fill(0x42);
      let done = false;
      const p = s.signHash(hash).finally(() => (done = true));
      await new Promise((r) => setTimeout(r, 500));
      await approve(() => done);
      const sig = await p;
      expect(ml_dsa65.verify(sig, hash, pk)).toBe(true);
    } finally {
      await t.close();
    }
  });
});
