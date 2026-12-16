import { describe, expect, it } from "vitest";
import { ledgerEcmlSigner, ledgerFalconSigner, LedgerStatusError, hexToBytes, bytesToHex, toVerifierPk, pkHash } from "../src/index.js";
import { fixture, ReplayTransport } from "./helpers.js";

describe("ledgerEcmlSigner (ecml-signer, trace recorded under Speculos)", () => {
  const trace = fixture("ecml_speculos_trace.json");
  it("replays KEYGEN_DILITHIUM + GET_PK_CHUNK and HYBRID_SIGN_HASH + chunks; signatures verify", async () => {
    const t = new ReplayTransport(trace.exchanges);
    const s = ledgerEcmlSigner(t as any);
    expect(s.scheme).toBe("mldsa65");
    expect(s.kind).toBe("ledger");
    const pk = await s.getPublicKey();
    expect(bytesToHex(pk)).toBe(trace.pk);
    // same key as the ETHDILITHIUM device vectors (speculos default seed, m/44'/60'/0'/0/0)
    expect(bytesToHex(pk)).toBe(fixture("ecml_device_vectors.json").vectors[0].pk.toLowerCase());
    expect(pkHash(toVerifierPk("mldsa65", pk))).toBe(trace.pkHash);
    for (const x of trace.signatures) expect(bytesToHex(await s.signHash(hexToBytes(x.hash)))).toBe(x.sig); // noble check inside
    expect(t.done).toBe(true);
  });
  it("APDU framing: P2 = 0x01, path m/44'/60'/0'/0/0, 7x255+167 and 12x255+249 chunks", () => {
    const a = trace.exchanges.map((e: any) => e.apdu);
    expect(a[0].slice(0, 10)).toBe("e011000115");
    expect(a[0].slice(10)).toBe("058000002c8000003c800000000000000000000000");
    expect(a.slice(1, 9)).toEqual([0, 1, 2, 3, 4, 5, 6, 7].map((i) => `e013${i.toString(16).padStart(2, "0")}${i < 7 ? "ff" : "a7"}00`));
    expect(a[9].slice(0, 10)).toBe("e016000135");
    const sigChunks = a.slice(18, 31);
    expect(sigChunks[12]).toBe("e0120cf900");
  });
  it("detects a tampered signature and maps status words", async () => {
    const t = new ReplayTransport(trace.exchanges, (i, r) => {
      if (i === 20) r[5] ^= 1; // inside the second GET_SIG_CHUNK
      return r;
    });
    const s = ledgerEcmlSigner(t as any);
    await s.getPublicKey();
    await expect(s.signHash(hexToBytes(trace.signatures[0].hash))).rejects.toThrow(/does not verify/);
    const refused = new ReplayTransport([{ apdu: trace.exchanges[9].apdu, response: "b00a" }]);
    const err = await ledgerEcmlSigner(refused as any)
      .signHash(hexToBytes(trace.signatures[0].hash))
      .catch((e) => e);
    expect(err).toBeInstanceOf(LedgerStatusError);
    expect(err.statusCode).toBe(0xb00a);
  });
});

describe("ledgerFalconSigner (ZKNOX-HW-FALCON handlers on the host shim)", () => {
  const trace = fixture("falcon_sim_trace.json");
  it("replays KEYGEN/GET_PK and INIT, FEED_MSG, GEN_SEED, SIGN_ALL, GET_NONCE, GET_SIG; signatures verify", async () => {
    const t = new ReplayTransport(trace.exchanges);
    const s = ledgerFalconSigner(t as any);
    expect(s.scheme).toBe("falcon1024");
    const pk = await s.getPublicKey();
    expect(pk.length).toBe(2048);
    expect(bytesToHex(pk)).toBe(trace.pk);
    expect(bytesToHex(toVerifierPk("falcon1024", pk))).toBe(trace.verifierPk);
    for (const x of trace.signatures) {
      const sig = await s.signHash(hexToBytes(x.hash));
      expect(sig[0]).toBe(0x3a);
      expect(bytesToHex(sig)).toBe(x.sig);
    }
    expect(t.done).toBe(true);
    const a = trace.exchanges.map((e: any) => e.apdu);
    expect(a.slice(0, 10)).toEqual(["e050000a00", ...[0, 1, 2, 3, 4, 5, 6, 7, 8].map((i) => `e0510${i}0a00`)]);
    expect(a.slice(10, 15)).toEqual([
      "e053000a00",
      "e053060a20" + trace.signatures[0].hash.slice(2),
      "e053090a00",
      "e053100a00",
      "e053910a00",
    ]);
    expect(a.slice(15, 24)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8].map((i) => `e0540${i}0a00`));
  });
  it("detects a tampered s2 and a missing key (0x6A80)", async () => {
    const t = new ReplayTransport(trace.exchanges, (i, r) => {
      if (i === 16) r[10] ^= 1;
      return r;
    });
    const s = ledgerFalconSigner(t as any);
    await s.getPublicKey();
    await expect(s.signHash(hexToBytes(trace.signatures[0].hash))).rejects.toThrow(/does not verify/);
    const err = await ledgerFalconSigner(new ReplayTransport([{ apdu: "e050000a00", response: "6a80" }]) as any)
      .getPublicKey()
      .catch((e) => e);
    expect(err).toBeInstanceOf(LedgerStatusError);
    expect(err.statusCode).toBe(0x6a80);
  });
  it("works with a minimal Uint8Array transport (no Buffer)", async () => {
    let i = 0;
    const tr = {
      async send(cla: number, ins: number, p1: number, p2: number, data?: Uint8Array) {
        const apdu = bytesToHex(new Uint8Array([cla, ins, p1, p2, data?.length ?? 0, ...(data ?? [])])).slice(2);
        const e = trace.exchanges[i++];
        if (apdu !== e.apdu) throw new Error("mismatch");
        return hexToBytes(e.response);
      },
    };
    const s = ledgerFalconSigner(tr);
    expect(bytesToHex(await s.getPublicKey())).toBe(trace.pk);
  });
});
