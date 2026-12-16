import { describe, expect, it } from "vitest";
import {
  ledgerEcmlSigner,
  ledgerFalconSigner,
  LedgerStatusError,
  LedgerUserRejectedError,
  LedgerBlindSigningDisabledError,
  hexToBytes,
  bytesToHex,
  toVerifierPk,
  pkHash,
} from "../src/index.js";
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
    expect(err).toBeInstanceOf(LedgerBlindSigningDisabledError);
    expect(err.statusCode).toBe(0xb00a);
    const rejected = new ReplayTransport([{ apdu: trace.exchanges[9].apdu, response: "6985" }]);
    const err2 = await ledgerEcmlSigner(rejected as any)
      .signHash(hexToBytes(trace.signatures[0].hash))
      .catch((e) => e);
    expect(err2).toBeInstanceOf(LedgerUserRejectedError);
    expect(err2.statusCode).toBe(0x6985);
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
  // App >= 2.4.0: SIGN_ALL (exchange #13) is answered after the on-device review.
  const SIGN_ALL = 13;
  it("SIGN_ALL waits for the user: hook called with the hash first, no timeout", async () => {
    expect(trace.exchanges[SIGN_ALL].apdu).toBe("e053100a00");
    const seen: string[] = [];
    const t: any = new ReplayTransport(trace.exchanges);
    const realExchange = t.exchange.bind(t);
    let release!: () => void;
    const approved = new Promise<void>((r) => (release = r));
    t.exchange = async (apdu: Buffer) => {
      if (t.i === SIGN_ALL) {
        seen.push("SIGN_ALL sent");
        await approved; // the user takes their time
      }
      return realExchange(apdu);
    };
    const s = ledgerFalconSigner(t as any, {
      onConfirmationRequest: (h) => seen.push(`review ${bytesToHex(h)}`),
    });
    const hash = hexToBytes(trace.signatures[0].hash);
    let settled = false;
    const p = s.signHash(hash).finally(() => (settled = true));
    await new Promise((r) => setTimeout(r, 1500)); // longer than any short timeout would allow
    expect(settled).toBe(false);
    expect(seen).toEqual([`review ${trace.signatures[0].hash}`, "SIGN_ALL sent"]);
    release();
    expect(bytesToHex(await p)).toBe(trace.signatures[0].sig);
  });
  it("maps the user's refusal (0x6985) and the blind-signing setting (0xB00A)", async () => {
    const upTo = (sw: string) => [...trace.exchanges.slice(0, SIGN_ALL), { apdu: trace.exchanges[SIGN_ALL].apdu, response: sw }];
    const hash = hexToBytes(trace.signatures[0].hash);
    const rejected = await ledgerFalconSigner(new ReplayTransport(upTo("6985")) as any).signHash(hash).catch((e) => e);
    expect(rejected).toBeInstanceOf(LedgerUserRejectedError);
    expect(rejected).toBeInstanceOf(LedgerStatusError);
    expect(rejected.statusCode).toBe(0x6985);
    expect(rejected.message).toMatch(/rejected by the user on the device/);
    const off = await ledgerFalconSigner(new ReplayTransport(upTo("b00a")) as any).signHash(hash).catch((e) => e);
    expect(off).toBeInstanceOf(LedgerBlindSigningDisabledError);
    expect(off.statusCode).toBe(0xb00a);
    expect(off.message).toMatch(/enable it in the app Settings \(Blind signing\)/);
    // a refusal is not retried: the next signHash starts a fresh sequence
    const t = new ReplayTransport([...upTo("6985"), ...trace.exchanges.slice(10, 24)]);
    const s = ledgerFalconSigner(t as any);
    await expect(s.signHash(hash)).rejects.toBeInstanceOf(LedgerUserRejectedError);
    expect(bytesToHex(await s.signHash(hash))).toBe(trace.signatures[0].sig);
    expect(t.done).toBe(true);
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
