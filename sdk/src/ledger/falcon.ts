// ZKNOX-HW-FALCON Ledger app, Falcon-1024 (P2 = logn = 10), low-RAM core, INS 0x50..0x54.
// Wire protocol: README "APDU specification" and src/handler/handler_falcon_lowram.c of the app.
//   KEYGEN 0x50 (idempotent, returns the first 255 bytes of h), GET_PK 0x51 (P1 = chunk index,
//   255-byte chunks of h, uint16 host order = little-endian, 2048 bytes),
//   SIGN 0x53: P1 0x00 INIT, 0x06 FEED_MSG (32 bytes), 0x09 GEN_SEED, 0x10 SIGN_ALL, 0x91 GET_NONCE (40 B),
//   GET_SIG 0x54 (P1 = chunk index, 255-byte chunks of s2, int16 little-endian, 2048 bytes).
// The device returns salt and raw s2; the host applies the Round 3 compressed encoding so that both
// Falcon signers return the same raw format (0x3A || salt || comp(s2)), checkable by noble falcon1024.
// App >= 2.4.0: SIGN_ALL is answered only after the user has approved the on-device review (scheme, hash),
// so it may stay pending for as long as the user takes (no timeout here); the device then computes the
// signature during the next GET_NONCE (seconds on a Nano S+). SIGN_ALL fails with
// LedgerBlindSigningDisabledError (0xB00A) while "Blind signing" is off in the app settings, and with
// LedgerUserRejectedError (0x6985) when the user rejects.
import { falcon1024 } from "@noble/post-quantum/falcon.js";
import { assertLen, concatBytes } from "../bytes.js";
import { falconDecodeLedgerPk, falconEncodeNistPk, falconEncodeSig } from "../falcon1024.js";
import type { LedgerTransport, PQSigner } from "../types.js";
import { apdu, CHUNK } from "./apdu.js";

export const FALCON_INS = { KEYGEN: 0x50, GET_PK: 0x51, SIGN: 0x53, GET_SIG: 0x54 } as const;
export const FALCON_SIGN_P1 = {
  INIT: 0x00,
  FEED_MSG: 0x06,
  FEED_SEED: 0x08,
  GEN_SEED: 0x09,
  SIGN_ALL: 0x10,
  GET_NONCE: 0x91,
} as const;
export const FALCON_LOGN_1024 = 10;
const TOTAL = 2048;

export interface FalconSignerOptions {
  /** Check every device signature with noble before returning it (default true). */
  verify?: boolean;
  /** Attempts when s2 does not fit the Round 3 compressed format (vanishingly rare). Default 3. */
  maxAttempts?: number;
  /**
   * Called right before SIGN_ALL, i.e. when the device shows the review and waits for the user
   * (e.g. to display "Validez sur l'appareil"), with the hash shown on the device.
   */
  onConfirmationRequest?: (hash: Uint8Array) => void;
}

async function pull(t: LedgerTransport, ins: number, what: string): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  let got = 0;
  for (let i = 0; got < TOTAL; i++) {
    const d = await apdu(t, ins, i, FALCON_LOGN_1024, undefined, `${what} chunk ${i}`);
    const want = Math.min(CHUNK, TOTAL - got);
    if (d.length !== want) throw new Error(`${what} chunk ${i}: got ${d.length} bytes, expected ${want}`);
    parts.push(d);
    got += d.length;
  }
  return concatBytes(...parts);
}

export function ledgerFalconSigner(transport: LedgerTransport, opts: FalconSignerOptions = {}): PQSigner {
  const check = opts.verify ?? true;
  const attempts = opts.maxAttempts ?? 3;
  const P2 = FALCON_LOGN_1024;
  let pk: Uint8Array | undefined;
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(f: () => Promise<T>): Promise<T> => {
    const r = queue.then(f, f);
    queue = r.catch(() => undefined);
    return r;
  };

  const loadPk = async (): Promise<Uint8Array> => {
    const head = await apdu(transport, FALCON_INS.KEYGEN, 0x00, P2, undefined, "FALCON_LR_KEYGEN");
    const k = await pull(transport, FALCON_INS.GET_PK, "FALCON_LR_GET_PK");
    if (head.length !== CHUNK || !head.every((b, i) => b === k[i]))
      throw new Error("ZKNOX-HW-FALCON: KEYGEN response differs from GET_PK");
    falconDecodeLedgerPk(k); // range check
    pk = k;
    return k;
  };

  const sign = (s: number) => apdu(transport, FALCON_INS.SIGN, s, P2, undefined, `FALCON_LR_SIGN P1=0x${s.toString(16)}`);

  return {
    scheme: "falcon1024",
    kind: "ledger",
    getPublicKey: () => serial(async () => Uint8Array.from(pk ?? (await loadPk()))),
    signHash: (hash: Uint8Array) =>
      serial(async () => {
        assertLen(hash, 32, "hash");
        const key = pk ?? (await loadPk()); // KEYGEN also makes sure the key record exists
        for (let attempt = 0; attempt < attempts; attempt++) {
          await sign(FALCON_SIGN_P1.INIT);
          await apdu(transport, FALCON_INS.SIGN, FALCON_SIGN_P1.FEED_MSG, P2, hash, "FALCON_LR_SIGN FEED_MSG");
          await sign(FALCON_SIGN_P1.GEN_SEED);
          opts.onConfirmationRequest?.(Uint8Array.from(hash));
          await sign(FALCON_SIGN_P1.SIGN_ALL); // pending until the user approves (0x9000) or rejects (0x6985)
          const salt = await sign(FALCON_SIGN_P1.GET_NONCE);
          if (salt.length !== 40) throw new Error(`GET_NONCE: got ${salt.length} bytes`);
          const raw = await pull(transport, FALCON_INS.GET_SIG, "FALCON_LR_GET_SIG");
          const s2 = new Int16Array(1024);
          for (let i = 0; i < 1024; i++) s2[i] = (raw[2 * i] | (raw[2 * i + 1] << 8)) << 16 >> 16;
          const sig = falconEncodeSig(salt, s2);
          if (!sig) continue; // does not fit the compressed format: sign again with a fresh seed
          if (check && !falcon1024.verify(sig, hash, falconEncodeNistPk(falconDecodeLedgerPk(key))))
            throw new Error("ZKNOX-HW-FALCON: device signature does not verify");
          return sig;
        }
        throw new Error("ZKNOX-HW-FALCON: no compressible signature after retries");
      }),
  };
}
