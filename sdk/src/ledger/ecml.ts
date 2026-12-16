// ECML-Signer Ledger app (ZKNoxHQ/ecml-signer), ML-DSA-65 (P2 = 0x01).
// Wire protocol: APP_SPECIFICATION.md and js/lib/mldsa.js of the app.
//   public key : KEYGEN_DILITHIUM (0x11, data = packed BIP32 path) then GET_PK_CHUNK (0x13, P1 = index, P2 = length)
//   signature  : HYBRID_SIGN_HASH (0x16, data = packed path || hash32), one user approval (blind signing
//                must be enabled in the app settings, otherwise SW 0xB00A), then GET_PK_CHUNK and
//                GET_SIG_CHUNK (0x12). The ML-DSA half is the pure FIPS 204 signature of the hash with an
//                empty context. The ECDSA half (inline in the 0x16 response) is ignored here.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { assertLen, concatBytes } from "../bytes.js";
import type { LedgerTransport, PQSigner } from "../types.js";
import { apdu, CHUNK } from "./apdu.js";

export const ECML_INS = {
  KEYGEN_DILITHIUM: 0x11,
  GET_SIG_CHUNK: 0x12,
  GET_PK_CHUNK: 0x13,
  HYBRID_SIGN_HASH: 0x16,
} as const;
export const ECML_P2_MLDSA65 = 0x01;
/** ML-DSA keys are derived with every component forced hardened, so m/44'/60'/0'/0/0 == m/44'/60'/0'/0'/0'. */
export const ECML_DEFAULT_PATH = "m/44'/60'/0'/0/0";
const PK_BYTES = 1952;
const SIG_BYTES = 3309;

export function packDerivationPath(path: string): Uint8Array {
  const parts = path.replace(/^m\//, "").split("/");
  if (parts.length === 0 || parts.length > 10) throw new Error(`bad derivation path: ${path}`);
  const out = new Uint8Array(1 + 4 * parts.length);
  out[0] = parts.length;
  parts.forEach((seg, i) => {
    const hardened = seg.endsWith("'") || seg.endsWith("h");
    const body = hardened ? seg.slice(0, -1) : seg;
    if (!/^\d+$/.test(body)) throw new Error(`bad path segment: ${seg}`);
    const n = Number(body);
    if (n >= 0x80000000) throw new Error(`bad path segment: ${seg}`);
    const v = (hardened ? 0x80000000 : 0) + n;
    out[1 + 4 * i] = (v >>> 24) & 0xff;
    out[2 + 4 * i] = (v >>> 16) & 0xff;
    out[3 + 4 * i] = (v >>> 8) & 0xff;
    out[4 + 4 * i] = v & 0xff;
  });
  return out;
}

async function fetchChunks(t: LedgerTransport, ins: number, total: number, what: string): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for (let i = 0, off = 0; off < total; i++, off += CHUNK) {
    const len = Math.min(CHUNK, total - off);
    const d = await apdu(t, ins, i, len, undefined, `${what} chunk ${i}`);
    if (d.length !== len) throw new Error(`${what} chunk ${i}: got ${d.length} bytes, expected ${len}`);
    parts.push(d);
  }
  return concatBytes(...parts);
}

export interface EcmlSignerOptions {
  path?: string;
  /** Check every device signature with noble before returning it (default true). */
  verify?: boolean;
}

export function ledgerEcmlSigner(transport: LedgerTransport, opts: EcmlSignerOptions = {}): PQSigner {
  const path = packDerivationPath(opts.path ?? ECML_DEFAULT_PATH);
  const check = opts.verify ?? true;
  let pk: Uint8Array | undefined;
  // one APDU sequence at a time on the transport
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(f: () => Promise<T>): Promise<T> => {
    const r = queue.then(f, f);
    queue = r.catch(() => undefined);
    return r;
  };

  const loadPk = async (): Promise<Uint8Array> => {
    await apdu(transport, ECML_INS.KEYGEN_DILITHIUM, 0x00, ECML_P2_MLDSA65, path, "KEYGEN_DILITHIUM");
    const k = await fetchChunks(transport, ECML_INS.GET_PK_CHUNK, PK_BYTES, "GET_PK_CHUNK");
    pk = k;
    return k;
  };

  return {
    scheme: "mldsa65",
    kind: "ledger",
    getPublicKey: () => serial(async () => Uint8Array.from(pk ?? (await loadPk()))),
    signHash: (hash: Uint8Array) =>
      serial(async () => {
        assertLen(hash, 32, "hash");
        await apdu(
          transport,
          ECML_INS.HYBRID_SIGN_HASH,
          0x00,
          ECML_P2_MLDSA65,
          concatBytes(path, hash),
          "HYBRID_SIGN_HASH",
        );
        const devPk = await fetchChunks(transport, ECML_INS.GET_PK_CHUNK, PK_BYTES, "GET_PK_CHUNK");
        const sig = await fetchChunks(transport, ECML_INS.GET_SIG_CHUNK, SIG_BYTES, "GET_SIG_CHUNK");
        if (pk && !devPk.every((b, i) => b === pk![i]))
          throw new Error("ecml-signer: signing key differs from the key returned by getPublicKey");
        pk ??= devPk;
        if (check && !ml_dsa65.verify(sig, hash, devPk, { context: new Uint8Array(0) }))
          throw new Error("ecml-signer: device signature does not verify");
        return sig;
      }),
  };
}
