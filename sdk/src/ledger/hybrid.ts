// HybridSigner Ledger app (github.com/ZKNoxHQ/HybridSigner, doc/APDU.md): ONE app for every PQ scheme of
// pq-hegota. It replaces ecml-signer (ML-DSA-65), ZKNOX-HW-FALCON (Falcon-1024), ledger-hss and ledger-shrincs.
//
// Wire (CLA 0xE0, integers big-endian, path = len(1) || len x u32):
//   PQ_KEYGEN    0x11  P2 = PQ id, data = path || params. Answer `status(1) || pk_len(2)` (0 ready, 1 building),
//                      or, when the device asks for approval (stateful key creation), an empty 9000 after the
//                      review: the host then sends RUN, which answers `status || pk_len`.
//   PQ_STEP      0x19  P1 = budget (0..32), P2 = PQ id -> status(1) done(2) total(2) pk_len(2)
//   PQ_GET_INFO  0x1A  P2 = PQ id, data = path -> 18 bytes (key_state, flags, next, capacity, done, total, ...)
//   PQ_SIGN_HASH 0x18  P2 = PQ id, data = path || hash32 || [opts] (bit 0 = SHRINCS stateless). Needs Blind signing
//                      (else 0xB00A); answered after the on-device review (0x6985 if rejected).
//   RUN          0x1B  right after an approval: ec_len(1) || DER || v(1) || pq_len(2)
//   GET_SIG_CHUNK 0x12 / GET_PK_CHUNK 0x13  P1 = chunk index (x 255), P2 = length
//
// Keys (doc/APDU.md "Key derivation"): ML-DSA, Falcon, SHRINCS = SLIP-10 (every component hardened) with the
// HMAC keys "ML-DSA-65 seed", "Falcon-1024 seed", "SHRINCS seed": the SAME derivations as ecml-signer,
// ZKNOX-HW-FALCON and ledger-shrincs. With the default paths below, a seed gives the same keys (and so the same
// pkHash / accounts) as with the old apps. HSS: one random key per device (path ignored), as ledger-hss.
// Formats: ML-DSA-65 FIPS 204 pure, empty context. Falcon-1024 pk = h as 1024 x u16 LE (2048 B, as the old
// app), sig = nonce(40) || s2 as 1024 x i16 LE: the host compresses it (Round 3) so that every Falcon signer
// returns 0x3A || salt || comp(s2). HSS: RFC 8554 (5212 B). SHRINCS: shrincs-bip (548 + 16 / level, or 5777).
import { withMldsa65Hint } from "../mldsa65hint.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { falcon1024 } from "@noble/post-quantum/falcon.js";
import { assertLen, concatBytes } from "../bytes.js";
import { falconDecodeLedgerPk, falconEncodeNistPk, falconEncodeSig } from "../falcon1024.js";
import { HSS, hssVerify } from "../hss.js";
import { SHRINCS_KECCAK, shrincsVerify } from "../shrincs.js";
import type { LedgerTransport, PQSigner, Scheme } from "../types.js";
import { apdu, CHUNK } from "./apdu.js";
import { packDerivationPath } from "./ecml.js";

export const HS_INS = {
  GET_VERSION: 0x03,
  GET_APP_NAME: 0x04,
  SET_SETTING: 0x0d,
  PQ_KEYGEN: 0x11,
  GET_SIG_CHUNK: 0x12,
  GET_PK_CHUNK: 0x13,
  PQ_SIGN_HASH: 0x18,
  PQ_STEP: 0x19,
  PQ_GET_INFO: 0x1a,
  RUN: 0x1b,
  LIST_SIGNERS: 0x1c,
} as const;

/** HybridSigner PQ ids of the pq-hegota schemes (mldsa65p = the ML-DSA-65 key, stored on chain). */
/** Schemes HybridSigner can sign (ETHSHRINCS = SHRINCS with Keccak-256, PQ id 0x31, since the ETHSHRINCS patch). */
export type HybridScheme = Scheme;
export const HS_PQ_ID: Record<HybridScheme, number> = { mldsa65: 0x01, mldsa65p: 0x01, falcon1024: 0x11, hss: 0x20, shrincs: 0x30, ethshrincs: 0x31 };

/**
 * Default paths: the ones of the old apps, so that the keys do not change.
 * ecml-signer m/44'/60'/0'/0/0 (hardened by SLIP-10), ZKNOX-HW-FALCON m/44'/9004'/0'/0/0 (fixed in that app),
 * ledger-shrincs m/44'/9005'/0'/0'/slot'. HSS ignores the path (device key).
 */
export const HS_DEFAULT_PATH: Record<HybridScheme, string> = {
  mldsa65: "m/44'/60'/0'/0/0",
  mldsa65p: "m/44'/60'/0'/0/0",
  falcon1024: "m/44'/9004'/0'/0/0",
  shrincs: "m/44'/9005'/0'/0'/0'",
  // same paths and slots as SHRINCS; the seed label differs ("ZKNOX-ETHSHRINCS"), so the keys never coincide
  ethshrincs: "m/44'/9005'/0'/0'/0'",
  hss: "m/44'/60'/0'/0/0",
};

export const HS_KEY_STATE = { NONE: 0, READY: 1, BUILDING: 2 } as const;
export const HS_FLAGS = { STATEFUL: 0x01, NVM_KEY: 0x02, STATELESS_MODE: 0x04, EXHAUSTED: 0x08, DEVICE_KEY: 0x10 } as const;
/** No HSS key yet / no SHRINCS slot for this path (create it with getPublicKey). */
export const HS_SW_NO_KEY = 0x6a88;
/** Stateful key exhausted. */
export const HS_SW_EXHAUSTED = 0xb00b;
/** The app build does not contain this signer. */
export const HS_SW_SIGNER_UNAVAILABLE = 0xb00c;
/** Review on screen / RUN without approval / HSS key still building. */
export const HS_SW_STATE = 0x6986;

export interface HybridInfo {
  keyState: number;
  flags: number;
  exhausted: boolean;
  /** next one-time index and number of one-time leaves (0 for stateless signers) */
  next: number;
  capacity: number;
  done: number;
  total: number;
  pkLen: number;
  sigMax: number;
}

const be16 = (b: Uint8Array, o: number) => (b[o] << 8) | b[o + 1];
const be32 = (b: Uint8Array, o: number) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

function parseInfo(b: Uint8Array): HybridInfo {
  if (b.length !== 18) throw new Error(`PQ_GET_INFO: ${b.length} bytes, expected 18`);
  return {
    keyState: b[0],
    flags: b[1],
    exhausted: (b[1] & HS_FLAGS.EXHAUSTED) !== 0,
    next: be32(b, 2),
    capacity: be32(b, 6),
    done: be16(b, 10),
    total: be16(b, 12),
    pkLen: be16(b, 14),
    sigMax: be16(b, 16),
  };
}

export interface HybridSignerOptions {
  /** derivation path (default HS_DEFAULT_PATH[scheme]; ignored by HSS) */
  path?: string;
  /** check every device signature on the host before returning it (default true) */
  verify?: boolean;
  /** SHRINCS key creation: tree shape (0 unbalanced, 1 balanced) and depth (default 0 / 32, as ledger-shrincs) */
  shape?: number;
  depth?: number;
  /** SHRINCS: first stateful leaf at key creation (default 0), "stateless" = stateless-only slot */
  startCounter?: number | "stateless";
  /** SHRINCS: always sign on the stateless path (5777 B) */
  stateless?: boolean;
  /** HSS: `keygen` with a deterministic test seed (TEST_INS builds only, e.g. Speculos) */
  hssTestSeed?: Uint8Array;
  /** Called when the device shows a review and waits for the user (key creation or signature). */
  onConfirmationRequest?: (what: "keygen" | "sign", hash?: Uint8Array) => void;
  /** HSS key building / tree renewal progress (PQ_STEP). */
  onStep?: (done: number, total: number, job: "keygen" | "renew") => void;
  /** Falcon: attempts when s2 does not fit the Round 3 compressed format (vanishingly rare). Default 3. */
  maxAttempts?: number;
}

export type HybridDeviceSigner = PQSigner & {
  /** PQ_GET_INFO of this signer and path */
  info(): Promise<HybridInfo>;
  /** HSS / SHRINCS: one-time signatures left (Infinity for stateless signers) */
  remaining(): Promise<number>;
};

/** App name (GET_APP_NAME): "HybridSigner". */
export async function hybridAppName(t: LedgerTransport): Promise<string> {
  return new TextDecoder().decode(await apdu(t, HS_INS.GET_APP_NAME, 0, 0, undefined, "GET_APP_NAME"));
}

/** LIST_SIGNERS: PQ ids of this build, with flags and sizes. */
export async function hybridListSigners(t: LedgerTransport): Promise<{ id: number; flags: number; pkLen: number; sigMax: number }[]> {
  const b = await apdu(t, HS_INS.LIST_SIGNERS, 0, 0, undefined, "LIST_SIGNERS");
  const out = [];
  for (let i = 0; i < b[0]; i++) {
    const o = 1 + 6 * i;
    out.push({ id: b[o], flags: b[o + 1], pkLen: be16(b, o + 2), sigMax: be16(b, o + 4) });
  }
  return out;
}

/**
 * PQ signer of `scheme` on the HybridSigner app. getPublicKey creates the key when the scheme needs it
 * (HSS / SHRINCS: on-device approval, then RUN and PQ_STEP); signHash runs the review, RUN and the chunk reads.
 */
export function ledgerHybridSigner(transport: LedgerTransport, anyScheme: Scheme, opts: HybridSignerOptions = {}): HybridDeviceSigner {
  const scheme: HybridScheme = anyScheme;
  const id = HS_PQ_ID[scheme];
  const path = packDerivationPath(opts.path ?? HS_DEFAULT_PATH[scheme]);
  const check = opts.verify ?? true;
  const what = `HybridSigner ${scheme}`;
  let pk: Uint8Array | undefined;
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(f: () => Promise<T>): Promise<T> => {
    const r = queue.then(f, f);
    queue = r.catch(() => undefined);
    return r;
  };
  const send = (ins: number, p1: number, p2: number, data?: Uint8Array, name = `INS 0x${ins.toString(16)}`) =>
    apdu(transport, ins, p1, p2, data, `${what} ${name}`);

  async function chunks(ins: number, total: number, name: string): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    for (let i = 0, off = 0; off < total; i++, off += CHUNK) {
      const len = Math.min(CHUNK, total - off);
      const d = await send(ins, i, len, undefined, `${name} ${i}`);
      if (d.length !== len) throw new Error(`${what} ${name} ${i}: ${d.length} bytes, expected ${len}`);
      parts.push(d);
    }
    return concatBytes(...parts);
  }

  const info = async () => parseInfo(await send(HS_INS.PQ_GET_INFO, 0, id, path, "PQ_GET_INFO"));

  /** PQ_STEP until the key (or HSS's next tree) is built; returns pk_len. */
  async function build(job: "keygen" | "renew"): Promise<number> {
    for (let guard = 0; guard < 10_000; guard++) {
      const s = await send(HS_INS.PQ_STEP, 8, id, undefined, "PQ_STEP");
      if (s.length !== 7) throw new Error(`${what} PQ_STEP: ${s.length} bytes`);
      opts.onStep?.(be16(s, 1), be16(s, 3), job);
      if (s[0] === 0) return be16(s, 5);
    }
    throw new Error(`${what}: key build does not end`);
  }

  function keygenParams(): Uint8Array {
    if (scheme === "shrincs" || scheme === "ethshrincs") {
      const p = new Uint8Array(6);
      p[0] = opts.shape ?? 0;
      p[1] = opts.depth ?? 32;
      new DataView(p.buffer).setUint32(2, opts.startCounter === "stateless" ? 0xffffffff : (opts.startCounter ?? 0));
      return p;
    }
    if (scheme === "hss" && opts.hssTestSeed) {
      assertLen(opts.hssTestSeed, 32, "HSS test seed");
      return concatBytes(Uint8Array.of(0x01), opts.hssTestSeed);
    }
    return new Uint8Array(0);
  }

  async function loadPk(): Promise<Uint8Array> {
    if (pk) return pk;
    const stateful = scheme === "hss" || scheme === "shrincs" || scheme === "ethshrincs";
    if (stateful) opts.onConfirmationRequest?.("keygen"); // a review opens only when the key must be created
    let k = await send(HS_INS.PQ_KEYGEN, 0, id, concatBytes(path, keygenParams()), "PQ_KEYGEN");
    if (k.length === 0) k = await send(HS_INS.RUN, 0, 0, undefined, "RUN (keygen)"); // approved on the device
    if (k.length !== 3) throw new Error(`${what} PQ_KEYGEN: ${k.length} bytes`);
    const pkLen = k[0] === 0 ? be16(k, 1) : await build("keygen");
    const key = await chunks(HS_INS.GET_PK_CHUNK, pkLen, "GET_PK_CHUNK");
    const want = { mldsa65: 1952, mldsa65p: 1952, falcon1024: 2048, hss: HSS.PK_BYTES, shrincs: 48, ethshrincs: 48 }[scheme];
    assertLen(key, want, `${what} public key`);
    if (scheme === "falcon1024") falconDecodeLedgerPk(key); // range check
    pk = key;
    return key;
  }

  function verifySig(key: Uint8Array, hash: Uint8Array, sig: Uint8Array): boolean {
    switch (scheme) {
      case "mldsa65":
      case "mldsa65p":
        return ml_dsa65.verify(sig, hash, key, { context: new Uint8Array(0) });
      case "falcon1024":
        return falcon1024.verify(sig, hash, falconEncodeNistPk(falconDecodeLedgerPk(key)));
      case "hss":
        return hssVerify(key, hash, sig);
      case "shrincs":
        return shrincsVerify(key, hash, sig);
      case "ethshrincs":
        return shrincsVerify(key, hash, sig, undefined, SHRINCS_KECCAK);
    }
  }

  async function signOnce(hash: Uint8Array): Promise<Uint8Array> {
    if (scheme === "hss") {
      const i = await info();
      if (i.keyState === HS_KEY_STATE.BUILDING) await build("renew"); // next bottom tree, every 32 signatures
    }
    const flags = (scheme === "shrincs" || scheme === "ethshrincs") && opts.stateless ? Uint8Array.of(0x01) : new Uint8Array(0);
    opts.onConfirmationRequest?.("sign", Uint8Array.from(hash));
    await send(HS_INS.PQ_SIGN_HASH, 0, id, concatBytes(path, hash, flags), "PQ_SIGN_HASH"); // pending during the review
    const r = await send(HS_INS.RUN, 0, 0, undefined, "RUN");
    const n = r[0];
    const pqLen = be16(r, 2 + n);
    if (!pqLen) throw new Error(`${what}: RUN returned no PQ signature`);
    return chunks(HS_INS.GET_SIG_CHUNK, pqLen, "GET_SIG_CHUNK");
  }

  const signer: HybridDeviceSigner = {
    scheme,
    kind: "ledger",
    info: () => serial(info),
    remaining: () =>
      serial(async () => {
        const i = await info();
        if (!(i.flags & HS_FLAGS.STATEFUL)) return Infinity;
        return i.exhausted ? 0 : Math.max(0, i.capacity - i.next);
      }),
    getPublicKey: () => serial(async () => Uint8Array.from(await loadPk())),
    signHash: (hash: Uint8Array) =>
      serial(async () => {
        assertLen(hash, 32, "hash");
        const key = await loadPk(); // also creates the stateful key / reloads the Falcon key cache
        const attempts = scheme === "falcon1024" ? (opts.maxAttempts ?? 3) : 1;
        for (let a = 0; a < attempts; a++) {
          let sig: Uint8Array;
          try {
            sig = await signOnce(hash);
          } catch (e: any) {
            // Falcon: one key cache per variant on the device; a KEYGEN on another path (another host) evicts it
            if (scheme !== "falcon1024" || e?.statusCode !== HS_SW_NO_KEY) throw e;
            pk = undefined;
            const again = await loadPk();
            if (!again.every((b, i) => b === key[i])) throw new Error(`${what}: the device key changed`);
            sig = await signOnce(hash);
          }
          if (scheme === "falcon1024") {
            assertLen(sig, 40 + 2048, `${what} signature`);
            const s2 = new Int16Array(1024);
            for (let i = 0; i < 1024; i++) s2[i] = ((sig[40 + 2 * i] | (sig[41 + 2 * i] << 8)) << 16) >> 16;
            const enc = falconEncodeSig(sig.subarray(0, 40), s2);
            if (!enc) continue; // not compressible: sign again (fresh nonce)
            sig = enc;
          }
          if (check && !verifySig(key, hash, sig)) throw new Error(`${what}: the device signature does not verify`);
          return sig;
        }
        throw new Error(`${what}: no compressible Falcon signature after retries`);
      }),
  };
  // the device signs FIPS 204; the host adds the hint, computed from public data
  return scheme === "mldsa65p" ? withMldsa65Hint(signer) : signer;
}
