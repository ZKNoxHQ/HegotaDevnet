// ZKNOX SHRINCS Ledger app (ledger-shrincs/), CLA 0xE0:
//   GET_INFO 0x60  P1 = slot -> status(1) shape(1) depth(1) exhausted(1) next_ctr(4) capacity(4) pk(48)
//   KEYGEN   0x61  P1 = slot, data = shape(1) depth(1) start_ctr(4 BE, 0xFFFFFFFF = stateless only); on-device
//                  review (tree, first leaf, key fingerprint SHA-256(pk)[0:8]); idempotent for the same tree,
//                  0x6986 for another tree on an initialized slot
//   SIGN     0x62  P1 = slot, P2 = 0 auto / 1 stateless, data = 32-byte hash; Blind signing must be ON (else
//                  0xB00A); on-device review (stateful "n of N" or stateless, hash); 0x6985 when rejected
//   SIGN_RUN 0x63  P1 = slot: the device burns the counter in NVM, then computes; returns the length (2 B BE)
//   GET_SIG  0x64  P1 = chunk index (250-byte chunks)
// The state counter lives on the device only; the host can never choose or rewind it.
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { assertLen, concatBytes } from "../bytes.js";
import { shrincsVerify, type ShrincsStructure } from "../shrincs.js";
import type { LedgerTransport, PQSigner } from "../types.js";
import { apdu } from "./apdu.js";

export const SHRINCS_INS = { GET_INFO: 0x60, KEYGEN: 0x61, SIGN: 0x62, SIGN_RUN: 0x63, GET_SIG: 0x64 } as const;
const SIG_CHUNK = 250;

export interface ShrincsLedgerInfo {
  ready: boolean;
  shape: number;
  depth: number;
  exhausted: boolean;
  nextCounter: number;
  capacity: number;
  publicKey: Uint8Array;
  /** SHA-256(pk)[0:8] in hex, as shown on the device at key creation */
  fingerprint: string;
}

function parseInfo(d: Uint8Array): ShrincsLedgerInfo {
  if (d.length !== 60) throw new Error(`SHRINCS GET_INFO: ${d.length} bytes, expected 60`);
  const v = new DataView(d.buffer, d.byteOffset, d.length);
  const publicKey = Uint8Array.from(d.subarray(12, 60));
  return {
    ready: d[0] === 1,
    shape: d[1],
    depth: d[2],
    exhausted: d[3] === 1,
    nextCounter: v.getUint32(4),
    capacity: v.getUint32(8),
    publicKey,
    fingerprint: Array.from(sha256(publicKey).subarray(0, 8), (b) => b.toString(16).padStart(2, "0")).join(""),
  };
}

export async function shrincsLedgerInfo(t: LedgerTransport, slot = 0): Promise<ShrincsLedgerInfo> {
  return parseInfo(await apdu(t, SHRINCS_INS.GET_INFO, slot, 0, undefined, "SHRINCS GET_INFO"));
}

export interface ShrincsLedgerOptions extends Partial<ShrincsStructure> {
  /** key slot 0..3 (m/44'/9005'/0'/0'/slot'); default 0 */
  slot?: number;
  /** first stateful counter when the key is created (default 0); "stateless" for a key restored without its state */
  startCounter?: number | "stateless";
  /** always sign on the stateless path */
  stateless?: boolean;
  /** check every device signature with shrincsVerify before returning it (default true) */
  verify?: boolean;
  /** called when the device waits for the user: key creation review or signature review */
  onConfirmationRequest?: (what: "keygen" | "sign", detail: { hash?: Uint8Array; info: ShrincsLedgerInfo }) => void;
}

/**
 * SHRINCS signer on the ZKNOX SHRINCS Ledger app. getPublicKey creates the key on first use (on-device review,
 * default tree unbalanced depth 32 = 33 stateful signatures), then signatures follow the device's counter.
 */
export function ledgerShrincsSigner(transport: LedgerTransport, opts: ShrincsLedgerOptions = {}): PQSigner & {
  info(): Promise<ShrincsLedgerInfo>;
} {
  const slot = opts.slot ?? 0;
  const shape = opts.shape ?? 0;
  const depth = opts.depth ?? 32;
  const check = opts.verify ?? true;
  let pk: Uint8Array | undefined;

  async function ensureKey(): Promise<ShrincsLedgerInfo> {
    const info = await shrincsLedgerInfo(transport, slot);
    if (info.ready) return info;
    const start = opts.startCounter === "stateless" ? 0xffffffff : (opts.startCounter ?? 0);
    const data = new Uint8Array(6);
    data[0] = shape;
    data[1] = depth;
    new DataView(data.buffer).setUint32(2, start);
    opts.onConfirmationRequest?.("keygen", { info });
    return parseInfo(await apdu(transport, SHRINCS_INS.KEYGEN, slot, 0, data, "SHRINCS KEYGEN"));
  }

  return {
    scheme: "shrincs",
    kind: "ledger",
    info: () => shrincsLedgerInfo(transport, slot),
    async getPublicKey() {
      const info = await ensureKey();
      pk = info.publicKey;
      return Uint8Array.from(pk);
    },
    async signHash(hash: Uint8Array) {
      assertLen(hash, 32, "hash");
      const info = await ensureKey();
      pk = info.publicKey;
      opts.onConfirmationRequest?.("sign", { hash, info });
      await apdu(transport, SHRINCS_INS.SIGN, slot, opts.stateless ? 1 : 0, hash, "SHRINCS SIGN");
      const len = await apdu(transport, SHRINCS_INS.SIGN_RUN, slot, 0, undefined, "SHRINCS SIGN_RUN");
      const n = (len[0] << 8) | len[1];
      const parts: Uint8Array[] = [];
      for (let i = 0, got = 0; got < n; i++) {
        const c = await apdu(transport, SHRINCS_INS.GET_SIG, i, 0, undefined, `SHRINCS GET_SIG ${i}`);
        if (c.length !== Math.min(SIG_CHUNK, n - got)) throw new Error(`SHRINCS GET_SIG ${i}: ${c.length} bytes`);
        parts.push(c);
        got += c.length;
      }
      const sig = concatBytes(...parts);
      if (check && !shrincsVerify(pk, hash, sig)) throw new Error("SHRINCS: the device signature does not verify");
      return sig;
    },
  };
}

/**
 * Host-side copy of the device's seed derivation (tests with a known mnemonic, e.g. Speculos):
 * SLIP-10 ed25519 with HMAC key "SHRINCS seed" on m/44'/9005'/0'/0'/slot', then
 * seed48 = SHA-256("ZKNOX-SHRINCS" || 0 || k || c) || SHA-256("ZKNOX-SHRINCS" || 1 || k || c)[0:16].
 */
export function shrincsLedgerSeed(bip39Seed: Uint8Array, slot = 0, variant: "shrincs" | "ethshrincs" = "shrincs"): Uint8Array {
  let I = hmac(sha512, new TextEncoder().encode("SHRINCS seed"), bip39Seed);
  for (const i of [44, 9005, 0, 0, slot]) {
    const idx = new Uint8Array(4);
    new DataView(idx.buffer).setUint32(0, (i | 0x80000000) >>> 0);
    I = hmac(sha512, I.subarray(32), concatBytes(Uint8Array.of(0), I.subarray(0, 32), idx));
  }
  // HybridSigner: ETHSHRINCS keys of the same path use the label "ZKNOX-ETHSHRINCS"
  const label = new TextEncoder().encode(variant === "ethshrincs" ? "ZKNOX-ETHSHRINCS" : "ZKNOX-SHRINCS");
  const h0 = sha256(concatBytes(label, Uint8Array.of(0), I));
  const h1 = sha256(concatBytes(label, Uint8Array.of(1), I));
  return concatBytes(h0, h1.subarray(0, 16));
}

