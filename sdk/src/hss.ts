// HSS / LMS (RFC 8554, RFC 9858, NIST SP 800-208) with SHA-256 and SHA-256/192.
//
// - `hssVerify`: generic verifier, every SHA-256 and SHA-256/192 LMS / LM-OTS type of RFC 8554 and RFC 9858.
// - `HssKey`: the key of the ZKNOX Keycard applet (keycard-hss 0.1.0): two levels of LMS_SHA256_M24_H5 with
//   LMOTS_SHA256_N24_W2, 1024 signatures, 52-byte public key, 5212-byte signature. Every random value of the
//   applet is SHA-256(seed || u8(label) || u16(index)) here, exactly as the applet in test mode
//   (keycard-hss ref/hss_ref.py CardModel): with the same 32-byte seed the software key, the Keycard in test
//   mode and the Ledger app in test mode give the same bytes.
//
// This file is stateless: it signs whatever index it is given. The one-time-signature safety (never sign two
// messages with one index) belongs to the caller: see `softHssSigner` (hss-signer.ts).
import { sha256 } from "@noble/hashes/sha2.js";
import { assertLen, concatBytes } from "./bytes.js";

const D_PBLC = 0x8080;
const D_MESG = 0x8181;
const D_LEAF = 0x8282;
const D_INTR = 0x8383;

/** LM-OTS typecode -> n, w, p, ls (RFC 8554 table 1, RFC 9858 table 1). */
const LMOTS: Record<number, [number, number, number, number]> = {
  1: [32, 1, 265, 7],
  2: [32, 2, 133, 6],
  3: [32, 4, 67, 4],
  4: [32, 8, 34, 0],
  5: [24, 1, 200, 8],
  6: [24, 2, 101, 6],
  7: [24, 4, 51, 4],
  8: [24, 8, 26, 0],
};
/** LMS typecode -> m, h. */
const LMS: Record<number, [number, number]> = {
  5: [32, 5],
  6: [32, 10],
  7: [32, 15],
  8: [32, 20],
  9: [32, 25],
  10: [24, 5],
  11: [24, 10],
  12: [24, 15],
  13: [24, 20],
  14: [24, 25],
};

/** The parameter set of the ZKNOX Keycard applet (keycard-hss 0.1.0), also used by the Ledger app and the soft signer. */
export const HSS = {
  LEVELS: 2,
  LMS_TYPE: 10, // LMS_SHA256_M24_H5
  OTS_TYPE: 6, // LMOTS_SHA256_N24_W2
  N: 24,
  P: 101,
  H: 5,
  LEAVES: 32,
  MAX_SIGNATURES: 1024,
  PK_BYTES: 52,
  SIG_BYTES: 5212,
  /** Nspk || signature of the bottom tree by the top tree || bottom public key: the same for 32 signatures. */
  TREE_SIG_BYTES: 2632,
  /** u32 leaf || u32 LM-OTS type || C */
  SIG_HEAD_BYTES: 32,
  /** 101 chain values || u32 LMS type || path of 5 nodes */
  SIG_TAIL_BYTES: 2548,
  SEED_BYTES: 32,
} as const;

const u32 = (x: number) => Uint8Array.of(x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255);
const u16 = (x: number) => Uint8Array.of((x >>> 8) & 255, x & 255);
const rd32 = (b: Uint8Array, o: number) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

function H(n: number, ...parts: Uint8Array[]): Uint8Array {
  return sha256(parts.length === 1 ? parts[0] : concatBytes(...parts)).subarray(0, n);
}

function coef(S: Uint8Array, i: number, w: number): number {
  return (S[Math.floor((i * w) / 8)] >> (8 - (w * (i % (8 / w)) + w))) & ((1 << w) - 1);
}

function withChecksum(Q: Uint8Array, n: number, w: number, ls: number): Uint8Array {
  let sum = 0;
  for (let i = 0; i < (n * 8) / w; i++) sum += (1 << w) - 1 - coef(Q, i, w);
  return concatBytes(Q, u16((sum << ls) & 0xffff));
}

/**
 * One chain: x -> H(I || u32(q) || u16(i) || u8(j) || x) for j in [start, end). The hash input is built once
 * (one SHA-256 block for n = 24) and updated in place.
 */
function chain(n: number, I: Uint8Array, q: number, i: number, x: Uint8Array, start: number, end: number): Uint8Array {
  if (start >= end) return x;
  const buf = new Uint8Array(23 + n);
  buf.set(I, 0);
  buf.set(u32(q), 16);
  buf.set(u16(i), 20);
  buf.set(x, 23);
  for (let j = start; j < end; j++) {
    buf[22] = j;
    buf.set(sha256(buf).subarray(0, n), 23);
  }
  return buf.slice(23);
}

// ------------------------------------------------------------------------------------------ verification

function otsCandidate(I: Uint8Array, q: number, sig: Uint8Array, msg: Uint8Array, expectedType: number): Uint8Array | null {
  const ots = rd32(sig, 0);
  if (ots !== expectedType || !LMOTS[ots]) return null;
  const [n, w, p, ls] = LMOTS[ots];
  if (sig.length !== 4 + n * (p + 1)) return null;
  const C = sig.subarray(4, 4 + n);
  const S = withChecksum(H(n, I, u32(q), u16(D_MESG), C, msg), n, w, ls);
  const zs: Uint8Array[] = [];
  for (let i = 0; i < p; i++) {
    const y = sig.subarray(4 + n * (i + 1), 4 + n * (i + 2));
    zs.push(chain(n, I, q, i, y, coef(S, i, w), (1 << w) - 1));
  }
  return H(n, I, u32(q), u16(D_PBLC), ...zs);
}

/** Length of the LMS signature that starts at sig[off], from its two typecodes; -1 if unknown. */
function lmsSigLen(sig: Uint8Array, off: number): number {
  if (sig.length < off + 8) return -1;
  const ots = LMOTS[rd32(sig, off + 4)];
  if (!ots) return -1;
  const o = off + 8 + ots[0] * (ots[2] + 1);
  if (sig.length < o + 4) return -1;
  const lms = LMS[rd32(sig, o)];
  if (!lms) return -1;
  return o + 4 + lms[0] * lms[1] - off;
}

/** RFC 8554 section 5.4.2. */
export function lmsVerify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  if (pub.length < 8) return false;
  const lmsType = rd32(pub, 0);
  const otsType = rd32(pub, 4);
  if (!LMS[lmsType] || !LMOTS[otsType]) return false;
  const [m, h] = LMS[lmsType];
  const [n, , p] = LMOTS[otsType];
  if (pub.length !== 24 + m || sig.length !== 12 + n * (p + 1) + m * h) return false;
  const I = pub.subarray(8, 24);
  const root = pub.subarray(24);
  const q = rd32(sig, 0);
  const otsLen = 4 + n * (p + 1);
  if (rd32(sig, 4 + otsLen) !== lmsType || q >= 2 ** h) return false;
  const K = otsCandidate(I, q, sig.subarray(4, 4 + otsLen), msg, otsType);
  if (!K) return false;
  let r = 2 ** h + q;
  let tmp = H(m, I, u32(r), u16(D_LEAF), K);
  const path = sig.subarray(8 + otsLen);
  for (let k = 0; k < h; k++) {
    const sib = path.subarray(k * m, (k + 1) * m);
    tmp = r & 1 ? H(m, I, u32(r >>> 1), u16(D_INTR), sib, tmp) : H(m, I, u32(r >>> 1), u16(D_INTR), tmp, sib);
    r >>>= 1;
  }
  return equal(tmp, root);
}

/** RFC 8554 section 6.3, any number of levels and any SHA-256 / SHA-256/192 LMS and LM-OTS types. */
export function hssVerify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  if (pub.length < 4 || sig.length < 4) return false;
  const levels = rd32(pub, 0);
  if (levels < 1 || levels > 8 || rd32(sig, 0) !== levels - 1) return false;
  let key = pub.subarray(4);
  let off = 4;
  for (let l = 0; l < levels - 1; l++) {
    const len = lmsSigLen(sig, off);
    if (len < 0) return false;
    const signed = sig.subarray(off, off + len);
    off += len;
    if (sig.length < off + 4 || !LMS[rd32(sig, off)]) return false;
    const childLen = 24 + LMS[rd32(sig, off)][0];
    if (sig.length < off + childLen) return false;
    const child = sig.subarray(off, off + childLen);
    off += childLen;
    if (!lmsVerify(key, child, signed)) return false;
    key = child;
  }
  return lmsVerify(key, msg, sig.subarray(off));
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// ------------------------------------------------------------------------------------------ the Keycard key

/** Labels of the random values of the applet (keycard-hss HssApplet RND_*). */
const RND = { TOP_I: 0, TOP_SEED: 1, BOTTOM_I: 2, BOTTOM_SEED: 3, TREE_SIG_C: 4, SIG_C: 5 } as const;

interface Tree {
  I: Uint8Array;
  seed: Uint8Array;
  /** nodes[r] for r in 1..63 */
  nodes: Uint8Array[];
}

function otsPublic(I: Uint8Array, q: number, seed: Uint8Array): Uint8Array {
  const { N, P } = HSS;
  const ys: Uint8Array[] = [];
  for (let i = 0; i < P; i++) {
    const x = H(N, I, u32(q), u16(i), Uint8Array.of(0xff), seed);
    ys.push(chain(N, I, q, i, x, 0, 3));
  }
  return H(N, I, u32(q), u16(D_PBLC), ...ys);
}

function buildTree(I: Uint8Array, seed: Uint8Array): Tree {
  const { N, LEAVES } = HSS;
  const nodes: Uint8Array[] = new Array(2 * LEAVES);
  for (let q = 0; q < LEAVES; q++) nodes[LEAVES + q] = H(N, I, u32(LEAVES + q), u16(D_LEAF), otsPublic(I, q, seed));
  for (let r = LEAVES - 1; r >= 1; r--) nodes[r] = H(N, I, u32(r), u16(D_INTR), nodes[2 * r], nodes[2 * r + 1]);
  return { I, seed, nodes };
}

function lmsPublic(t: Tree): Uint8Array {
  return concatBytes(u32(HSS.LMS_TYPE), u32(HSS.OTS_TYPE), t.I, t.nodes[1]);
}

/** u32(leaf) || u32(OTS type) || C || y[0..100] || u32(LMS type) || path: an LMS signature of the applet's tree. */
function lmsSign(t: Tree, leaf: number, C: Uint8Array, msg: Uint8Array): Uint8Array {
  const { N, P, H: h, LEAVES } = HSS;
  const S = withChecksum(H(N, t.I, u32(leaf), u16(D_MESG), C, msg), N, 2, 6);
  const ys: Uint8Array[] = [];
  for (let i = 0; i < P; i++) {
    const x = H(N, t.I, u32(leaf), u16(i), Uint8Array.of(0xff), t.seed);
    ys.push(chain(N, t.I, leaf, i, x, 0, coef(S, i, 2)));
  }
  const r = LEAVES + leaf;
  const path: Uint8Array[] = [];
  for (let k = 0; k < h; k++) path.push(t.nodes[(r >>> k) ^ 1]);
  return concatBytes(u32(leaf), u32(HSS.OTS_TYPE), C, ...ys, u32(HSS.LMS_TYPE), ...path);
}

/**
 * The HSS key of the ZKNOX Keycard applet, as a function of a 32-byte secret seed (applet test mode, keycard-hss
 * ADR-005). Stateless: `sign(q, msg)` signs with index q, whatever was signed before. Bottom trees are built on
 * demand (13,000 SHA-256 calls each) and the last one is cached.
 */
export class HssKey {
  readonly #seed: Uint8Array;
  readonly #top: Tree;
  #bottom?: { t: number; tree: Tree; treeSig: Uint8Array };

  constructor(seed: Uint8Array) {
    assertLen(seed, HSS.SEED_BYTES, "HSS seed");
    this.#seed = Uint8Array.from(seed);
    this.#top = buildTree(this.#rnd(RND.TOP_I, 0, 16), this.#rnd(RND.TOP_SEED, 0, HSS.N));
  }

  #rnd(label: number, index: number, len: number): Uint8Array {
    return sha256(concatBytes(this.#seed, Uint8Array.of(label), u16(index))).slice(0, len);
  }

  /** u32(2) || u32(LMS type) || u32(LM-OTS type) || I || root: 52 bytes. */
  publicKey(): Uint8Array {
    return concatBytes(u32(HSS.LEVELS), lmsPublic(this.#top));
  }

  #bottomTree(t: number) {
    if (this.#bottom?.t !== t) {
      const tree = buildTree(this.#rnd(RND.BOTTOM_I, t, 16), this.#rnd(RND.BOTTOM_SEED, t, HSS.N));
      const pub1 = lmsPublic(tree);
      const sig0 = lmsSign(this.#top, t, this.#rnd(RND.TREE_SIG_C, t, HSS.N), pub1);
      this.#bottom = { t, tree, treeSig: concatBytes(u32(HSS.LEVELS - 1), sig0, pub1) };
    }
    return this.#bottom;
  }

  /** The part of the signatures 32 t .. 32 t + 31 that they share (2632 bytes). */
  treeSignature(t: number): Uint8Array {
    if (!Number.isInteger(t) || t < 0 || t >= HSS.MAX_SIGNATURES / HSS.LEAVES) throw new Error(`HSS: bad bottom tree ${t}`);
    return Uint8Array.from(this.#bottomTree(t).treeSig);
  }

  /** HSS signature number q (0..1023) of `msg`: 5212 bytes. Stateless: the caller must never reuse q. */
  sign(q: number, msg: Uint8Array): Uint8Array {
    if (!Number.isInteger(q) || q < 0 || q >= HSS.MAX_SIGNATURES) throw new Error(`HSS: bad signature index ${q}`);
    const t = q >>> 5;
    const b = this.#bottomTree(t);
    return concatBytes(b.treeSig, lmsSign(b.tree, q & 31, this.#rnd(RND.SIG_C, q, HSS.N), msg));
  }
}

/** Index of an HSS signature of the applet's parameter set: 32 * (bottom tree) + leaf. */
export function hssSignatureIndex(sig: Uint8Array): number {
  assertLen(sig, HSS.SIG_BYTES, "HSS signature");
  return 32 * rd32(sig, 4) + rd32(sig, HSS.TREE_SIG_BYTES);
}

/**
 * The on-chain verifier takes the raw HSS public key (52 bytes for the Keycard set) and the raw HSS signature
 * (5212 bytes): these only check that they parse.
 */
export function hssVerifierPk(rawPk: Uint8Array): Uint8Array {
  if (rawPk.length < 4 + 24 + 24 || rawPk.length > 4 + 24 + 32) throw new Error(`HSS public key: bad length ${rawPk.length}`);
  return Uint8Array.from(rawPk);
}

export function hssVerifierSig(rawSig: Uint8Array): Uint8Array {
  if (rawSig.length < 4) throw new Error("HSS signature: too short");
  return Uint8Array.from(rawSig);
}
