// SHRINCS (draft BIP-363, shrincs-bip v0.2.0, the version verified on chain by ZKNoxHQ/ethshrincs):
// key generation, stateful (FXMSS / WOTS+C) and stateless (SLH-DSA n=16, k=10, a=13, d=5, h'=9, w=16)
// signing, verification. Same algorithms, byte for byte, as the reference implementation (impl/shrincs.py)
// and as the ZKNOX SHRINCS Ledger app (ledger-shrincs/src/shrincs/shrincs.c).
//
// Every hash is SHA-256; tweaked hashes are SHA-256(pk_seed || 0^48 || ADRS(22) || M)[:16], computed from a
// cached state after the first 64-byte block.
//
// STATE: a stateful leaf must never sign twice. `shrincsSigner` takes a ShrincsStateStore and commits the next
// counter BEFORE it computes the signature that uses the current one; when the tree is exhausted (or the store
// says the state is lost) it signs on the stateless path.
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { hmac } from "@noble/hashes/hmac.js";
import { assertLen, concatBytes } from "./bytes.js";
import type { PQSigner } from "./types.js";

export const SHRINCS = {
  PK_BYTES: 48,
  SL_SIG_BYTES: 5777,
  FXMSS_HEIGHT: 255,
  SHAPE_UNBALANCED: 0,
  SHAPE_BALANCED: 1,
  /** leaf-index width ceil(min(depth, 32)/8) is the same in shrincs-bip v0.2.0 (64-bit cap) and later (32-bit cap) up to 32 */
  UXMSS_MAX_DEPTH: 32,
  /** a balanced tree is re-hashed in full at every signature (2^depth WOTS+C keys) */
  BXMSS_MAX_DEPTH: 16,
} as const;

/** Byte size of a stateful signature whose leaf is at depth p. */
export const shrincsSfSigBytes = (p: number): number => 1 + 16 + Math.ceil(Math.min(p, 32) / 8) + 2 + 512 + 16 * p;

/** Leaf depth of a stateful signature (from its length), or undefined for a stateless / malformed one. */
export function shrincsLeafDepth(sig: Uint8Array): number | undefined {
  if (sig.length === 0 || sig[0] === 0xff) return undefined;
  const p = 255 - sig[0];
  return shrincsSfSigBytes(p) === sig.length ? p : undefined;
}

const A = {
  SL_WOTS_TW_HASH: 0,
  SL_WOTS_TW_PK: 1,
  SL_XMSS_TREE: 2,
  SL_FORS_TREE: 3,
  SL_FORS_ROOTS: 4,
  SL_WOTS_TW_PRF: 5,
  SL_FORS_PRF: 6,
  SF_WOTS_C_HASH: 16,
  SF_WOTS_C_PK: 17,
  SF_FXMSS_TREE: 18,
  SF_WOTS_C_PRF: 21,
  SF_WOTS_C_GRIND: 22,
} as const;

function adrs(height: number, index: bigint, type: number, w1 = 0, w2 = 0, w3 = 0): Uint8Array {
  const a = new Uint8Array(22);
  const v = new DataView(a.buffer);
  a[0] = height;
  v.setBigUint64(1, index);
  a[9] = type;
  v.setUint32(10, w1 >>> 0);
  v.setUint32(14, w2 >>> 0);
  v.setUint32(18, w3 >>> 0);
  return a;
}

function base2b(x: Uint8Array, b: number, outLen: number): number[] {
  const out: number[] = [];
  let j = 0,
    bits = 0,
    total = 0;
  for (let o = 0; o < outLen; o++) {
    while (bits < b) {
      total = ((total << 8) | (j < x.length ? x[j] : 0)) >>> 0;
      j++;
      bits += 8;
    }
    bits -= b;
    out.push(total >>> bits);
    total &= (1 << bits) - 1;
  }
  return out;
}

export type ShrincsStructure = { shape: 0 | 1; depth: number };

export interface ShrincsSecretKey {
  skSeed: Uint8Array;
  skPrf: Uint8Array;
  pkSeed: Uint8Array;
  slRoot: Uint8Array;
  sfRoot: Uint8Array;
  shape: 0 | 1;
  depth: number;
}

/**
 * Hash family of a SHRINCS variant.
 *  - SHRINCS (SHA-256, the draft BIP): T(pk_seed, ADRS, M) = SHA-256(pk_seed || 0^48 || ADRS || M)[:16],
 *    H_msg / H_grind with SHA-256, PRF_msg = HMAC-SHA-256.
 *  - ETHSHRINCS (Keccak-256, for the EVM): T = Keccak-256(pk_seed || ADRS || M)[:16] (no 48-byte pad: it only
 *    served the SHA-256 midstate), H_msg / H_grind with Keccak-256, PRF_msg = HMAC-Keccak-256. Same structure,
 *    same parameters, same sizes, same signature and key layouts.
 */
export interface ShrincsHash {
  readonly name: "SHRINCS" | "ETHSHRINCS";
  /** byte length of the zero pad after pk_seed in the tweaked hashes */
  readonly pad: number;
  h(data: Uint8Array): Uint8Array;
  mac(key: Uint8Array, data: Uint8Array): Uint8Array;
}
export const SHRINCS_SHA256: ShrincsHash = { name: "SHRINCS", pad: 48, h: (d) => sha256(d), mac: (k, d) => hmac(sha256, k, d) };
export const SHRINCS_KECCAK: ShrincsHash = { name: "ETHSHRINCS", pad: 0, h: (d) => keccak_256(d), mac: (k, d) => hmac(keccak_256, k, d) };

class Ctx {
  private mid: ReturnType<typeof sha256.create> | undefined;
  private prefix: Uint8Array;
  constructor(
    readonly k: { skSeed: Uint8Array; pkSeed: Uint8Array; shape: number; depth: number },
    readonly H: ShrincsHash = SHRINCS_SHA256,
  ) {
    this.prefix = new Uint8Array(16 + H.pad);
    this.prefix.set(k.pkSeed);
    // SHA-256: the first 64-byte block pk_seed || 0^48 is hashed once
    if (H === SHRINCS_SHA256) this.mid = sha256.create().update(this.prefix);
  }
  th(a: Uint8Array, ...m: Uint8Array[]): Uint8Array {
    if (this.mid) {
      const h = this.mid.clone().update(a);
      for (const x of m) h.update(x);
      return h.digest().subarray(0, 16);
    }
    return this.H.h(concatBytes(this.prefix, a, ...m)).subarray(0, 16);
  }
  /** WOTS+C public key of the FXMSS leaf (height, index) */
  wcSk(height: number, index: bigint, chain: number): Uint8Array {
    return this.th(adrs(height, index, A.SF_WOTS_C_PRF, ((this.k.shape << 24) | (this.k.depth << 16)) >>> 0, chain), this.k.skSeed);
  }
  wcChain(height: number, index: bigint, chain: number, start: number, stop: number, node: Uint8Array): Uint8Array {
    for (let j = start; j < stop; j++) node = this.th(adrs(height, index, A.SF_WOTS_C_HASH, 0, chain, j), node);
    return node;
  }
  wcPk(height: number, index: bigint): Uint8Array {
    const tips: Uint8Array[] = [];
    for (let i = 0; i < 32; i++) tips.push(this.wcChain(height, index, i, 0, 15, this.wcSk(height, index, i)));
    return this.th(adrs(height, index, A.SF_WOTS_C_PK), ...tips);
  }
  fxParent(height: number, index: bigint, l: Uint8Array, r: Uint8Array): Uint8Array {
    return this.th(adrs(height, index, A.SF_FXMSS_TREE), l, r);
  }
  /** unbalanced spine node S_from (S_d = last leaf, S_q = H(S_{q+1} || L_{q+1})); from = 0 gives sf_root */
  uxSpine(from: number): Uint8Array {
    const d = this.k.depth;
    let s = this.wcPk(255 - d, 0n);
    for (let q = d; q > from; q--) s = this.fxParent(255 - (q - 1), 0n, s, this.wcPk(255 - q, 1n));
    return s;
  }
  wtSk(layer: number, tree: bigint, kp: number, chain: number): Uint8Array {
    return this.th(adrs(layer, tree, A.SL_WOTS_TW_PRF, kp, chain), this.k.skSeed);
  }
  wtChain(layer: number, tree: bigint, kp: number, chain: number, start: number, stop: number, node: Uint8Array): Uint8Array {
    for (let j = start; j < stop; j++) node = this.th(adrs(layer, tree, A.SL_WOTS_TW_HASH, kp, chain, j), node);
    return node;
  }
  xmssLeaf(layer: number, tree: bigint, kp: number): Uint8Array {
    const tips: Uint8Array[] = [];
    for (let i = 0; i < 35; i++) tips.push(this.wtChain(layer, tree, kp, i, 0, 15, this.wtSk(layer, tree, kp, i)));
    return this.th(adrs(layer, tree, A.SL_WOTS_TW_PK, kp), ...tips);
  }
}

/** Perfect tree of height H; returns the root and the authentication path of `target`. */
function treehash(
  H: number,
  leaf: (i: number) => Uint8Array,
  node: (h: number, idx: number, l: Uint8Array, r: Uint8Array) => Uint8Array,
  target = 0,
): { root: Uint8Array; auth: Uint8Array[] } {
  const stack: { n: Uint8Array; h: number }[] = [];
  const auth: Uint8Array[] = new Array(H);
  for (let i = 0; i < 2 ** H; i++) {
    let n = leaf(i),
      h = 0,
      idx = i;
    if (idx === (target ^ 1)) auth[0] = n;
    while (stack.length && stack[stack.length - 1].h === h) {
      const l = stack.pop()!.n;
      h++;
      idx = Math.floor(idx / 2);
      n = node(h, idx, l, n);
      if (h < H && idx === (Math.floor(target / 2 ** h) ^ 1)) auth[h] = n;
    }
    stack.push({ n, h });
  }
  return { root: stack[0].n, auth };
}

function checkStructure({ shape, depth }: ShrincsStructure) {
  if (shape !== 0 && shape !== 1) throw new Error(`SHRINCS: unknown tree shape ${shape}`);
  const max = shape === 0 ? SHRINCS.UXMSS_MAX_DEPTH : SHRINCS.BXMSS_MAX_DEPTH;
  if (!Number.isInteger(depth) || depth < 1 || depth > max) throw new Error(`SHRINCS: depth ${depth} not in [1, ${max}]`);
}

export const shrincsCapacity = ({ shape, depth }: ShrincsStructure): number => (shape === 0 ? depth + 1 : 2 ** depth);

/** Leaf (index, height) of the ctr-th stateful signature, or undefined past the tree (shrincs_sf_leaf_select). */
export function shrincsLeafSelect({ shape, depth }: ShrincsStructure, ctr: number): { index: number; height: number } | undefined {
  if (shape === 0) {
    if (ctr === depth) return { index: 0, height: 255 - depth };
    if (ctr >= 0 && ctr < depth) return { index: 1, height: 254 - ctr };
    return undefined;
  }
  return ctr >= 0 && ctr < 2 ** depth ? { index: ctr, height: 255 - depth } : undefined;
}

/** shrincs_keygen(seed, sf_structure): seed = sk_seed || sk_prf || pk_seed (48 bytes). */
export function shrincsKeygen(seed: Uint8Array, structure: ShrincsStructure, H: ShrincsHash = SHRINCS_SHA256): { publicKey: Uint8Array; secretKey: ShrincsSecretKey } {
  assertLen(seed, 48, "SHRINCS seed");
  checkStructure(structure);
  const base = { skSeed: seed.slice(0, 16), skPrf: seed.slice(16, 32), pkSeed: seed.slice(32, 48), ...structure };
  const c = new Ctx(base, H);
  const slRoot = treehash(9, (kp) => c.xmssLeaf(4, 0n, kp), (h, idx, l, r) => c.th(adrs(4, 0n, A.SL_XMSS_TREE, 0, h, idx), l, r)).root;
  const sfRoot =
    structure.shape === 0
      ? c.uxSpine(0)
      : treehash(structure.depth, (i) => c.wcPk(255 - structure.depth, BigInt(i)), (h, idx, l, r) => c.fxParent(255 - structure.depth + h, BigInt(idx), l, r)).root;
  const secretKey: ShrincsSecretKey = { ...base, slRoot: Uint8Array.from(slRoot), sfRoot: Uint8Array.from(sfRoot) };
  return { publicKey: concatBytes(base.pkSeed, slRoot, sfRoot), secretKey };
}

const ctxPrefix = (ctx: Uint8Array) => {
  if (ctx.length > 255) throw new Error("SHRINCS: context over 255 bytes");
  return concatBytes(Uint8Array.of(0, ctx.length), ctx);
};

const leaf9 = (height: number, index: number) => {
  const b = new Uint8Array(9);
  b[0] = height;
  new DataView(b.buffer).setBigUint64(1, BigInt(index));
  return b;
};

/** Stateful signature with counter `ctr` (the caller guarantees ctr was never used before). */
export function shrincsSignStateful(sk: ShrincsSecretKey, ctr: number, msg: Uint8Array, ctx: Uint8Array = new Uint8Array(0), H: ShrincsHash = SHRINCS_SHA256): Uint8Array {
  const pos = shrincsLeafSelect(sk, ctr);
  if (!pos) throw new Error(`SHRINCS: counter ${ctr} is past the stateful tree`);
  const { index, height } = pos;
  const p = 255 - height;
  const c = new Ctx(sk, H);
  const bound = concatBytes(ctxPrefix(ctx), sk.slRoot, msg);
  const l9 = leaf9(height, index);
  const prfKey = concatBytes(sk.skPrf, new Uint8Array(48).fill(0xff));
  const R = H.mac(prfKey, concatBytes(sk.pkSeed, l9, bound)).subarray(0, 16);
  const digest = H.h(concatBytes(R, sk.pkSeed, H.h(concatBytes(R, sk.pkSeed, sk.sfRoot, l9, bound)), l9));
  const g = concatBytes(adrs(height, BigInt(index), A.SF_WOTS_C_GRIND).subarray(0, 10), digest, new Uint8Array(10));
  let counter = 0,
    idx: number[] = [];
  for (; counter < 65536; counter++) {
    g[50] = counter >> 8;
    g[51] = counter & 255;
    idx = base2b(c.th(new Uint8Array(0), g), 4, 32);
    if (idx.reduce((a, b) => a + b, 0) === 240) break;
  }
  if (counter === 65536) throw new Error("SHRINCS: WOTS+C grinding exhausted");
  const ib = Math.ceil(Math.min(p, 32) / 8);
  const indexBytes = new Uint8Array(ib);
  for (let i = 0; i < ib; i++) indexBytes[i] = Number((BigInt(index) >> BigInt(8 * (ib - 1 - i))) & 255n);
  const chains: Uint8Array[] = [];
  for (let i = 0; i < 32; i++) chains.push(c.wcChain(height, BigInt(index), i, 0, idx[i], c.wcSk(height, BigInt(index), i)));
  let auth: Uint8Array[];
  if (sk.shape === 1) {
    auth = treehash(sk.depth, (i) => c.wcPk(255 - sk.depth, BigInt(i)), (h, j, l, r) => c.fxParent(255 - sk.depth + h, BigInt(j), l, r), index).auth;
  } else {
    auth = [ctr < sk.depth ? c.uxSpine(ctr + 1) : c.wcPk(255 - sk.depth, 1n)];
    for (let l = 1; l < p; l++) auth.push(c.wcPk(255 - (p - l), 1n));
  }
  return concatBytes(Uint8Array.of(height), R, indexBytes, Uint8Array.of(counter >> 8, counter & 255), ...chains, ...auth);
}

/** Stateless signature (deterministic when optRand is omitted: opt_rand = pk_seed). */
export function shrincsSignStateless(sk: ShrincsSecretKey, msg: Uint8Array, ctx: Uint8Array = new Uint8Array(0), optRand?: Uint8Array, H: ShrincsHash = SHRINCS_SHA256): Uint8Array {
  const c = new Ctx(sk, H);
  const M = concatBytes(ctxPrefix(ctx), sk.sfRoot, msg);
  const R = H.mac(sk.skPrf, concatBytes(optRand ?? sk.pkSeed, M)).subarray(0, 16);
  const digest = H.h(concatBytes(R, sk.pkSeed, H.h(concatBytes(R, sk.pkSeed, sk.slRoot, M)), new Uint8Array(4)));
  let tree = 0n;
  for (let i = 17; i < 22; i++) tree = (tree << 8n) | BigInt(digest[i]);
  tree &= (1n << 36n) - 1n;
  let leaf = ((digest[22] << 8) | digest[23]) & 511;
  const parts: Uint8Array[] = [Uint8Array.of(0xff), R];
  const fidx = base2b(digest.subarray(0, 17), 13, 10);
  const roots: Uint8Array[] = [];
  for (let i = 0; i < 10; i++) {
    const base = i * 8192;
    const kp = leaf;
    parts.push(c.th(adrs(0, tree, A.SL_FORS_PRF, kp, 0, base + fidx[i]), sk.skSeed));
    const t = treehash(
      13,
      (j) => c.th(adrs(0, tree, A.SL_FORS_TREE, kp, 0, base + j), c.th(adrs(0, tree, A.SL_FORS_PRF, kp, 0, base + j), sk.skSeed)),
      (h, j, l, r) => c.th(adrs(0, tree, A.SL_FORS_TREE, kp, h, base / 2 ** h + j), l, r),
      fidx[i],
    );
    parts.push(...t.auth);
    roots.push(t.root);
  }
  let node = c.th(adrs(0, tree, A.SL_FORS_ROOTS, leaf), ...roots);
  for (let layer = 0; layer < 5; layer++) {
    const msgIdx = base2b(node, 4, 32);
    const csum = 480 - msgIdx.reduce((a, b) => a + b, 0);
    msgIdx.push((csum >> 8) & 15, (csum >> 4) & 15, csum & 15);
    const t0 = tree,
      kp = leaf;
    for (let i = 0; i < 35; i++) parts.push(c.wtChain(layer, t0, kp, i, 0, msgIdx[i], c.wtSk(layer, t0, kp, i)));
    const t = treehash(9, (j) => c.xmssLeaf(layer, t0, j), (h, j, l, r) => c.th(adrs(layer, t0, A.SL_XMSS_TREE, 0, h, j), l, r), kp);
    parts.push(...t.auth);
    node = t.root;
    leaf = Number(tree & 511n);
    tree >>= 9n;
  }
  return concatBytes(...parts);
}

const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

/** shrincs_verify(message, signature, ctx, pk). */
export function shrincsVerify(pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx: Uint8Array = new Uint8Array(0), H: ShrincsHash = SHRINCS_SHA256): boolean {
  if (pk.length !== 48 || ctx.length > 255 || sig.length === 0) return false;
  const pkSeed = pk.subarray(0, 16),
    slRoot = pk.subarray(16, 32),
    sfRoot = pk.subarray(32, 48);
  const c = new Ctx({ skSeed: new Uint8Array(16), pkSeed, shape: 0, depth: 1 }, H);
  if (sig[0] === 0xff) {
    if (sig.length !== SHRINCS.SL_SIG_BYTES) return false;
    const R = sig.subarray(1, 17);
    const M = concatBytes(ctxPrefix(ctx), sfRoot, msg);
    const digest = H.h(concatBytes(R, pkSeed, H.h(concatBytes(R, pkSeed, slRoot, M)), new Uint8Array(4)));
    let tree = 0n;
    for (let i = 17; i < 22; i++) tree = (tree << 8n) | BigInt(digest[i]);
    tree &= (1n << 36n) - 1n;
    let leaf = ((digest[22] << 8) | digest[23]) & 511;
    const fidx = base2b(digest.subarray(0, 17), 13, 10);
    let off = 17;
    const roots: Uint8Array[] = [];
    for (let i = 0; i < 10; i++) {
      let gi = i * 8192 + fidx[i];
      let n = c.th(adrs(0, tree, A.SL_FORS_TREE, leaf, 0, gi), sig.subarray(off, off + 16));
      off += 16;
      for (let j = 0; j < 13; j++) {
        const s = sig.subarray(off, off + 16);
        off += 16;
        const parent = adrs(0, tree, A.SL_FORS_TREE, leaf, j + 1, Math.floor(gi / 2));
        n = gi % 2 ? c.th(parent, s, n) : c.th(parent, n, s);
        gi = Math.floor(gi / 2);
      }
      roots.push(n);
    }
    let node = c.th(adrs(0, tree, A.SL_FORS_ROOTS, leaf), ...roots);
    for (let layer = 0; layer < 5; layer++) {
      const mi = base2b(node, 4, 32);
      const cs = 480 - mi.reduce((a, b) => a + b, 0);
      mi.push((cs >> 8) & 15, (cs >> 4) & 15, cs & 15);
      const tips: Uint8Array[] = [];
      for (let i = 0; i < 35; i++) {
        tips.push(c.wtChain(layer, tree, leaf, i, mi[i], 15, sig.subarray(off, off + 16)));
        off += 16;
      }
      let n = c.th(adrs(layer, tree, A.SL_WOTS_TW_PK, leaf), ...tips);
      let kp = leaf;
      for (let k = 0; k < 9; k++) {
        const s = sig.subarray(off, off + 16);
        off += 16;
        const parent = adrs(layer, tree, A.SL_XMSS_TREE, 0, k + 1, kp >> 1);
        n = kp % 2 ? c.th(parent, s, n) : c.th(parent, n, s);
        kp >>= 1;
      }
      node = n;
      leaf = Number(tree & 511n);
      tree >>= 9n;
    }
    return eq(node, slRoot);
  }
  const height = sig[0];
  const p = 255 - height;
  const ib = Math.ceil(Math.min(p, 32) / 8);
  if (sig.length !== shrincsSfSigBytes(p)) return false;
  const R = sig.subarray(1, 17);
  let index = 0n;
  for (let i = 0; i < ib; i++) index = (index << 8n) | BigInt(sig[17 + i]);
  if (p < 64 && index >= 1n << BigInt(p)) return false;
  const l9 = new Uint8Array(9);
  l9[0] = height;
  new DataView(l9.buffer).setBigUint64(1, index);
  const bound = concatBytes(ctxPrefix(ctx), slRoot, msg);
  const digest = H.h(concatBytes(R, pkSeed, H.h(concatBytes(R, pkSeed, sfRoot, l9, bound)), l9));
  let off = 17 + ib;
  const counter = (sig[off] << 8) | sig[off + 1];
  off += 2;
  const g = concatBytes(adrs(height, index, A.SF_WOTS_C_GRIND).subarray(0, 10), digest, new Uint8Array(8), Uint8Array.of(counter >> 8, counter & 255));
  const idx = base2b(c.th(new Uint8Array(0), g), 4, 32);
  if (idx.reduce((a, b) => a + b, 0) !== 240) return false;
  const tips: Uint8Array[] = [];
  for (let i = 0; i < 32; i++) {
    tips.push(c.wcChain(height, index, i, idx[i], 15, sig.subarray(off, off + 16)));
    off += 16;
  }
  let n = c.th(adrs(height, index, A.SF_WOTS_C_PK), ...tips);
  let ai = index;
  for (let l = 0; l < p; l++) {
    const s = sig.subarray(off, off + 16);
    off += 16;
    const parent = adrs(height + l + 1, ai >> 1n, A.SF_FXMSS_TREE);
    n = ai % 2n === 0n ? c.th(parent, n, s) : c.th(parent, s, n);
    ai >>= 1n;
  }
  return eq(n, sfRoot);
}

// ---- software signer -------------------------------------------------------------------------------------

/** Where the signer keeps its state counter: the next unused stateful counter. */
export interface ShrincsStateStore {
  /** next unused counter, or undefined when the state is unknown (restored key): stateless only */
  load(): Promise<number | undefined> | number | undefined;
  /** durably records `next` (the counter about to be used + 1); must not return before it is persisted */
  save(next: number): Promise<void> | void;
}

/** In-memory store (tests, one-shot scripts). */
/**
 * In-memory counter. TESTS ONLY: it restarts at `start` with the process, which reuses one-time leaves (forgeable).
 * Real keys need a store that survives restarts and is never shared or copied (file with fsync + rename, IndexedDB
 * with a lock, the device itself).
 */
export function memoryShrincsState(start = 0): ShrincsStateStore & { value(): number } {
  let n = start;
  return { load: () => n, save: (v) => void (n = v), value: () => n };
}

export interface ShrincsSignerOptions extends Partial<ShrincsStructure> {
  /**
   * Persistent counter of the stateful leaves. WITHOUT a store the signer signs on the stateless path only
   * (5,777 B): a counter that restarts at 0 (memory, a copied file, a second process) signs two messages with the
   * same one-time leaf, and anyone can then forge signatures from the public data (audit 2026-12-16).
   */
  state?: ShrincsStateStore;
  /** always sign on the stateless path (5,777 B) */
  stateless?: boolean;
  /** called with the counter used (undefined = stateless) before signing */
  onSign?: (ctr: number | undefined) => void;
}

/**
 * Software SHRINCS signer. Default tree: unbalanced, depth 32 (33 stateful signatures, 548 B for the first,
 * +16 B per signature), then stateless signatures (5,777 B). The key is computed once (~287k hashes).
 * Stateful signatures only with `opts.state`; without it, every signature is stateless (safe, larger).
 */
export function shrincsSigner(seed: Uint8Array, opts: ShrincsSignerOptions = {}): PQSigner & {
  structure: ShrincsStructure;
  secretKey: ShrincsSecretKey;
} {
  const structure: ShrincsStructure = { shape: opts.shape ?? 0, depth: opts.depth ?? 32 };
  const { publicKey, secretKey } = shrincsKeygen(seed, structure);
  // no store: stateless only (a default in-memory counter would reuse leaves after a restart)
  const state = opts.state;
  let queue: Promise<unknown> = Promise.resolve();
  return {
    scheme: "shrincs",
    kind: "software",
    structure,
    secretKey,
    async getPublicKey() {
      return Uint8Array.from(publicKey);
    },
    signHash(hash: Uint8Array) {
      assertLen(hash, 32, "hash");
      // one signature at a time: the counter read / commit pair must not interleave
      const run = queue.then(async () => {
        const ctr = opts.stateless || !state ? undefined : await state.load();
        if (ctr !== undefined && shrincsLeafSelect(structure, ctr)) {
          await state!.save(ctr + 1);
          opts.onSign?.(ctr);
          return shrincsSignStateful(secretKey, ctr, hash);
        }
        opts.onSign?.(undefined);
        return shrincsSignStateless(secretKey, hash);
      });
      queue = run.catch(() => undefined);
      return run;
    },
  };
}
