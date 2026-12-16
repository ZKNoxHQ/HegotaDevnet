/**
 * ETHSHRINCS: SHRINCS (Draft BIP, {@link https://github.com/SHRINCS/shrincs-bip | SHRINCS/shrincs-bip} v0.2.0)
 * with every SHA-256 replaced by Keccak-256 (the EVM's native hash), for cheap verification on Ethereum
 * (ZKNoxHQ/ethshrincs, `ZKNOX_ethshrincs.sol`). Fork of `shrincs.ts` (the `shrincs` Draft BIP signer):
 * same parameters, sizes, key and signature layouts; only the hash family changes:
 * - tweaked hashes `T(pk_seed, ADRS, M) = keccak256(pk_seed || ADRS(22) || M)[:16]`
 *   (SHRINCS: `sha256(pk_seed || 0^48 || ADRS || M)[:16]`: the 48-byte pad only served the SHA-256 midstate);
 * - `H_grind = keccak256(pk_seed || ADRS[:10] || digest || 0^8 || counter)[:16]`;
 * - `H_msg_sl` / `H_msg_sf`: the SHRINCS formulas with Keccak-256;
 * - `PRF_msg`: HMAC-Keccak-256 (same keys and inputs as HMAC-SHA-256 in SHRINCS).
 * An ETHSHRINCS key is not a SHRINCS key (different roots).
 *
 * > **WARNING:** experimental, not audited. Stateful signing requires strict monotonic counter persistence:
 * > reusing a stateful counter under the same keypair compromises security.
 *
 * @module
 */
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */
import { hmac } from '@noble/hashes/hmac.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { concatBytes } from '@noble/hashes/utils.js';
import {
  abytes,
  checkOptKeys,
  cleanBytes,
  copyBytes,
  equalBytes,
  randomBytes,
  validateVerOpts,
  type SigOpts,
  type VerOpts,
} from './utils.js';

// ---------------------------------------------------------------------------
// Byte-manipulation primitives
// ---------------------------------------------------------------------------

function writeWordBE(out: Uint8Array, o: number, w: number): void {
  out[o] = w >>> 24;
  out[o + 1] = (w >>> 16) & 0xff;
  out[o + 2] = (w >>> 8) & 0xff;
  out[o + 3] = w & 0xff;
}

const _0n = /* @__PURE__ */ BigInt(0);
const _1n = /* @__PURE__ */ BigInt(1);
const _8n = /* @__PURE__ */ BigInt(8);
const _32n = /* @__PURE__ */ BigInt(32);
const _0xffn = /* @__PURE__ */ BigInt(0xff);
const _0xffffffffn = /* @__PURE__ */ BigInt(0xffffffff);
const _U64_MAX = /* @__PURE__ */ BigInt('0xffffffffffffffff');

function writeU64BE(out: Uint8Array, o: number, v: bigint): void {
  writeWordBE(out, o, Number((v >> _32n) & _0xffffffffn));
  writeWordBE(out, o + 4, Number(v & _0xffffffffn));
}

function readU64BE(b: Uint8Array, o: number, len: number): bigint {
  let v = _0n;
  for (let i = 0; i < len; i++) v = (v << _8n) | BigInt(b[o + i]);
  return v;
}

function writeUIntBE(out: Uint8Array, o: number, v: bigint, len: number): void {
  for (let i = len - 1; i >= 0; i--) {
    out[o + i] = Number(v & _0xffn);
    v >>= _8n;
  }
}

function ceildiv(a: number, b: number): number {
  return Math.floor((a + b - 1) / b);
}

/**
 * Decomposes `x` into `outLen` big-endian `b`-bit integers in `[0, 2**b)`.
 * Trailing missing bits are treated as zero (matches `shrincs-bip` `base_2b`).
 */
function base2b(x: Uint8Array, b: number, outLen: number): Uint32Array {
  const out = new Uint32Array(outLen);
  let j = 0;
  let bits = 0;
  let total = 0;
  const mask = (1 << b) - 1;
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = (total << 8) | (j < x.length ? x[j] : 0);
      j++;
      bits += 8;
    }
    bits -= b;
    out[i] = (total >>> bits) & mask;
    total &= (1 << bits) - 1;
  }
  return out;
}

// ===========================================================================
// PART 1: SHRINCS (Draft BIP — SHRINCS/shrincs-bip)
// ===========================================================================

const BIP_N = 16;
const BIP_SEED_LEN = 48;
const BIP_SK_LEN = 82;
const BIP_PK_LEN = 48;

const BIP_WOTS_C_W = 16; // 2^4
const BIP_WOTS_C_CHAIN_COUNT = 32;
const BIP_WOTS_C_CHAINS_SIZE = 512; // 32 * 16
const BIP_WOTS_C_CONSTANT_SUM = 240;

const BIP_WOTS_TW_W = 16; // 2^4
const BIP_WOTS_TW_CHECKSUM_MAX = 480; // 32 * 15
const BIP_WOTS_TW_CHAIN_COUNT = 35; // 32 + 3
const BIP_WOTS_TW_CHAINS_SIZE = 560; // 35 * 16

const BIP_SPHX_LAYER_COUNT = 5;
const BIP_SPHX_XMSS_HEIGHT = 9;
const BIP_SPHX_FORS_HEIGHT = 13;
const BIP_SPHX_FORS_COUNT = 10;
const BIP_FXMSS_HEIGHT = 255;
const BIP_BXMSS_MAX_DEPTH = 64;
const BIP_FXMSS_INDEX_BITS = 64;

const BIP_SPHX_XMSS_SIG_SIZE = 704; // 560 + 16 * 9
const BIP_SF_SIG_MIN = 548; // 1 + 16 + 1 + (2 + 512 + 16)
const BIP_SF_SIG_MAX = 4619; // 1 + 16 + 8 + (2 + 512 + 16 * 255)
const BIP_FORS_DIGEST_SIZE = 17; // ceildiv(10 * 13, 8)
const BIP_FORS_SIG_SIZE = 2240; // 16 * 10 * (13 + 1)
const BIP_SPHX_TREE_INDEX_BITS = 36; // 9 * (5 - 1)
const BIP_SPHX_DIGEST_TREE_SIZE = 5; // ceildiv(36, 8)
const BIP_SL_SIG_SIZE = 5777; // 1 + 16 + 2240 + 5 * 704

const BIP_FXMSS_SHAPE_UNBALANCED = 0;
const BIP_FXMSS_SHAPE_BALANCED = 1;

const BipAdrsType = {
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

/** FXMSS tree shape for Draft BIP SHRINCS. */
export type EthShrincsTreeShape = 'unbalanced' | 'balanced';

/** Key generation options for Draft BIP SHRINCS. */
export type EthShrincsKeygenOpts = {
  /** FXMSS tree shape: `'unbalanced'` (UXMSS, default) or `'balanced'` (BXMSS). */
  shape?: EthShrincsTreeShape;
  /** FXMSS tree depth (`0..255` for unbalanced, `0..64` for balanced; default `16`). */
  depth?: number;
  /** Explicit 2-byte `sf_structure` (`[shapeByte, depthByte]`), mutually exclusive with `shape`/`depth`. */
  structure?: Uint8Array;
};

/** Signing options for Draft BIP SHRINCS. */
export type EthShrincsSignOpts = SigOpts & {
  /**
   * Monotonic 0-based stateful signature counter (`0..2^64-1`).
   * Omit or pass `null` to sign on the stateless fallback path (default, safest).
   * If the counter exceeds the key's stateful budget, signing automatically falls back to stateless.
   */
  stateCounter?: number | bigint | null;
};

/** Selected stateful FXMSS leaf coordinates for Draft BIP SHRINCS. */
export type EthShrincsLeafPosition = {
  /** 64-bit left-to-right leaf index within its FXMSS level. */
  index: bigint;
  /** Leaf height (`255 - depth`). */
  height: number;
};

/** Draft BIP SHRINCS signer interface (`SHRINCS/shrincs-bip`). */
export type EthShrincsSigner = {
  /** Algorithm metadata. */
  readonly info: { readonly type: 'ethshrincs' };
  /** Byte lengths for keys, seeds, and signatures. */
  readonly lengths: {
    readonly seed: number;
    readonly secretKey: number;
    readonly publicKey: number;
    readonly signatureMin: number;
    readonly signatureMax: number;
    readonly signatureStateless: number;
    readonly signRand: number;
  };
  /**
   * Generate a Draft BIP SHRINCS secret/public keypair from an optional 48-byte seed.
   * @param seed - Optional 48-byte seed.
   * @param opts - Optional FXMSS tree shape/depth options. See {@link EthShrincsKeygenOpts}.
   * @returns Generated secret and public keys.
   */
  keygen: (
    seed?: Uint8Array,
    opts?: EthShrincsKeygenOpts
  ) => { secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> };
  /**
   * Extract the 48-byte public key from an 82-byte secret key.
   * @param secretKey - 82-byte SHRINCS secret key.
   * @returns 48-byte SHRINCS public key.
   */
  getPublicKey: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Compute the next stateful FXMSS leaf `(index, height)` for a 2-byte structure and counter.
   * @param structure - 2-byte FXMSS tree structure `[shape, depth]`.
   * @param stateCounter - 0-based stateful signature counter, or `null` for stateless.
   * @returns Leaf coordinates, or `null` when stateless fallback applies.
   */
  selectLeaf: (
    structure: Uint8Array,
    stateCounter?: number | bigint | null
  ) => EthShrincsLeafPosition | null;
  /**
   * Sign a message on the stateful FXMSS path (when `stateCounter` is valid) or stateless fallback.
   * @param message - Message bytes to sign.
   * @param secretKey - 82-byte SHRINCS secret key.
   * @param opts - Optional signing options (`stateCounter`, `context`, `extraEntropy`). See {@link EthShrincsSignOpts}.
   * @returns Stateful or stateless signature bytes.
   */
  sign: (
    message: Uint8Array,
    secretKey: Uint8Array,
    opts?: EthShrincsSignOpts
  ) => Uint8Array<ArrayBuffer>;
  /**
   * Verify a stateful or stateless Draft BIP SHRINCS signature.
   * @param signature - Candidate signature bytes.
   * @param message - Message bytes.
   * @param publicKey - 48-byte SHRINCS public key.
   * @param opts - Optional verification options (`context`). See {@link VerOpts}.
   * @returns `true` if the signature is valid.
   */
  verify: (
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    opts?: VerOpts
  ) => boolean;
};

const BIP_KEYGEN_OPT_KEYS = /* @__PURE__ */ Object.freeze(['shape', 'depth', 'structure'] as const);
const BIP_SIGN_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  'context',
  'extraEntropy',
  'stateCounter',
] as const);

function bipPackAdrs(
  adrs: Uint8Array,
  height: number,
  index: bigint,
  type: number,
  w1 = 0,
  w2 = 0,
  w3 = 0
): void {
  adrs[0] = height & 0xff;
  writeU64BE(adrs, 1, index);
  adrs[9] = type & 0xff;
  writeWordBE(adrs, 10, w1);
  writeWordBE(adrs, 14, w2);
  writeWordBE(adrs, 18, w3);
}

/** Keccak-256 context for ETHSHRINCS (22-byte compressed ADRS, no pad after pk_seed). */
class BipKeccakCtx {
  private readonly skSeed: Uint8Array | undefined;
  /** pk_seed(16) || ADRS(22) || up to 35 x 16 bytes */
  private readonly buf = new Uint8Array(16 + 22 + 35 * BIP_N);
  /** pk_seed(16) || ADRS[:10] || digest(32) || 0^8 || counter(2) */
  private readonly grind = new Uint8Array(16 + 10 + 32 + 8 + 2);

  constructor(pkSeed: Uint8Array, skSeed?: Uint8Array) {
    this.skSeed = skSeed === undefined ? undefined : copyBytes(skSeed);
    this.buf.set(pkSeed, 0);
    this.grind.set(pkSeed, 0);
  }

  /** keccak256(pk_seed || adrs || buf[38 .. 38 + len])[:16] -> out */
  private hashInto(out: Uint8Array, outOff: number, adrs: Uint8Array, len: number): void {
    const { buf } = this;
    buf.set(adrs.subarray(0, 22), 16);
    const h = keccak_256(buf.subarray(0, 38 + len));
    out.set(h.subarray(0, BIP_N), outOff);
  }

  prfInto(out: Uint8Array, outOff: number, adrs: Uint8Array): void {
    if (this.skSeed === undefined) throw new Error('ETHSHRINCS: missing skSeed');
    this.buf.set(this.skSeed, 38);
    this.hashInto(out, outOff, adrs, BIP_N);
  }

  /** `F(pk_seed, ADRS(22), M_1(16))` -> 16 bytes. */
  fInto(out: Uint8Array, outOff: number, adrs: Uint8Array, inp: Uint8Array, inpOff: number): void {
    this.buf.set(inp.subarray(inpOff, inpOff + BIP_N), 38);
    this.hashInto(out, outOff, adrs, BIP_N);
  }

  /** `H(pk_seed, ADRS(22), left(16) || right(16))` -> 16 bytes. */
  hInto(
    out: Uint8Array,
    outOff: number,
    adrs: Uint8Array,
    left: Uint8Array,
    leftOff: number,
    right: Uint8Array,
    rightOff: number
  ): void {
    this.buf.set(left.subarray(leftOff, leftOff + BIP_N), 38);
    this.buf.set(right.subarray(rightOff, rightOff + BIP_N), 38 + BIP_N);
    this.hashInto(out, outOff, adrs, 2 * BIP_N);
  }

  /** `T_sl` / `T_sf` / `T_k`: `keccak256(pk_seed || ADRS(22) || data)[:16]`. */
  tInto(out: Uint8Array, outOff: number, adrs: Uint8Array, data: Uint8Array): void {
    if (data.length > 35 * BIP_N) throw new Error('ETHSHRINCS: T input too long');
    this.buf.set(data, 38);
    this.hashInto(out, outOff, adrs, data.length);
  }

  /** Run a WOTS chain from `start` to `stop` (hash_index = ADRS[20:22]). */
  chainIterInto(
    out: Uint8Array,
    outOff: number,
    inp: Uint8Array,
    inpOff: number,
    start: number,
    stop: number,
    adrs: Uint8Array
  ): void {
    const { buf } = this;
    buf.set(adrs.subarray(0, 22), 16);
    buf.set(inp.subarray(inpOff, inpOff + BIP_N), 38);
    for (let j = start; j < stop; j++) {
      buf[36] = (j >>> 8) & 0xff;
      buf[37] = j & 0xff;
      buf.set(keccak_256(buf.subarray(0, 38 + BIP_N)).subarray(0, BIP_N), 38);
    }
    out.set(buf.subarray(38, 38 + BIP_N), outOff);
  }

  /** Derive WOTS secret preimage via PRF and iterate `stop` steps. */
  prfAndChainInto(
    out: Uint8Array,
    outOff: number,
    prfAdrs: Uint8Array,
    hashAdrs: Uint8Array,
    stop: number
  ): void {
    const tmp = new Uint8Array(BIP_N);
    this.prfInto(tmp, 0, prfAdrs);
    this.chainIterInto(out, outOff, tmp, 0, 0, stop, hashAdrs);
  }

  private prepareGrind(nodeHeight: number, nodeIndex: bigint, digest: Uint8Array): void {
    const { grind } = this;
    grind[16] = nodeHeight & 0xff;
    writeU64BE(grind, 17, nodeIndex);
    grind[25] = BipAdrsType.SF_WOTS_C_GRIND;
    grind.set(digest.subarray(0, 32), 26);
    grind.fill(0, 58, 66);
  }

  /** H_grind for `ctr`: the 32 chain indexes when their sum is 240, else null. */
  private grindTry(ctr: number, indexesOut: Uint8Array): boolean {
    const { grind } = this;
    grind[66] = (ctr >>> 8) & 0xff;
    grind[67] = ctr & 0xff;
    const h = keccak_256(grind);
    let sum = 0;
    for (let i = 0; i < 16; i++) sum += (h[i] >>> 4) + (h[i] & 0xf);
    if (sum !== BIP_WOTS_C_CONSTANT_SUM) return false;
    for (let i = 0; i < 16; i++) {
      indexesOut[2 * i] = h[i] >>> 4;
      indexesOut[2 * i + 1] = h[i] & 0xf;
    }
    return true;
  }

  wotsCGrind(
    digest: Uint8Array,
    nodeHeight: number,
    nodeIndex: bigint,
    indexesOut: Uint8Array
  ): number {
    this.prepareGrind(nodeHeight, nodeIndex, digest);
    for (let ctr = 0; ctr < 0x10000; ctr++) if (this.grindTry(ctr, indexesOut)) return ctr;
    throw new Error('ETHSHRINCS: WOTS+C grinding exhausted');
  }

  wotsCMapDigest(
    digest: Uint8Array,
    nodeHeight: number,
    nodeIndex: bigint,
    ctr: number,
    indexesOut: Uint8Array
  ): boolean {
    this.prepareGrind(nodeHeight, nodeIndex, digest);
    return this.grindTry(ctr & 0xffff, indexesOut);
  }

  clean(): void {
    this.buf.fill(0);
    this.grind.fill(0);
    if (this.skSeed) this.skSeed.fill(0);
  }
}

function bipHMsgSl(
  R: Uint8Array,
  pkSeed: Uint8Array,
  slRoot: Uint8Array,
  msg: Uint8Array
): Uint8Array {
  const inner = keccak_256.create().update(R).update(pkSeed).update(slRoot).update(msg).digest();
  const res = keccak_256
    .create()
    .update(R)
    .update(pkSeed)
    .update(inner)
    .update(new Uint8Array(4))
    .digest();
  cleanBytes(inner);
  return res;
}

function bipHMsgSf(
  R: Uint8Array,
  pkSeed: Uint8Array,
  sfRoot: Uint8Array,
  leafHeight: number,
  leafIndex: bigint,
  msg: Uint8Array
): Uint8Array {
  const leaf = new Uint8Array(9);
  leaf[0] = leafHeight & 0xff;
  writeU64BE(leaf, 1, leafIndex);
  const inner = keccak_256
    .create()
    .update(R)
    .update(pkSeed)
    .update(sfRoot)
    .update(leaf)
    .update(msg)
    .digest();
  const res = keccak_256.create().update(R).update(pkSeed).update(inner).update(leaf).digest();
  cleanBytes(inner);
  return res;
}

function bipPrfMsgSl(skPrf: Uint8Array, optRand: Uint8Array, msg: Uint8Array): Uint8Array {
  const full = hmac.create(keccak_256, skPrf).update(optRand).update(msg).digest();
  const out = full.slice(0, BIP_N);
  cleanBytes(full);
  return out;
}

function bipPrfMsgSf(
  skPrf: Uint8Array,
  pkSeed: Uint8Array,
  leafHeight: number,
  leafIndex: bigint,
  msg: Uint8Array
): Uint8Array {
  const key = new Uint8Array(64);
  key.fill(0xff);
  key.set(skPrf, 0);
  const leaf = new Uint8Array(9);
  leaf[0] = leafHeight & 0xff;
  writeU64BE(leaf, 1, leafIndex);
  const full = hmac.create(keccak_256, key).update(pkSeed).update(leaf).update(msg).digest();
  const out = full.slice(0, BIP_N);
  cleanBytes(key, full);
  return out;
}

function bipWotsTwMsgToIndexes(msg: Uint8Array): Uint8Array {
  const idx = new Uint8Array(BIP_WOTS_TW_CHAIN_COUNT);
  let sum = 0;
  for (let i = 0; i < 16; i++) {
    const b = msg[i];
    const hi = b >>> 4;
    const lo = b & 0xf;
    idx[2 * i] = hi;
    idx[2 * i + 1] = lo;
    sum += hi + lo;
  }
  const csum = BIP_WOTS_TW_CHECKSUM_MAX - sum;
  idx[32] = (csum >>> 8) & 0xf;
  idx[33] = (csum >>> 4) & 0xf;
  idx[34] = csum & 0xf;
  return idx;
}

function bipWotsTwPkGen(
  ctx: BipKeccakCtx,
  out: Uint8Array,
  outOff: number,
  layer: number,
  treeAddr: bigint,
  keypairIdx: number,
  tmpPk: Uint8Array,
  prfAdrs: Uint8Array,
  hashAdrs: Uint8Array
): void {
  const steps = BIP_WOTS_TW_W - 1;
  for (let i = 0; i < BIP_WOTS_TW_CHAIN_COUNT; i++) {
    bipPackAdrs(prfAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_PRF, keypairIdx, i, 0);
    bipPackAdrs(hashAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_HASH, keypairIdx, i, 0);
    ctx.prfAndChainInto(tmpPk, i * BIP_N, prfAdrs, hashAdrs, steps);
  }
  bipPackAdrs(hashAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_PK, keypairIdx, 0, 0);
  ctx.tInto(out, outOff, hashAdrs, tmpPk);
}

function bipWotsTwSign(
  ctx: BipKeccakCtx,
  sigOut: Uint8Array,
  sigOff: number,
  msg: Uint8Array,
  layer: number,
  treeAddr: bigint,
  keypairIdx: number,
  prfAdrs: Uint8Array,
  hashAdrs: Uint8Array
): void {
  const indexes = bipWotsTwMsgToIndexes(msg);
  for (let i = 0; i < BIP_WOTS_TW_CHAIN_COUNT; i++) {
    bipPackAdrs(prfAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_PRF, keypairIdx, i, 0);
    bipPackAdrs(hashAdrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_HASH, keypairIdx, i, 0);
    ctx.prfAndChainInto(sigOut, sigOff + i * BIP_N, prfAdrs, hashAdrs, indexes[i]);
  }
}

function bipWotsTwPkFromSig(
  ctx: BipKeccakCtx,
  out: Uint8Array,
  outOff: number,
  sig: Uint8Array,
  sigOff: number,
  msg: Uint8Array,
  layer: number,
  treeAddr: bigint,
  keypairIdx: number,
  tmpPk: Uint8Array,
  adrs: Uint8Array
): void {
  const indexes = bipWotsTwMsgToIndexes(msg);
  const stop = BIP_WOTS_TW_W - 1;
  for (let i = 0; i < BIP_WOTS_TW_CHAIN_COUNT; i++) {
    bipPackAdrs(adrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_HASH, keypairIdx, i, 0);
    ctx.chainIterInto(tmpPk, i * BIP_N, sig, sigOff + i * BIP_N, indexes[i], stop, adrs);
  }
  bipPackAdrs(adrs, layer, treeAddr, BipAdrsType.SL_WOTS_TW_PK, keypairIdx, 0, 0);
  ctx.tInto(out, outOff, adrs, tmpPk);
}

/**
 * Iterative single-pass XMSS tree computation: computes the XMSS root at `layer`/`treeAddr`
 * and (if `authOut` is provided with `leafIdx >= 0`) captures the `SPHX_XMSS_HEIGHT` sibling nodes.
 */
function bipXmssTree(
  ctx: BipKeccakCtx,
  rootOut: Uint8Array,
  rootOff: number,
  layer: number,
  treeAddr: bigint,
  leafIdx = -1,
  authOut: Uint8Array | null = null,
  authOff = 0
): void {
  const H = BIP_SPHX_XMSS_HEIGHT;
  const leaves = 1 << H;
  const stack = new Uint8Array((H + 1) * BIP_N);
  const tmpPk = new Uint8Array(BIP_WOTS_TW_CHAINS_SIZE);
  const prfAdrs = new Uint8Array(22);
  const hashAdrs = new Uint8Array(22);
  const node = new Uint8Array(BIP_N);
  for (let i = 0; i < leaves; i++) {
    bipWotsTwPkGen(ctx, node, 0, layer, treeAddr, i, tmpPk, prfAdrs, hashAdrs);
    let h = 0;
    let pos = i;
    while (true) {
      if (authOut !== null && pos === ((leafIdx >>> h) ^ 1)) {
        authOut.set(node, authOff + h * BIP_N);
      }
      if (h === H) {
        rootOut.set(node, rootOff);
        break;
      }
      if ((pos & 1) === 0) {
        stack.set(node, h * BIP_N);
        break;
      }
      const parentIdx = pos >>> 1;
      bipPackAdrs(hashAdrs, layer, treeAddr, BipAdrsType.SL_XMSS_TREE, 0, h + 1, parentIdx);
      ctx.hInto(node, 0, hashAdrs, stack, h * BIP_N, node, 0);
      h++;
      pos = parentIdx;
    }
  }
  cleanBytes(stack, tmpPk, node);
}

function bipXmssPkFromSig(
  ctx: BipKeccakCtx,
  out: Uint8Array,
  keypairIdx: number,
  sig: Uint8Array,
  sigOff: number,
  msg: Uint8Array,
  layer: number,
  treeAddr: bigint,
  tmpPk: Uint8Array,
  adrs: Uint8Array
): void {
  bipWotsTwPkFromSig(ctx, out, 0, sig, sigOff, msg, layer, treeAddr, keypairIdx, tmpPk, adrs);
  const authStart = sigOff + BIP_WOTS_TW_CHAINS_SIZE;
  for (let k = 0; k < BIP_SPHX_XMSS_HEIGHT; k++) {
    bipPackAdrs(adrs, layer, treeAddr, BipAdrsType.SL_XMSS_TREE, 0, k + 1, keypairIdx >>> (k + 1));
    const sibOff = authStart + k * BIP_N;
    if (((keypairIdx >>> k) & 1) === 1) {
      ctx.hInto(out, 0, adrs, sig, sibOff, out, 0);
    } else {
      ctx.hInto(out, 0, adrs, out, 0, sig, sibOff);
    }
  }
}

function bipForsSignAndPk(
  ctx: BipKeccakCtx,
  sigOut: Uint8Array,
  sigOff: number,
  pkOut: Uint8Array,
  digest: Uint8Array,
  treeAddr: bigint,
  keypairIdx: number
): void {
  const A = BIP_SPHX_FORS_HEIGHT;
  const K = BIP_SPHX_FORS_COUNT;
  const treeLeaves = 1 << A;
  const indexSet = base2b(digest, A, K);
  const roots = new Uint8Array(K * BIP_N);
  const stack = new Uint8Array((A + 1) * BIP_N);
  const adrs = new Uint8Array(22);
  const node = new Uint8Array(BIP_N);
  const skBuf = new Uint8Array(BIP_N);

  for (let t = 0; t < K; t++) {
    const baseOff = sigOff + t * BIP_N * (A + 1);
    const baseLeaf = t * treeLeaves;
    const target = indexSet[t];
    for (let i = 0; i < treeLeaves; i++) {
      const forestLeaf = baseLeaf + i;
      bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_PRF, keypairIdx, 0, forestLeaf);
      ctx.prfInto(skBuf, 0, adrs);
      if (i === target) sigOut.set(skBuf, baseOff);
      bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_TREE, keypairIdx, 0, forestLeaf);
      ctx.fInto(node, 0, adrs, skBuf, 0);
      let h = 0;
      let pos = i;
      while (true) {
        if (pos === ((target >>> h) ^ 1)) {
          sigOut.set(node, baseOff + (h + 1) * BIP_N);
        }
        if (h === A) {
          roots.set(node, t * BIP_N);
          break;
        }
        if ((pos & 1) === 0) {
          stack.set(node, h * BIP_N);
          break;
        }
        const parentLocal = pos >>> 1;
        const parentForest = (t << (A - h - 1)) + parentLocal;
        bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_TREE, keypairIdx, h + 1, parentForest);
        ctx.hInto(node, 0, adrs, stack, h * BIP_N, node, 0);
        h++;
        pos = parentLocal;
      }
    }
  }
  bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_ROOTS, keypairIdx, 0, 0);
  ctx.tInto(pkOut, 0, adrs, roots);
  cleanBytes(roots, stack, node, skBuf);
}

function bipForsPkFromSig(
  ctx: BipKeccakCtx,
  pkOut: Uint8Array,
  sig: Uint8Array,
  sigOff: number,
  digest: Uint8Array,
  treeAddr: bigint,
  keypairIdx: number
): void {
  const A = BIP_SPHX_FORS_HEIGHT;
  const K = BIP_SPHX_FORS_COUNT;
  const treeLeaves = 1 << A;
  const indexSet = base2b(digest, A, K);
  const roots = new Uint8Array(K * BIP_N);
  const adrs = new Uint8Array(22);
  const node = new Uint8Array(BIP_N);

  for (let t = 0; t < K; t++) {
    const baseOff = sigOff + t * BIP_N * (A + 1);
    const treeIdx = t * treeLeaves + indexSet[t];
    bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_TREE, keypairIdx, 0, treeIdx);
    ctx.fInto(node, 0, adrs, sig, baseOff);
    for (let j = 0; j < A; j++) {
      bipPackAdrs(
        adrs,
        0,
        treeAddr,
        BipAdrsType.SL_FORS_TREE,
        keypairIdx,
        j + 1,
        treeIdx >>> (j + 1)
      );
      const sibOff = baseOff + BIP_N * (j + 1);
      if (((treeIdx >>> j) & 1) === 1) {
        ctx.hInto(node, 0, adrs, sig, sibOff, node, 0);
      } else {
        ctx.hInto(node, 0, adrs, node, 0, sig, sibOff);
      }
    }
    roots.set(node, t * BIP_N);
  }
  bipPackAdrs(adrs, 0, treeAddr, BipAdrsType.SL_FORS_ROOTS, keypairIdx, 0, 0);
  ctx.tInto(pkOut, 0, adrs, roots);
  cleanBytes(roots, node);
}

function bipWotsCPkGen(
  ctx: BipKeccakCtx,
  out: Uint8Array,
  outOff: number,
  nodeHeight: number,
  nodeIndex: bigint,
  treeBalanced: boolean,
  treeDepth: number,
  tmpPk: Uint8Array,
  prfAdrs: Uint8Array,
  hashAdrs: Uint8Array
): void {
  const w1 = ((treeBalanced ? 1 : 0) << 24) | ((treeDepth & 0xff) << 16);
  const steps = BIP_WOTS_C_W - 1;
  for (let i = 0; i < BIP_WOTS_C_CHAIN_COUNT; i++) {
    bipPackAdrs(prfAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_PRF, w1, i, 0);
    bipPackAdrs(hashAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_HASH, 0, i, 0);
    ctx.prfAndChainInto(tmpPk, i * BIP_N, prfAdrs, hashAdrs, steps);
  }
  bipPackAdrs(hashAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_PK, 0, 0, 0);
  ctx.tInto(out, outOff, hashAdrs, tmpPk);
}

function bipWotsCSign(
  ctx: BipKeccakCtx,
  sigOut: Uint8Array,
  sigOff: number,
  digest: Uint8Array,
  nodeHeight: number,
  nodeIndex: bigint,
  treeBalanced: boolean,
  treeDepth: number
): void {
  const indexes = new Uint8Array(BIP_WOTS_C_CHAIN_COUNT);
  const ctr = ctx.wotsCGrind(digest, nodeHeight, nodeIndex, indexes);
  sigOut[sigOff] = (ctr >>> 8) & 0xff;
  sigOut[sigOff + 1] = ctr & 0xff;
  const w1 = ((treeBalanced ? 1 : 0) << 24) | ((treeDepth & 0xff) << 16);
  const prfAdrs = new Uint8Array(22);
  const hashAdrs = new Uint8Array(22);
  for (let i = 0; i < BIP_WOTS_C_CHAIN_COUNT; i++) {
    bipPackAdrs(prfAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_PRF, w1, i, 0);
    bipPackAdrs(hashAdrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_HASH, 0, i, 0);
    ctx.prfAndChainInto(sigOut, sigOff + 2 + i * BIP_N, prfAdrs, hashAdrs, indexes[i]);
  }
}

function bipWotsCPkFromSig(
  ctx: BipKeccakCtx,
  out: Uint8Array,
  sig: Uint8Array,
  sigOff: number,
  digest: Uint8Array,
  nodeHeight: number,
  nodeIndex: bigint
): boolean {
  const ctr = (sig[sigOff] << 8) | sig[sigOff + 1];
  const indexes = new Uint8Array(BIP_WOTS_C_CHAIN_COUNT);
  if (!ctx.wotsCMapDigest(digest, nodeHeight, nodeIndex, ctr, indexes)) return false;
  const tmpPk = new Uint8Array(BIP_WOTS_C_CHAINS_SIZE);
  const adrs = new Uint8Array(22);
  const stop = BIP_WOTS_C_W - 1;
  for (let i = 0; i < BIP_WOTS_C_CHAIN_COUNT; i++) {
    bipPackAdrs(adrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_HASH, 0, i, 0);
    ctx.chainIterInto(tmpPk, i * BIP_N, sig, sigOff + 2 + i * BIP_N, indexes[i], stop, adrs);
  }
  bipPackAdrs(adrs, nodeHeight, nodeIndex, BipAdrsType.SF_WOTS_C_PK, 0, 0, 0);
  ctx.tInto(out, 0, adrs, tmpPk);
  cleanBytes(tmpPk);
  return true;
}

/**
 * Iterative FXMSS node computation (handles both unbalanced UXMSS up to depth 255
 * and balanced BXMSS without recursion).
 */
function bipFxmssNode(
  ctx: BipKeccakCtx,
  out: Uint8Array,
  outOff: number,
  nodeIndex: bigint,
  nodeHeight: number,
  treeBalanced: boolean,
  treeDepth: number
): void {
  const nodeDepth = BIP_FXMSS_HEIGHT - nodeHeight;
  const tmpPk = new Uint8Array(BIP_WOTS_C_CHAINS_SIZE);
  const prfAdrs = new Uint8Array(22);
  const hashAdrs = new Uint8Array(22);

  if (nodeDepth === treeDepth || (!treeBalanced && nodeIndex === _1n)) {
    bipWotsCPkGen(
      ctx,
      out,
      outOff,
      nodeHeight,
      nodeIndex,
      treeBalanced,
      treeDepth,
      tmpPk,
      prfAdrs,
      hashAdrs
    );
    cleanBytes(tmpPk);
    return;
  }

  if (!treeBalanced) {
    // Unbalanced spine: left child continues down to `treeDepth`, right child is always leaf index 1.
    const cur = new Uint8Array(BIP_N);
    const right = new Uint8Array(BIP_N);
    bipWotsCPkGen(
      ctx,
      cur,
      0,
      BIP_FXMSS_HEIGHT - treeDepth,
      _0n,
      false,
      treeDepth,
      tmpPk,
      prfAdrs,
      hashAdrs
    );
    for (let d = treeDepth - 1; d >= nodeDepth; d--) {
      bipWotsCPkGen(
        ctx,
        right,
        0,
        BIP_FXMSS_HEIGHT - d - 1,
        _1n,
        false,
        treeDepth,
        tmpPk,
        prfAdrs,
        hashAdrs
      );
      bipPackAdrs(hashAdrs, BIP_FXMSS_HEIGHT - d, _0n, BipAdrsType.SF_FXMSS_TREE);
      ctx.hInto(cur, 0, hashAdrs, cur, 0, right, 0);
    }
    out.set(cur, outOff);
    cleanBytes(tmpPk, cur, right);
    return;
  }

  // Balanced BXMSS subtree of height `subH = treeDepth - nodeDepth`.
  const subH = treeDepth - nodeDepth;
  const leafHeight = BIP_FXMSS_HEIGHT - treeDepth;
  const startLeaf = nodeIndex << BigInt(subH);
  const count = _1n << BigInt(subH);
  const stack = new Uint8Array((subH + 1) * BIP_N);
  const node = new Uint8Array(BIP_N);
  for (let i = _0n; i < count; i++) {
    bipWotsCPkGen(
      ctx,
      node,
      0,
      leafHeight,
      startLeaf + i,
      true,
      treeDepth,
      tmpPk,
      prfAdrs,
      hashAdrs
    );
    let h = 0;
    let pos = i;
    while (true) {
      if (h === subH) {
        out.set(node, outOff);
        break;
      }
      if ((pos & _1n) === _0n) {
        stack.set(node, h * BIP_N);
        break;
      }
      const parentLocal = pos >> _1n;
      const parentAbs = (startLeaf + i) >> BigInt(h + 1);
      bipPackAdrs(hashAdrs, leafHeight + h + 1, parentAbs, BipAdrsType.SF_FXMSS_TREE);
      ctx.hInto(node, 0, hashAdrs, stack, h * BIP_N, node, 0);
      h++;
      pos = parentLocal;
    }
  }
  cleanBytes(tmpPk, stack, node);
}

function bipValidateStructure(sfStructure: Uint8Array): { balanced: boolean; depth: number } {
  abytes(sfStructure, 2, 'sfStructure');
  const shape = sfStructure[0];
  const depth = sfStructure[1];
  if (shape !== BIP_FXMSS_SHAPE_UNBALANCED && shape !== BIP_FXMSS_SHAPE_BALANCED) {
    throw new RangeError(`SHRINCS: invalid FXMSS tree shape ${shape}`);
  }
  const balanced = shape === BIP_FXMSS_SHAPE_BALANCED;
  if (balanced && depth > BIP_BXMSS_MAX_DEPTH) {
    throw new RangeError(
      `SHRINCS: balanced FXMSS depth ${depth} exceeds max ${BIP_BXMSS_MAX_DEPTH}`
    );
  }
  return { balanced, depth };
}

function bipParseStateCounter(stateCounter: number | bigint | null | undefined): bigint | null {
  if (stateCounter === undefined || stateCounter === null) return null;
  if (typeof stateCounter === 'number') {
    if (!Number.isSafeInteger(stateCounter) || stateCounter < 0) {
      throw new RangeError('ETHSHRINCS: stateCounter must be a non-negative safe integer or bigint');
    }
    return BigInt(stateCounter);
  }
  if (typeof stateCounter === 'bigint') {
    if (stateCounter < _0n || stateCounter > _U64_MAX) {
      throw new RangeError('ETHSHRINCS: stateCounter must be in [0, 2^64 - 1]');
    }
    return stateCounter;
  }
  throw new TypeError('ETHSHRINCS: stateCounter must be a number, bigint, or null');
}

function bipSelectLeaf(
  sfStructure: Uint8Array,
  stateCounter?: number | bigint | null
): EthShrincsLeafPosition | null {
  const { balanced, depth } = bipValidateStructure(sfStructure);
  const ctr = bipParseStateCounter(stateCounter);
  if (ctr === null || depth === 0) return null;
  if (!balanced) {
    const dBig = BigInt(depth);
    if (ctr === dBig) return { index: _0n, height: BIP_FXMSS_HEIGHT - depth };
    if (ctr < dBig) return { index: _1n, height: BIP_FXMSS_HEIGHT - 1 - Number(ctr) };
    return null;
  }
  if (depth >= BIP_FXMSS_INDEX_BITS || ctr < _1n << BigInt(depth)) {
    return { index: ctr, height: BIP_FXMSS_HEIGHT - depth };
  }
  return null;
}

function bipContextualize(msg: Uint8Array, ctxBytes: Uint8Array, prefix?: Uint8Array): Uint8Array {
  if (ctxBytes.length > 255) {
    throw new RangeError(`SHRINCS: context length ${ctxBytes.length} exceeds 255`);
  }
  const header = new Uint8Array(2 + ctxBytes.length + (prefix ? prefix.length : 0));
  header[0] = 0;
  header[1] = ctxBytes.length;
  header.set(ctxBytes, 2);
  if (prefix) header.set(prefix, 2 + ctxBytes.length);
  return concatBytes(header, msg);
}

function bipSlhDigestMessage(
  R: Uint8Array,
  pkSeed: Uint8Array,
  slRoot: Uint8Array,
  contextualizedMsg: Uint8Array
): { forsDigest: Uint8Array; treeIndex: bigint; leafIndex: number } {
  const digest = bipHMsgSl(R, pkSeed, slRoot, contextualizedMsg);
  const forsDigest = digest.subarray(0, BIP_FORS_DIGEST_SIZE);
  const treeMask = (_1n << BigInt(BIP_SPHX_TREE_INDEX_BITS)) - _1n;
  const treeIndex = readU64BE(digest, BIP_FORS_DIGEST_SIZE, BIP_SPHX_DIGEST_TREE_SIZE) & treeMask;
  const leafMask = (1 << BIP_SPHX_XMSS_HEIGHT) - 1;
  const leafOff = BIP_FORS_DIGEST_SIZE + BIP_SPHX_DIGEST_TREE_SIZE;
  const leafIndex = ((digest[leafOff] << 8) | digest[leafOff + 1]) & leafMask;
  return { forsDigest, treeIndex, leafIndex };
}

/**
 * SHRINCS (Draft BIP — `SHRINCS/shrincs-bip`).
 *
 * Hybrid stateful/stateless Keccak-256 signature scheme (ETHSHRINCS) with 48-byte public keys, 82-byte secret keys,
 * flexible stateful FXMSS trees (UXMSS / BXMSS, 548 B min signature), and an SLH-DSA-compatible
 * stateless fallback path (5,777 B signature).
 */
export const ethshrincs: EthShrincsSigner = /* @__PURE__ */ (() =>
  Object.freeze({
    info: Object.freeze({ type: 'ethshrincs' as const }),
    lengths: Object.freeze({
      seed: BIP_SEED_LEN,
      secretKey: BIP_SK_LEN,
      publicKey: BIP_PK_LEN,
      signatureMin: BIP_SF_SIG_MIN,
      signatureMax: BIP_SL_SIG_SIZE,
      signatureStateless: BIP_SL_SIG_SIZE,
      signRand: BIP_N,
    }),

    keygen(
      seed?: Uint8Array,
      opts: EthShrincsKeygenOpts = {}
    ): { secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> } {
      const cleanOpts = checkOptKeys(opts, BIP_KEYGEN_OPT_KEYS);
      const ownSeed = seed === undefined;
      const s = ownSeed ? randomBytes(BIP_SEED_LEN) : abytes(seed, BIP_SEED_LEN, 'seed');

      let sfStructure: Uint8Array;
      if (cleanOpts.structure !== undefined) {
        if (cleanOpts.shape !== undefined || cleanOpts.depth !== undefined) {
          throw new TypeError('ETHSHRINCS: specify either opts.structure or opts.shape/opts.depth');
        }
        sfStructure = copyBytes(abytes(cleanOpts.structure, 2, 'opts.structure'));
      } else {
        const shape = cleanOpts.shape ?? 'unbalanced';
        if (shape !== 'unbalanced' && shape !== 'balanced') {
          throw new TypeError('ETHSHRINCS: opts.shape must be "unbalanced" or "balanced"');
        }
        const depth = cleanOpts.depth ?? 16;
        if (!Number.isInteger(depth) || depth < 0 || depth > 255) {
          throw new RangeError('ETHSHRINCS: opts.depth must be an integer in [0, 255]');
        }
        sfStructure = new Uint8Array([
          shape === 'balanced' ? BIP_FXMSS_SHAPE_BALANCED : BIP_FXMSS_SHAPE_UNBALANCED,
          depth,
        ]);
      }
      const { balanced, depth } = bipValidateStructure(sfStructure);

      const skSeed = s.subarray(0, BIP_N);
      const skPrf = s.subarray(BIP_N, 2 * BIP_N);
      const pkSeed = s.subarray(2 * BIP_N, 3 * BIP_N);

      const ctx = new BipKeccakCtx(pkSeed, skSeed);
      const slRoot = new Uint8Array(BIP_N);
      const sfRoot = new Uint8Array(BIP_N);
      try {
        bipXmssTree(ctx, slRoot, 0, BIP_SPHX_LAYER_COUNT - 1, _0n);
        bipFxmssNode(ctx, sfRoot, 0, _0n, BIP_FXMSS_HEIGHT, balanced, depth);

        const secretKey = new Uint8Array(BIP_SK_LEN);
        secretKey.set(skSeed, 0);
        secretKey.set(skPrf, 16);
        secretKey.set(pkSeed, 32);
        secretKey.set(slRoot, 48);
        secretKey.set(sfStructure, 64);
        secretKey.set(sfRoot, 66);

        const publicKey = new Uint8Array(BIP_PK_LEN);
        publicKey.set(pkSeed, 0);
        publicKey.set(slRoot, 16);
        publicKey.set(sfRoot, 32);

        return { secretKey, publicKey };
      } finally {
        ctx.clean();
        cleanBytes(slRoot, sfRoot);
        if (ownSeed) cleanBytes(s);
      }
    },

    getPublicKey(secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
      abytes(secretKey, BIP_SK_LEN, 'secretKey');
      const pk = new Uint8Array(BIP_PK_LEN);
      pk.set(secretKey.subarray(32, 64), 0);
      pk.set(secretKey.subarray(66, 82), 32);
      return pk;
    },

    selectLeaf(
      structure: Uint8Array,
      stateCounter?: number | bigint | null
    ): EthShrincsLeafPosition | null {
      return bipSelectLeaf(structure, stateCounter);
    },

    sign(
      message: Uint8Array,
      secretKey: Uint8Array,
      opts: EthShrincsSignOpts = {}
    ): Uint8Array<ArrayBuffer> {
      abytes(message, undefined, 'message');
      abytes(secretKey, BIP_SK_LEN, 'secretKey');
      const cleanOpts = checkOptKeys(opts, BIP_SIGN_OPT_KEYS);
      const ctxBytes =
        cleanOpts.context !== undefined
          ? abytes(cleanOpts.context, undefined, 'opts.context')
          : new Uint8Array(0);
      if (ctxBytes.length > 255) {
        throw new RangeError(`SHRINCS: context length ${ctxBytes.length} exceeds 255`);
      }

      const skSeed = secretKey.subarray(0, 16);
      const skPrf = secretKey.subarray(16, 32);
      const pkSeed = secretKey.subarray(32, 48);
      const slRoot = secretKey.subarray(48, 64);
      const sfStructure = secretKey.subarray(64, 66);
      const sfRoot = secretKey.subarray(66, 82);

      const { balanced, depth } = bipValidateStructure(sfStructure);
      const leafPos = bipSelectLeaf(sfStructure, cleanOpts.stateCounter);

      const ctx = new BipKeccakCtx(pkSeed, skSeed);
      try {
        // Stateless fallback path
        if (leafPos === null) {
          const extraEntropy = cleanOpts.extraEntropy;
          const ownRand = extraEntropy === undefined;
          const optRand =
            extraEntropy === false
              ? pkSeed
              : ownRand
                ? randomBytes(BIP_N)
                : abytes(extraEntropy, BIP_N, 'opts.extraEntropy');
          const contextualized = bipContextualize(message, ctxBytes, sfRoot);
          const R = bipPrfMsgSl(skPrf, optRand, contextualized);
          const { forsDigest, treeIndex, leafIndex } = bipSlhDigestMessage(
            R,
            pkSeed,
            slRoot,
            contextualized
          );

          const sig = new Uint8Array(BIP_SL_SIG_SIZE);
          sig[0] = BIP_FXMSS_HEIGHT;
          sig.set(R, 1);

          const msgBuf = new Uint8Array(BIP_N);
          bipForsSignAndPk(ctx, sig, 1 + BIP_N, msgBuf, forsDigest, treeIndex, leafIndex);

          const prfAdrs = new Uint8Array(22);
          const hashAdrs = new Uint8Array(22);
          const nextRoot = new Uint8Array(BIP_N);
          let curTree = treeIndex;
          let curLeaf = leafIndex;
          let htOff = 1 + BIP_N + BIP_FORS_SIG_SIZE;
          const leafMask = BigInt((1 << BIP_SPHX_XMSS_HEIGHT) - 1);

          for (let j = 0; j < BIP_SPHX_LAYER_COUNT; j++) {
            bipWotsTwSign(ctx, sig, htOff, msgBuf, j, curTree, curLeaf, prfAdrs, hashAdrs);
            bipXmssTree(
              ctx,
              nextRoot,
              0,
              j,
              curTree,
              curLeaf,
              sig,
              htOff + BIP_WOTS_TW_CHAINS_SIZE
            );
            msgBuf.set(nextRoot);
            curLeaf = Number(curTree & leafMask);
            curTree >>= BigInt(BIP_SPHX_XMSS_HEIGHT);
            htOff += BIP_SPHX_XMSS_SIG_SIZE;
          }

          cleanBytes(contextualized, R, msgBuf, nextRoot);
          if (ownRand) cleanBytes(optRand);
          return sig;
        }

        // Stateful FXMSS path
        const { index: leafIndex, height: leafHeight } = leafPos;
        const leafDepth = BIP_FXMSS_HEIGHT - leafHeight;
        const boundMsg = bipContextualize(message, ctxBytes, slRoot);
        const R = bipPrfMsgSf(skPrf, pkSeed, leafHeight, leafIndex, boundMsg);
        const digest = bipHMsgSf(R, pkSeed, sfRoot, leafHeight, leafIndex, boundMsg);

        const leafIndexSize = ceildiv(Math.min(leafDepth, BIP_FXMSS_INDEX_BITS), 8);
        const fxmssLen = 2 + BIP_WOTS_C_CHAINS_SIZE + leafDepth * BIP_N;
        const sig = new Uint8Array(1 + BIP_N + leafIndexSize + fxmssLen);
        sig[0] = leafHeight;
        sig.set(R, 1);
        writeUIntBE(sig, 1 + BIP_N, leafIndex, leafIndexSize);

        const fxOff = 1 + BIP_N + leafIndexSize;
        bipWotsCSign(ctx, sig, fxOff, digest, leafHeight, leafIndex, balanced, depth);

        let authOff = fxOff + 2 + BIP_WOTS_C_CHAINS_SIZE;
        for (let level = 0; level < leafDepth; level++) {
          const siblingIndex = (leafIndex >> BigInt(level)) ^ _1n;
          const siblingHeight = leafHeight + level;
          bipFxmssNode(ctx, sig, authOff, siblingIndex, siblingHeight, balanced, depth);
          authOff += BIP_N;
        }

        cleanBytes(boundMsg, R, digest);
        return sig;
      } finally {
        ctx.clean();
      }
    },

    verify(
      signature: Uint8Array,
      message: Uint8Array,
      publicKey: Uint8Array,
      opts: VerOpts = {}
    ): boolean {
      const cleanOpts = validateVerOpts(opts);
      abytes(signature, undefined, 'signature');
      abytes(message, undefined, 'message');
      abytes(publicKey, BIP_PK_LEN, 'publicKey');
      const ctxBytes = cleanOpts.context ?? new Uint8Array(0);
      if (ctxBytes.length > 255) {
        throw new RangeError(`SHRINCS: context length ${ctxBytes.length} exceeds 255`);
      }
      if (signature.length === 0) return false;

      const pkSeed = publicKey.subarray(0, 16);
      const slRoot = publicKey.subarray(16, 32);
      const sfRoot = publicKey.subarray(32, 48);
      const indicator = signature[0];
      const ctx = new BipKeccakCtx(pkSeed);

      try {
        // Stateless verification path
        if (indicator === BIP_FXMSS_HEIGHT) {
          if (signature.length !== BIP_SL_SIG_SIZE) return false;
          const contextualized = bipContextualize(message, ctxBytes, sfRoot);
          const R = signature.subarray(1, 1 + BIP_N);
          const { forsDigest, treeIndex, leafIndex } = bipSlhDigestMessage(
            R,
            pkSeed,
            slRoot,
            contextualized
          );
          const node = new Uint8Array(BIP_N);
          bipForsPkFromSig(ctx, node, signature, 1 + BIP_N, forsDigest, treeIndex, leafIndex);

          const tmpPk = new Uint8Array(BIP_WOTS_TW_CHAINS_SIZE);
          const adrs = new Uint8Array(22);
          let curTree = treeIndex;
          let curLeaf = leafIndex;
          let htOff = 1 + BIP_N + BIP_FORS_SIG_SIZE;
          const leafMask = BigInt((1 << BIP_SPHX_XMSS_HEIGHT) - 1);

          for (let j = 0; j < BIP_SPHX_LAYER_COUNT; j++) {
            bipXmssPkFromSig(ctx, node, curLeaf, signature, htOff, node, j, curTree, tmpPk, adrs);
            curLeaf = Number(curTree & leafMask);
            curTree >>= BigInt(BIP_SPHX_XMSS_HEIGHT);
            htOff += BIP_SPHX_XMSS_SIG_SIZE;
          }
          return equalBytes(node, slRoot);
        }

        // Stateful verification path
        if (signature.length < BIP_SF_SIG_MIN || signature.length > BIP_SF_SIG_MAX) return false;
        const leafHeight = indicator;
        const leafDepth = BIP_FXMSS_HEIGHT - leafHeight;
        const leafIndexSize = ceildiv(Math.min(leafDepth, BIP_FXMSS_INDEX_BITS), 8);
        const expectedLen =
          1 + BIP_N + leafIndexSize + 2 + BIP_WOTS_C_CHAINS_SIZE + leafDepth * BIP_N;
        if (signature.length !== expectedLen) return false;

        const R = signature.subarray(1, 1 + BIP_N);
        const leafIndex = readU64BE(signature, 1 + BIP_N, leafIndexSize);
        if (leafDepth < BIP_FXMSS_INDEX_BITS && leafIndex >= _1n << BigInt(leafDepth)) {
          return false;
        }

        const boundMsg = bipContextualize(message, ctxBytes, slRoot);
        const digest = bipHMsgSf(R, pkSeed, sfRoot, leafHeight, leafIndex, boundMsg);

        const fxOff = 1 + BIP_N + leafIndexSize;
        const node = new Uint8Array(BIP_N);
        if (!bipWotsCPkFromSig(ctx, node, signature, fxOff, digest, leafHeight, leafIndex)) {
          return false;
        }

        const adrs = new Uint8Array(22);
        const authBase = fxOff + 2 + BIP_WOTS_C_CHAINS_SIZE;
        for (let level = 0; level < leafDepth; level++) {
          const ancestorIdx = leafIndex >> BigInt(level);
          bipPackAdrs(adrs, leafHeight + level + 1, ancestorIdx >> _1n, BipAdrsType.SF_FXMSS_TREE);
          const sibOff = authBase + level * BIP_N;
          if ((ancestorIdx & _1n) === _0n) {
            ctx.hInto(node, 0, adrs, node, 0, signature, sibOff);
          } else {
            ctx.hInto(node, 0, adrs, signature, sibOff, node, 0);
          }
        }
        return equalBytes(node, sfRoot);
      } finally {
        ctx.clean();
      }
    },
  }))();

// ===========================================================================
// PART 2: SHRINCS-B, SHRINCS-L, SHRINCS-B32 (BlockstreamResearch/shrincs-specification)
// ===========================================================================

/** Parameter set for BlockstreamResearch UXMSS+PORS+FP SHRINCS variants. */
