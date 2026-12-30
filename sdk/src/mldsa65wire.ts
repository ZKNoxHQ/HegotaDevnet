// ML-DSA-65 public key -> wire key of ZKNOX_mldsa_wire (V25) or ZKNOX_mldsa_wire4x (ETHDILITHIUM main).
// Port of bench/mldsa/tx/wire.py (encode, plan) for level 65 and the 10-bit t1:
//   wire = 0x81 | mask (4) | rho (32, if a mask bit is clear) | tr (64) | t1 (6 x 320, 10-bit fields) | A
// A, per polynomial f = 5 i + j: mask bit f set: 256 coefficients in 23-bit fields (736 B); clear: a count b of
// SHAKE128 blocks, then the words (8 coefficients) that the first b blocks of RejNTTPoly do not fill. The contract
// rebuilds the 38,112-byte expanded key (mldsa65VerifierPk) and returns its keccak256: whatever the number of blocks,
// the key hash an account commits to is that of the expanded key.
// ZKNOX_mldsa_wire4x (port of bench/mldsa/tx/wire4x.py): the same, with all the counts b in front of A. It derives the
// polynomials four at a time, one call of a 4-way Keccak-f helper per block.
import { shake128, shake256 } from "@noble/hashes/sha3.js";
import { assertLen, concatBytes } from "./bytes.js";
import { MLDSA65, rejNttPoly, unpackT1 } from "./mldsa65.js";

const POLYS_A = MLDSA65.K * MLDSA65.L;
const Q = 8380417;
const MODE_65_T10 = 0x81;

/** SHAKE128 blocks left to the chain (0 .. 120). More blocks: fewer calldata bytes, more execution gas. */
export const MLDSA65_WIRE_MAX_BLOCKS = 4 * POLYS_A;
/**
 * Default for a PQAccount transaction on Hegota. The receipt is the larger of the EIP-7976 calldata floor (falls by
 * ~10.3k gas per block) and the execution (rises by ~25k per block): they cross between 14 and 15 blocks through
 * PQAccount (ethrex hegota-devnet-0: 1,663,896 / 1,653,656 / 1,660,132 gas relayed for 13 / 14 / 15).
 */
export const MLDSA65_WIRE_DEFAULT_BLOCKS = 14;

/** Big-endian groups of `per` fields of `bits` bits, least significant field first. */
function pack(c: ArrayLike<number>, from: number, bits: number, per: number): Uint8Array {
  const size = (bits * per) / 8;
  const out = new Uint8Array(((c.length - from) / per) * size);
  for (let g = from, o = 0; g < c.length; g += per, o += size) {
    let x = 0n;
    for (let i = per - 1; i >= 0; i--) x = (x << BigInt(bits)) | BigInt(c[g + i]);
    for (let b = size - 1; b >= 0; b--, x >>= 8n) out[o + b] = Number(x & 0xffn);
  }
  return out;
}

/** Whole 8-coefficient words that the first 1, 2, 3, 4, 5 SHAKE128 blocks of RejNTTPoly(rho, j, i) fill. */
function wordsPerBlocks(rho: Uint8Array, i: number, j: number): number[] {
  const stream = shake128(concatBytes(rho, Uint8Array.of(j, i)), { dkLen: 5 * 168 });
  const out: number[] = [];
  let n = 0;
  for (let k = 0; k < stream.length; k += 3) {
    if (((stream[k] | (stream[k + 1] << 8) | (stream[k + 2] << 16)) & 0x7fffff) < Q && n < 256) n++;
    if ((k + 3) % 168 === 0) out.push(n >> 3);
  }
  return out;
}

/** wire.py plan(): polynomials whose first four blocks reject the least come first, four blocks each at most. */
function plan(words: number[][], total: number): Map<number, number> {
  const order = words.map((_, f) => f).sort((a, b) => words[b][3] - words[a][3] || a - b);
  const chosen = new Map<number, number>();
  for (const f of order.slice(0, total >> 2)) chosen.set(f, 4);
  const rest = total % 4;
  if (rest) {
    const left = order.filter((f) => !chosen.has(f));
    chosen.set(left.reduce((m, f) => (words[f][rest - 1] > words[m][rest - 1] || (words[f][rest - 1] === words[m][rest - 1] && f < m) ? f : m)), rest);
  }
  return chosen;
}

/** Transport of ZKNOX_mldsa_wire4x: `count` polynomials from `per` blocks each, and one more from `extra` blocks. */
export interface Mldsa65Wire4xTransport {
  count: number;
  per: number;
  extra?: number;
}
/**
 * Default through PQAccount on Hegota: two groups of four polynomials, three blocks each ("t10x7b3e3", the cheapest
 * transport of ETHDILITHIUM for ML-DSA-65 under the same gas rules).
 */
export const MLDSA65_WIRE4X_DEFAULT: Readonly<Mldsa65Wire4xTransport> = { count: 7, per: 3, extra: 3 };

/** wire4x.py plan(): the polynomials whose first `per` blocks fill the most words, then the best one for `extra`. */
function plan4x(words: number[][], t: Mldsa65Wire4xTransport): Map<number, number> {
  const extra = t.extra ?? 0;
  const int = (x: number, lo: number, hi: number) => Number.isInteger(x) && x >= lo && x <= hi;
  if (!int(t.count, 0, POLYS_A) || !int(t.per, 1, 5) || !int(extra, 0, 5) || t.count + (extra ? 1 : 0) > POLYS_A)
    throw new Error(`ML-DSA-65 wire key: bad 4-way transport ${JSON.stringify(t)} (count 0 to ${POLYS_A}, per 1 to 5, extra 0 to 5)`);
  const order = words.map((_, f) => f).sort((a, b) => words[b][t.per - 1] - words[a][t.per - 1] || a - b);
  const chosen = new Map(order.slice(0, t.count).map((f) => [f, t.per]));
  if (extra) {
    const w = (f: number) => words[f][extra - 1];
    chosen.set(order.slice(t.count).reduce((m, f) => (w(f) > w(m) || (w(f) === w(m) && f < m) ? f : m)), extra);
  }
  return chosen;
}

function wordsOf(pk: Uint8Array): number[][] {
  assertLen(pk, MLDSA65.PK_BYTES, "ML-DSA-65 public key");
  return Array.from({ length: POLYS_A }, (_, f) => wordsPerBlocks(pk.subarray(0, 32), Math.floor(f / MLDSA65.L), f % MLDSA65.L));
}

/** 1952-byte FIPS 204 public key -> wire key of ZKNOX_mldsa_wire4x. */
export function mldsa65Wire4xPk(pk: Uint8Array, transport: Mldsa65Wire4xTransport = MLDSA65_WIRE4X_DEFAULT): Uint8Array {
  const words = wordsOf(pk);
  return encode(pk, words, plan4x(words, transport), true);
}

/** 1952-byte FIPS 204 public key -> wire key of ZKNOX_mldsa_wire (transport "t10b<blocks>"). */
export function mldsa65WirePk(pk: Uint8Array, blocks: number = MLDSA65_WIRE_DEFAULT_BLOCKS): Uint8Array {
  assertLen(pk, MLDSA65.PK_BYTES, "ML-DSA-65 public key");
  if (!Number.isInteger(blocks) || blocks < 0 || blocks > MLDSA65_WIRE_MAX_BLOCKS)
    throw new Error(`ML-DSA-65 wire key: ${blocks} SHAKE128 blocks (0 to ${MLDSA65_WIRE_MAX_BLOCKS})`);
  const words = wordsOf(pk);
  return encode(pk, words, plan(words, blocks), false);
}

/** `chosen`: polynomial f -> number of blocks left to the chain. `countsFirst`: format of ZKNOX_mldsa_wire4x. */
function encode(pk: Uint8Array, words: number[][], chosen: Map<number, number>, countsFirst: boolean): Uint8Array {
  const rho = pk.subarray(0, 32);
  let mask = 0;
  for (let f = 0; f < POLYS_A; f++) if (!chosen.has(f)) mask += 2 ** f;
  const parts: Uint8Array[] = [Uint8Array.of(MODE_65_T10, (mask >>> 24) & 255, (mask >>> 16) & 255, (mask >>> 8) & 255, mask & 255)];
  if (chosen.size > 0) parts.push(rho);
  parts.push(shake256(pk, { dkLen: 64 }));
  for (let i = 0; i < MLDSA65.K; i++) parts.push(pack(unpackT1(pk.subarray(32 + 320 * i, 352 + 320 * i)), 0, 10, 4));
  if (countsFirst) parts.push(Uint8Array.from([...chosen].sort(([f], [g]) => f - g).map(([, b]) => b)));
  for (let f = 0; f < POLYS_A; f++) {
    const b = chosen.get(f);
    const a = rejNttPoly(rho, Math.floor(f / MLDSA65.L), f % MLDSA65.L);
    if (b !== undefined && !countsFirst) parts.push(Uint8Array.of(b));
    parts.push(pack(a, b === undefined ? 0 : 8 * words[f][b - 1], 23, 8));
  }
  return concatBytes(...parts);
}
