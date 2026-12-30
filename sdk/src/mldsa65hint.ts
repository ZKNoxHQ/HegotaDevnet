// Hint of the hinted DFQ65 verifiers (ETHDILITHIUM mldsa-shake4xhinted, bench/key-specific/hinted): 600 bytes after the
// FIPS 204 signature. Port of hinted/hint.mjs for ML-DSA-65.
//
// The last hash of the verification, SHAKE256(mu || w1'), absorbs seven blocks of 136 bytes. The hint holds the sponge
// state that enters permutations 2, 4 and 6, bit-interleaved, so that the contract recomputes the seven permutations
// four at a time in two calls. It is a function of PUBLIC data (key, message, signature): the software or the host of
// a Ledger adds it after signing. The contract compares the three states in full: a wrong hint only causes a rejection.
import { keccakP, shake256 } from "@noble/hashes/sha3.js";
import { assertLen, concatBytes } from "./bytes.js";
import { invNttMldsa, MLDSA65, nttMldsa, rejNttPoly, unpackT1 } from "./mldsa65.js";
import type { PQSigner } from "./types.js";

export const MLDSA65_HINT_BYTES = 600;
export const MLDSA65P_SIG_BYTES = MLDSA65.SIG_BYTES + MLDSA65_HINT_BYTES; // 3,909

const Q = 8380417;
const N = 256;
const TAU = 49;
const OMEGA = 55;
const GAMMA1 = 2 ** 19;
const GAMMA2 = (Q - 1) / 32;
const CT = 48;
const Z_BYTES = 640;
const RATE = 136;
/** permutations whose input state is in the hint */
const STATES = [2, 4, 6];

/** z: 20-bit little-endian fields, coefficient = gamma1 - field. */
function unpackZ(b: Uint8Array): Int32Array {
  const z = new Int32Array(N);
  for (let i = 0, o = 0; i < N; i += 2, o += 5) {
    z[i] = GAMMA1 - (b[o] | (b[o + 1] << 8) | ((b[o + 2] & 15) << 16));
    z[i + 1] = GAMMA1 - ((b[o + 2] >> 4) | (b[o + 3] << 4) | (b[o + 4] << 12));
  }
  return z;
}

function sampleInBall(ct: Uint8Array): Int32Array {
  const stream = shake256(ct, { dkLen: 8 * RATE });
  const c = new Int32Array(N);
  let pos = 8;
  for (let i = N - TAU, s = 0; i < N; i++, s++) {
    while (stream[pos] > i) pos++;
    const j = stream[pos++];
    c[i] = c[j];
    c[j] = (stream[s >> 3] >> (s & 7)) & 1 ? Q - 1 : 1;
  }
  return c;
}

/** HintBitUnpack (FIPS 204 Alg. 21); null if malformed. */
function decodeHints(b: Uint8Array): Uint8Array[] | null {
  const h = Array.from({ length: MLDSA65.K }, () => new Uint8Array(N));
  let at = 0;
  for (let i = 0; i < MLDSA65.K; i++) {
    const end = b[OMEGA + i];
    if (end < at || end > OMEGA) return null;
    for (let j = at; j < end; j++) {
      if (j > at && b[j - 1] >= b[j]) return null;
      h[i][b[j]] = 1;
    }
    at = end;
  }
  for (; at < OMEGA; at++) if (b[at]) return null;
  return h;
}

/** UseHint (FIPS 204 Alg. 40), 16 values of w1. */
function useHint(h: number, r: number): number {
  let r0 = r % (2 * GAMMA2);
  if (r0 > GAMMA2) r0 -= 2 * GAMMA2;
  let r1 = 0;
  if (r - r0 === Q - 1) r0 -= 1;
  else r1 = (r - r0) / (2 * GAMMA2);
  return h ? (r1 + (r0 > 0 ? 1 : 15)) & 15 : r1;
}

/** w1Encode(w1') of ML-DSA.Verify, 768 bytes; null if the hints of the signature are malformed. */
function computeW1(pk: Uint8Array, sig: Uint8Array): Uint8Array | null {
  const h = decodeHints(sig.subarray(CT + MLDSA65.L * Z_BYTES));
  if (!h) return null;
  const rho = pk.subarray(0, 32);
  const c = nttMldsa(sampleInBall(sig.subarray(0, CT)));
  const z = Array.from({ length: MLDSA65.L }, (_, j) => nttMldsa(unpackZ(sig.subarray(CT + Z_BYTES * j, CT + Z_BYTES * (j + 1)))));
  const out = new Uint8Array(MLDSA65.K * 128);
  for (let i = 0; i < MLDSA65.K; i++) {
    const t = nttMldsa(Int32Array.from(unpackT1(pk.subarray(32 + 320 * i, 352 + 320 * i)), (x) => x * 8192));
    const w = new Int32Array(N);
    const row = z.map((_, j) => rejNttPoly(rho, i, j));
    for (let n = 0; n < N; n++) {
      let s = Q - ((c[n] * t[n]) % Q); // products below 2^46, exact in a double
      for (let j = 0; j < MLDSA65.L; j++) s += (row[j][n] * z[j][n]) % Q;
      w[n] = s % Q;
    }
    invNttMldsa(w).forEach((r, n) => {
      out[128 * i + (n >> 1)] |= useHint(h[i][n], r) << (4 * (n & 1));
    });
  }
  return out;
}

/** Writes state j = 1, 2, 3 (200 bytes): bit z of a lane is bit 4 z + j of its word (hinted/hint.py). */
function place(hint: Uint8Array, state: Uint8Array, j: number): void {
  const set = (word: number, bit: number) => {
    hint[32 * word + 31 - (bit >> 3)] |= 1 << (bit & 7);
  };
  for (let i = 0; i < 25; i++) {
    const row = 3 * (i >> 2);
    for (let z = 0; z < 64; z++) {
      if (!((state[8 * i + (z >> 3)] >> (z & 7)) & 1)) continue;
      if (i === 24 && z < 16) set(18, 4 * (16 * j + z));
      else if ((i & 3) === 3) set(row + j - 1, 4 * z);
      else set(row + (i & 3), 4 * z + j);
    }
  }
}

/**
 * The 600-byte hint of a signature of a 32-byte hash (pure ML-DSA-65, empty context), in a few milliseconds.
 * Verifies the signature on the way: throws if it is not valid for this key and hash.
 */
export function mldsa65Hint(rawPk: Uint8Array, hash: Uint8Array, sig: Uint8Array): Uint8Array {
  assertLen(rawPk, MLDSA65.PK_BYTES, "ML-DSA-65 public key");
  assertLen(hash, 32, "hash");
  assertLen(sig, MLDSA65.SIG_BYTES, "ML-DSA-65 signature");
  const w1 = computeW1(rawPk, sig);
  const hint = new Uint8Array(MLDSA65_HINT_BYTES);
  if (w1) {
    const mu = shake256(concatBytes(shake256(rawPk, { dkLen: 64 }), new Uint8Array(2), hash), { dkLen: 64 });
    const padded = new Uint8Array(7 * RATE);
    padded.set(mu);
    padded.set(w1, 64);
    padded[64 + w1.length] = 0x1f;
    padded[padded.length - 1] |= 0x80;
    const state = new Uint8Array(200);
    const view = new DataView(state.buffer);
    const words = new Uint32Array(50);
    for (let block = 1; block <= 7; block++) {
      for (let i = 0; i < RATE; i++) state[i] ^= padded[(block - 1) * RATE + i];
      const column = STATES.indexOf(block);
      if (column >= 0) place(hint, state, column + 1);
      for (let i = 0; i < 50; i++) words[i] = view.getUint32(4 * i, true);
      keccakP(words);
      for (let i = 0; i < 50; i++) view.setUint32(4 * i, words[i], true);
    }
    if (sig.subarray(0, CT).every((b, i) => b === state[i])) return hint;
  }
  throw new Error("ML-DSA-65 hint: the signature is not valid for this key and hash");
}

/** signature (3,309 B) || hint (600 B): the `sig` of ZKNOX_mldsa65p_hinted_7913. */
export function mldsa65pHintedSig(rawPk: Uint8Array, hash: Uint8Array, sig: Uint8Array): Uint8Array {
  return concatBytes(sig, mldsa65Hint(rawPk, hash, sig));
}

/** Makes an ML-DSA-65 signer (software or Ledger) return signature || hint: every signer of scheme mldsa65p does. */
export function withMldsa65Hint<T extends PQSigner>(signer: T): T {
  return {
    ...signer,
    async signHash(hash: Uint8Array) {
      return mldsa65pHintedSig(await signer.getPublicKey(), hash, await signer.signHash(hash));
    },
  };
}
