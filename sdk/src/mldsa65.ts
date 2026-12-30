// ML-DSA-65 public key -> on-chain key of ZKNOX_dilithium65 (ETHDILITHIUM main; same bytes since perf/dot-kernels).
// Faithful port of js/mldsa65.js `publicKeyToBlob65`:
//   36 polynomials (f < 30: aHat[f/5][f%5] = ExpandA(rho), f >= 30: NTT(t1[f-30] * 2^13)),
//   each = length word 32 || 32 words, coefficient 8m + k in the 32-bit field k (bits 32k..32k+31)
//   of word m; then length word 64 || tr = SHAKE256(pk, 64). Total 38,112 bytes.
import { shake128, shake256 } from "@noble/hashes/sha3.js";
import { assertLen, writeUintBE } from "./bytes.js";

export const MLDSA65 = {
  K: 6,
  L: 5,
  PK_BYTES: 1952,
  SIG_BYTES: 3309,
  VERIFIER_PK_BYTES: 38112,
} as const;

const Q = 8380417;
const N = 256;
const D = 13;
const ZETA = 1753;

const mulmod = (a: number, b: number): number => {
  // a, b < 2^23: the product is below 2^46, exact in a double
  return (a * b) % Q;
};

function modpow(b: number, e: number): number {
  let r = 1;
  b %= Q;
  while (e > 0) {
    if (e & 1) r = mulmod(r, b);
    b = mulmod(b, b);
    e >>= 1;
  }
  return r;
}

const bitrev8 = (m: number): number => {
  let r = 0;
  for (let i = 0; i < 8; i++) r |= ((m >> i) & 1) << (7 - i);
  return r;
};

const ZETAS: Int32Array = (() => {
  const z = new Int32Array(N);
  for (let k = 0; k < N; k++) z[k] = modpow(ZETA, bitrev8(k));
  return z;
})();

/** FIPS 204 Algorithm 41 (forward NTT), coefficients in [0, q). */
export function nttMldsa(w: ArrayLike<number>): Int32Array {
  const a = Int32Array.from(w, (x) => ((x % Q) + Q) % Q);
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[++m];
      for (let j = start; j < start + len; j++) {
        const t = mulmod(z, a[j + len]);
        a[j + len] = (a[j] - t + Q) % Q;
        a[j] = (a[j] + t) % Q;
      }
    }
  }
  return a;
}

/** FIPS 204 Algorithm 42 (inverse NTT), coefficients in [0, q). */
export function invNttMldsa(wHat: ArrayLike<number>): Int32Array {
  const a = Int32Array.from(wHat, (x) => ((x % Q) + Q) % Q);
  let m = N;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = Q - ZETAS[--m];
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        a[j] = (t + a[j + len]) % Q;
        a[j + len] = mulmod(z, (t - a[j + len] + Q) % Q);
      }
    }
  }
  return a.map((x) => mulmod(8347681, x)); // 256^-1
}

/** RejNTTPoly(rho || j || i) (FIPS 204 Alg. 30 / ExpandA). */
export function rejNttPoly(rho: Uint8Array, i: number, j: number): Int32Array {
  const seed = new Uint8Array(34);
  seed.set(rho, 0);
  seed[32] = j;
  seed[33] = i;
  const xof = shake128.create({}).update(seed);
  const r = new Int32Array(N);
  let n = 0;
  const buf = new Uint8Array(168);
  while (n < N) {
    xof.xofInto(buf);
    for (let k = 0; n < N && k + 3 <= buf.length; k += 3) {
      const t = (buf[k] | (buf[k + 1] << 8) | (buf[k + 2] << 16)) & 0x7fffff;
      if (t < Q) r[n++] = t;
    }
  }
  return r;
}

/** SimpleBitUnpack of t1: 10-bit coefficients, little-endian bit packing. */
export function unpackT1(b: Uint8Array): Int32Array {
  const p = new Int32Array(N);
  for (let i = 0; i < N; i += 4) {
    const o = (i / 4) * 5;
    p[i] = (b[o] | (b[o + 1] << 8)) & 0x3ff;
    p[i + 1] = ((b[o + 1] >> 2) | (b[o + 2] << 6)) & 0x3ff;
    p[i + 2] = ((b[o + 2] >> 4) | (b[o + 3] << 4)) & 0x3ff;
    p[i + 3] = ((b[o + 3] >> 6) | (b[o + 4] << 2)) & 0x3ff;
  }
  return p;
}

/** One polynomial: length word 32, then 32 words of eight 32-bit fields (field k = coefficient 8m + k). */
function writePoly(out: Uint8Array, off: number, poly: Int32Array): number {
  writeUintBE(out, off, 32, 32);
  off += 32;
  for (let m = 0; m < 32; m++) {
    for (let k = 0; k < 8; k++) writeUintBE(out, off + 32 - 4 * (k + 1), 4, poly[8 * m + k]);
    off += 32;
  }
  return off;
}

/** publicKeyToBlob65: 1952-byte FIPS 204 public key -> 38,112-byte verifier key. */
export function mldsa65VerifierPk(pk: Uint8Array): Uint8Array {
  assertLen(pk, MLDSA65.PK_BYTES, "ML-DSA-65 public key");
  const rho = pk.subarray(0, 32);
  const out = new Uint8Array(MLDSA65.VERIFIER_PK_BYTES);
  let off = 0;
  for (let i = 0; i < MLDSA65.K; i++)
    for (let j = 0; j < MLDSA65.L; j++) off = writePoly(out, off, rejNttPoly(rho, i, j));
  for (let i = 0; i < MLDSA65.K; i++) {
    const t1 = unpackT1(pk.subarray(32 + 320 * i, 32 + 320 * (i + 1)));
    const shifted = Int32Array.from(t1, (x) => (x * (1 << D)) % Q);
    off = writePoly(out, off, nttMldsa(shifted));
  }
  writeUintBE(out, off, 32, 64);
  off += 32;
  out.set(shake256(pk, { dkLen: 64 }), off);
  off += 64;
  if (off !== MLDSA65.VERIFIER_PK_BYTES) throw new Error("internal: ML-DSA-65 blob length");
  return out;
}

export function mldsa65VerifierSig(sig: Uint8Array): Uint8Array {
  assertLen(sig, MLDSA65.SIG_BYTES, "ML-DSA-65 signature");
  return Uint8Array.from(sig);
}
