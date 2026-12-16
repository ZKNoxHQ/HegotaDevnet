// Falcon-1024 encoders for ZKNOX_falcon1024 (ETHFALCON, branch exp/pq-verifier-gas).
//
// verifierPk = pack_key(subring_key(h)) (pythonref/replay.py): the seven aligned forward NTT
//   layers (t = 512 .. 8, psi_rev[i] = 7^brv10(i) mod q, loops of ZKNOX_NTT.sol) applied to h,
//   so that residue w (coefficients 8w .. 8w+7) is h mod (X^8 - zeta_w); then word u holds the
//   residues 2u and 2u+1 interleaved: 16-bit field 2j+s = coefficient j of residue 2u+s.
//   64 words uint256 big-endian = 2048 bytes.
// verifierSig = salt(40) || s2 mod q compacted: coefficient 16c+i in 16-bit field i of word c,
//   64 words uint256 big-endian = 2048 bytes. Total 2088 bytes.
import { assertLen, concatBytes, writeUintBE } from "./bytes.js";

export const FALCON1024 = {
  N: 1024,
  LOGN: 10,
  Q: 12289,
  NIST_PK_BYTES: 1793,
  LEDGER_PK_BYTES: 2048,
  SALT_BYTES: 40,
  PADDED_SIG_BYTES: 1280,
  MAX_SIG_BYTES: 1462,
  VERIFIER_PK_BYTES: 2048,
  VERIFIER_SIG_BYTES: 2088,
  PK_HEADER: 0x0a,
  SIG_HEADER: 0x3a,
} as const;

const Q = FALCON1024.Q;
const N = FALCON1024.N;

const PSI_REV: Uint16Array = (() => {
  const t = new Uint16Array(N);
  const pow = (b: number, e: number) => {
    let r = 1;
    while (e > 0) {
      if (e & 1) r = (r * b) % Q;
      b = (b * b) % Q;
      e >>= 1;
    }
    return r;
  };
  for (let i = 0; i < N; i++) {
    let r = 0;
    for (let k = 0; k < 10; k++) r |= ((i >> k) & 1) << (9 - k);
    t[i] = pow(7, r);
  }
  return t;
})();

/** replay.py::ref_fw_aligned / subring_key: the aligned layers (t = n/2 .. 8) of the forward NTT. */
export function falconSubringKey(h: ArrayLike<number>): Uint16Array {
  if (h.length !== N) throw new Error(`Falcon-1024 key: expected ${N} coefficients`);
  const a = Uint32Array.from(h as ArrayLike<number>);
  let t = N;
  for (let m = 1; m < N / 8; m <<= 1) {
    t >>= 1;
    for (let i = 0; i < m; i++) {
      const z = PSI_REV[m + i];
      for (let j = 2 * i * t; j < 2 * i * t + t; j++) {
        const U = a[j];
        const V = (a[j + t] * z) % Q;
        a[j] = (U + V) % Q;
        a[j + t] = (U - V + Q) % Q;
      }
    }
  }
  return Uint16Array.from(a);
}

/** replay.py::pack_key, as 64 big-endian 32-byte words. */
export function falconPackKey(key: ArrayLike<number>): Uint8Array {
  const out = new Uint8Array(2048);
  for (let u = 0; u < N / 16; u++)
    for (let j = 0; j < 8; j++)
      for (let s = 0; s < 2; s++) {
        const field = 2 * j + s;
        writeUintBE(out, 32 * u + 32 - 2 * (field + 1), 2, key[8 * (2 * u + s) + j]);
      }
  return out;
}

/** compact form: coefficient 16c + i in field i of word c, as 64 big-endian 32-byte words. */
export function falconCompact(a: ArrayLike<number>): Uint8Array {
  if (a.length !== N) throw new Error(`expected ${N} coefficients`);
  const out = new Uint8Array(2048);
  for (let c = 0; c < N / 16; c++)
    for (let i = 0; i < 16; i++) writeUintBE(out, 32 * c + 32 - 2 * (i + 1), 2, a[16 * c + i]);
  return out;
}

/** NIST Round 3 public key (0x0A || 14-bit big-endian coefficients) -> h. */
export function falconDecodeNistPk(pk: Uint8Array): Uint16Array {
  assertLen(pk, FALCON1024.NIST_PK_BYTES, "Falcon-1024 NIST public key");
  if (pk[0] !== FALCON1024.PK_HEADER) throw new Error(`Falcon-1024 public key header ${pk[0]}`);
  const h = new Uint16Array(N);
  let acc = 0;
  let bits = 0;
  let k = 0;
  for (let i = 1; i < pk.length; i++) {
    acc = ((acc << 8) | pk[i]) & 0x3fffff;
    bits += 8;
    if (bits >= 14) {
      bits -= 14;
      const v = (acc >> bits) & 0x3fff;
      if (v >= Q) throw new Error("Falcon-1024 public key coefficient >= q");
      h[k++] = v;
    }
  }
  if (k !== N) throw new Error("internal: Falcon pk decode");
  return h;
}

export function falconEncodeNistPk(h: ArrayLike<number>): Uint8Array {
  if (h.length !== N) throw new Error(`expected ${N} coefficients`);
  const out = new Uint8Array(FALCON1024.NIST_PK_BYTES);
  out[0] = FALCON1024.PK_HEADER;
  let acc = 0;
  let bits = 0;
  let o = 1;
  for (let i = 0; i < N; i++) {
    if (h[i] >= Q || h[i] < 0) throw new Error("coefficient out of range");
    acc = ((acc << 14) | h[i]) & 0x3fffff;
    bits += 14;
    while (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return out;
}

/** Ledger ZKNOX-HW-FALCON public key: 1024 x uint16 in the device's host order (little-endian ARM). */
export function falconDecodeLedgerPk(pk: Uint8Array): Uint16Array {
  assertLen(pk, FALCON1024.LEDGER_PK_BYTES, "Falcon-1024 Ledger public key");
  const h = new Uint16Array(N);
  for (let i = 0; i < N; i++) {
    const v = pk[2 * i] | (pk[2 * i + 1] << 8);
    if (v >= Q) throw new Error("Falcon-1024 Ledger public key coefficient >= q");
    h[i] = v;
  }
  return h;
}

/** h from either raw form (NIST 1793 B or Ledger 2048 B). */
export function falconRawPkToH(rawPk: Uint8Array): Uint16Array {
  if (rawPk.length === FALCON1024.NIST_PK_BYTES) return falconDecodeNistPk(rawPk);
  if (rawPk.length === FALCON1024.LEDGER_PK_BYTES) return falconDecodeLedgerPk(rawPk);
  throw new Error(`Falcon-1024 raw public key: expected 1793 (NIST) or 2048 (Ledger) bytes, got ${rawPk.length}`);
}

export function falconVerifierPk(rawPk: Uint8Array): Uint8Array {
  return falconPackKey(falconSubringKey(falconRawPkToH(rawPk)));
}

// ---------- Round 3 compressed signature codec (falcon reference comp_encode / comp_decode) ----------

/** comp_encode of s2 (|s2_i| <= 2047), MSB first, zero-padded to a byte; null if it does not fit `maxBytes`. */
export function falconCompress(s2: ArrayLike<number>, maxBytes: number): Uint8Array | null {
  const out = new Uint8Array(maxBytes);
  let acc = 0;
  let accLen = 0;
  let o = 0;
  const push = (v: number, n: number): boolean => {
    for (let b = n - 1; b >= 0; b--) {
      acc = (acc << 1) | ((v >> b) & 1);
      if (++accLen === 8) {
        if (o >= maxBytes) return false;
        out[o++] = acc;
        acc = 0;
        accLen = 0;
      }
    }
    return true;
  };
  for (let i = 0; i < s2.length; i++) {
    const x = s2[i];
    if (x < -2047 || x > 2047) return null;
    const t = Math.abs(x);
    if (!push(x < 0 ? 1 : 0, 1) || !push(t & 0x7f, 7)) return null;
    for (let k = t >> 7; k > 0; k--) if (!push(0, 1)) return null;
    if (!push(1, 1)) return null;
  }
  if (accLen > 0) {
    if (o >= maxBytes) return null;
    out[o++] = acc << (8 - accLen);
  }
  return out.slice(0, o);
}

/** comp_decode; `padded`: trailing bytes must be zero. Throws on a non-canonical encoding. */
export function falconDecompress(buf: Uint8Array, padded: boolean): Int16Array {
  const s2 = new Int16Array(N);
  let pos = 0; // bit position
  const total = buf.length * 8;
  const bit = (): number => {
    if (pos >= total) throw new Error("Falcon signature: truncated s2");
    const b = (buf[pos >> 3] >> (7 - (pos & 7))) & 1;
    pos++;
    return b;
  };
  for (let i = 0; i < N; i++) {
    const sign = bit();
    let low = 0;
    for (let k = 0; k < 7; k++) low = (low << 1) | bit();
    let high = 0;
    while (bit() === 0) {
      if (++high > 15) throw new Error("Falcon signature: coefficient out of range");
    }
    const v = (high << 7) | low;
    if (sign && v === 0) throw new Error("Falcon signature: negative zero");
    s2[i] = sign ? -v : v;
  }
  // the unused bits of the last byte must be zero
  while (pos & 7) if (bit() !== 0) throw new Error("Falcon signature: non-zero padding bits");
  const used = pos >> 3;
  if (!padded && used !== buf.length) throw new Error("Falcon signature: trailing bytes");
  for (let i = used; i < buf.length; i++) if (buf[i] !== 0) throw new Error("Falcon signature: non-zero padding");
  return s2;
}

/** Round 3 detached signature 0x3A || salt || comp(s2) (unpadded, or padded to 1280 bytes). */
export function falconDecodeSig(sig: Uint8Array): { salt: Uint8Array; s2: Int16Array } {
  if (!(sig instanceof Uint8Array)) throw new TypeError("signature: expected Uint8Array");
  if (sig.length < 1 + 40 + 1 || sig.length > FALCON1024.MAX_SIG_BYTES)
    throw new Error(`Falcon-1024 signature: bad length ${sig.length}`);
  if (sig[0] !== FALCON1024.SIG_HEADER) throw new Error(`Falcon-1024 signature header 0x${sig[0].toString(16)}, expected 0x3a`);
  const salt = sig.slice(1, 41);
  const s2 = falconDecompress(sig.subarray(41), sig.length === FALCON1024.PADDED_SIG_BYTES);
  return { salt, s2 };
}

/** salt + raw s2 (e.g. from the Ledger) -> Round 3 detached compressed signature; null if s2 does not compress. */
export function falconEncodeSig(salt: Uint8Array, s2: ArrayLike<number>): Uint8Array | null {
  assertLen(salt, 40, "Falcon salt");
  const c = falconCompress(s2, FALCON1024.MAX_SIG_BYTES - 41);
  if (!c) return null;
  return concatBytes(Uint8Array.of(FALCON1024.SIG_HEADER), salt, c);
}

export function falconVerifierSig(rawSig: Uint8Array): Uint8Array {
  const { salt, s2 } = falconDecodeSig(rawSig);
  const s2q = Uint16Array.from(s2, (x) => (x < 0 ? x + Q : x));
  return concatBytes(salt, falconCompact(s2q));
}
