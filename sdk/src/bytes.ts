export function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || /[^0-9a-fA-F]/.test(h)) throw new Error("invalid hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToHex(b: Uint8Array): `0x${string}` {
  let s = "0x";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s as `0x${string}`;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** Writes `v` (< 2^bits) big-endian at byte offset `off` on `bytes` bytes. */
export function writeUintBE(out: Uint8Array, off: number, bytes: number, v: number): void {
  for (let i = bytes - 1; i >= 0; i--) {
    out[off + i] = v & 0xff;
    v = Math.floor(v / 256);
  }
}

export function assertLen(b: Uint8Array, len: number, what: string): void {
  if (!(b instanceof Uint8Array)) throw new TypeError(`${what}: expected Uint8Array`);
  if (b.length !== len) throw new Error(`${what}: expected ${len} bytes, got ${b.length}`);
}
