// ML-DSA-65 public key -> key contracts ("slabs") of the DFQ65 implementations (ETHDILITHIUM main,
// bench/key-specific). Port of slab/key.mjs and slab/keyg.mjs: the key is compiled into executable code, installed
// once per key; the implementation then verifies with an empty `pk`.
//   G3 (and G2): 2 contracts of 44 kB, code limit of EIP-7954; the G3 implementation needs EIP-8024
//   X2         : 4 contracts of 22 kB, any Osaka chain
import { shake256 } from "@noble/hashes/sha3.js";
import { assertLen, concatBytes, hexToBytes } from "./bytes.js";
import { MLDSA65, nttMldsa, rejNttPoly, unpackT1 } from "./mldsa65.js";

export type Mldsa65pLayout = "G3" | "X2";
export const MLDSA65P_LAYOUTS: Record<Mldsa65pLayout, { contracts: number }> = { G3: { contracts: 2 }, X2: { contracts: 4 } };

type Shape = { template: string; patches: (number | string)[][]; size: number; units: number };
type Layout = {
  scales: number[]; lanes: number[]; hi: number; kshift: number; khigh: number;
  rows: number; quartets: number; slabs: number; ktable: string[][];
} & Record<Mldsa65pLayout, Shape>;

const Q = 8380417n;
const K_INDEX: Record<number, number> = { 0: 0, 2: 1, 3: 2 };

let cached: Layout | undefined;
async function loadLayout(): Promise<Layout> {
  // 300 kB of templates: loaded only when a key is compiled
  return (cached ??= JSON.parse((await import("./mldsa65slab-layout.js")).default) as Layout);
}

export type Mldsa65pPrograms = {
  layout: Mldsa65pLayout;
  /** programs[0] is the body of the root; the others are deployed as they are */
  programs: Uint8Array[];
  tr: Uint8Array;
};

/** Compiles a 1952-byte FIPS 204 public key. Deploy programs[1..] first, then mldsa65pRoot(). */
export async function mldsa65pCompile(pk: Uint8Array, layout: Mldsa65pLayout): Promise<Mldsa65pPrograms> {
  assertLen(pk, MLDSA65.PK_BYTES, "ML-DSA-65 public key");
  const l = await loadLayout();
  const shape = l[layout];
  if (!shape) throw new Error(`ML-DSA-65p layout ${layout as string}`);
  const rho = pk.subarray(0, 32);
  // precompose(): a[row][i] = the five scaled matrix lanes, t[row][i] = -t1Hat scaled
  const a: bigint[][] = [];
  const t: bigint[][] = [];
  for (let r = 0; r < MLDSA65.K; r++) {
    const cols = Array.from({ length: MLDSA65.L }, (_, j) => rejNttPoly(rho, r, j));
    const t1 = nttMldsa(Int32Array.from(unpackT1(pk.subarray(32 + 320 * r, 352 + 320 * r)), (x) => x * 8192));
    const ar: bigint[] = [];
    const tr: bigint[] = [];
    for (let i = 0; i < 256; i++) {
      const scale = BigInt(l.scales[i]);
      let y = 0n;
      for (let j = 0; j < MLDSA65.L; j++) y |= ((BigInt(cols[j][i]) * scale * BigInt(l.lanes[j])) % Q) << (49n * BigInt(j));
      ar.push(y);
      tr.push(((Q - BigInt(t1[i])) * scale) % Q);
    }
    a.push(ar);
    t.push(tr);
  }
  const count = l.slabs / shape.units;
  const programs: Uint8Array[] = [];
  for (let c = 0; c < count; c++) {
    const code = hexToBytes(shape.template);
    const put = (at: number, n: number, v: bigint) => {
      if (v < 0n || v >> BigInt(8 * n)) throw new Error("internal: slab constant out of range");
      for (let b = n - 1; b >= 0; b--, v >>= 8n) code[at + b] = Number(v & 0xffn);
    };
    const first = l.quartets * shape.units * c;
    for (const [dst, size, kind, ...arg] of shape.patches as [number, number, string, ...number[]][]) {
      if (kind === "k") {
        const [m, which] = arg;
        code.set(hexToBytes(l.ktable[first + m][K_INDEX[which]]), dst);
      } else if (kind === "a") {
        const [r, m, i] = arg;
        put(dst, size, (a[r][4 * (first + m) + i] & ((1n << 224n) - 1n)) << BigInt(i >= 2 ? l.khigh : l.kshift));
      } else {
        const [r, m, odd] = arg;
        const at = 4 * (first + m) + odd;
        put(dst, size, t[r][at] + (t[r][at + 2] << BigInt(l.hi)));
      }
    }
    if (code.length !== shape.size) throw new Error("internal: slab size");
    programs.push(code);
  }
  return { layout, programs, tr: shake256(pk, { dkLen: 64 }) };
}

/** Runtime of the root contract: programs[0] || the other addresses (32 bytes each) || tr. */
export function mldsa65pRoot(c: Mldsa65pPrograms, children: readonly string[]): Uint8Array {
  if (children.length !== c.programs.length - 1) throw new Error(`ML-DSA-65p ${c.layout}: ${children.length} child contracts, expected ${c.programs.length - 1}`);
  const words = children.map((x) => {
    const w = new Uint8Array(32);
    const b = hexToBytes(x);
    assertLen(b, 20, "slab address");
    w.set(b, 12);
    return w;
  });
  return concatBytes(c.programs[0], ...words, c.tr);
}
