// Wire keys and compiled keys against the reference tools of ETHDILITHIUM main (fixtures/ethdilithium_main_keys.json).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { hexToBytes, mldsa65pCompile, mldsa65pRoot, mldsa65Wire4xPk, mldsa65WirePk, type Mldsa65pLayout } from "../src/index.js";

const ref = JSON.parse(readFileSync(new URL("./fixtures/ethdilithium_main_keys.json", import.meta.url), "utf8")) as {
  keys: {
    pk: string;
    wire: Record<string, { bytes: number; sha256: string }>;
    /** "count,per,extra" */
    wire4x: Record<string, { bytes: number; sha256: string }>;
    slabs: Record<Mldsa65pLayout, { programs: string[]; children: string[]; root: string }>;
  }[];
};
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

describe("ETHDILITHIUM main keys", () => {
  it("wire keys equal wire.py, for every number of SHAKE128 blocks of the fixture", () => {
    for (const k of ref.keys)
      for (const [blocks, w] of Object.entries(k.wire)) {
        const got = mldsa65WirePk(hexToBytes(k.pk), Number(blocks));
        expect([blocks, got.length, sha(got)]).toEqual([blocks, w.bytes, w.sha256]);
      }
  });
  it("4-way wire keys equal wire4x.py", () => {
    for (const k of ref.keys)
      for (const [t, w] of Object.entries(k.wire4x)) {
        const [count, per, extra] = t.split(",").map(Number);
        const got = mldsa65Wire4xPk(hexToBytes(k.pk), { count, per, extra });
        expect([t, got.length, sha(got)]).toEqual([t, w.bytes, w.sha256]);
        // no derived polynomial: the same key in both formats
        if (count + extra === 0) expect(got).toEqual(mldsa65WirePk(hexToBytes(k.pk), 0));
      }
  });
  it("compiled keys equal key.mjs (X2) and keyg.mjs (G3)", async () => {
    for (const k of ref.keys)
      for (const layout of ["X2", "G3"] as const) {
        const c = await mldsa65pCompile(hexToBytes(k.pk), layout);
        expect(c.programs.map(sha)).toEqual(k.slabs[layout].programs);
        expect(sha(mldsa65pRoot(c, k.slabs[layout].children))).toBe(k.slabs[layout].root);
      }
  });
  it("rejects bad input", async () => {
    const pk = hexToBytes(ref.keys[0].pk);
    expect(() => mldsa65WirePk(pk, 121)).toThrow();
    expect(() => mldsa65WirePk(pk.subarray(1))).toThrow();
    expect(() => mldsa65Wire4xPk(pk, { count: 30, per: 3, extra: 1 })).toThrow();
    expect(() => mldsa65Wire4xPk(pk, { count: 8, per: 6 })).toThrow();
    expect(() => mldsa65Wire4xPk(pk.subarray(1))).toThrow();
    const c = await mldsa65pCompile(pk, "X2");
    expect(() => mldsa65pRoot(c, [])).toThrow();
  });
});
