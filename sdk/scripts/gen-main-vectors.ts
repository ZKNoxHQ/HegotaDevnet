// contracts/test/vectors/mldsa_main_vectors.json: wire keys and X2 key contracts of the relay_vectors.json ML-DSA-65 key.
//   npx tsx sdk/scripts/gen-main-vectors.ts   (from the repository root)
import { readFileSync, writeFileSync } from "node:fs";
import { bytesToHex, hexToBytes, mldsa65pCompile, mldsa65WirePk } from "../src/index.js";

const dir = new URL("../../contracts/test/vectors/", import.meta.url);
const pk = hexToBytes(JSON.parse(readFileSync(new URL("relay_vectors.json", dir), "utf8")).mldsa65.pk);
const c = await mldsa65pCompile(pk, "X2");
writeFileSync(
  new URL("mldsa_main_vectors.json", dir),
  JSON.stringify({ blocks: [0, 15, 120], wires: [0, 15, 120].map((b) => bytesToHex(mldsa65WirePk(pk, b))), slabs: c.programs.map(bytesToHex), tr: bytesToHex(c.tr) }) + "\n",
);
