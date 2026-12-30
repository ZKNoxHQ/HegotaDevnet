// contracts/test/vectors/mldsa_main_vectors.json: wire keys, X2 key contracts and hinted
// signature (scheme 5) of the relay_vectors.json ML-DSA-65 key.
//   npx tsx sdk/scripts/gen-main-vectors.ts   (from the repository root)
import { readFileSync, writeFileSync } from "node:fs";
import { bytesToHex, hexToBytes, mldsa65pCompile, mldsa65pHintedSig, mldsa65Wire4xPk, mldsa65WirePk } from "../src/index.js";

const dir = new URL("../../contracts/test/vectors/", import.meta.url);
const relay = JSON.parse(readFileSync(new URL("relay_vectors.json", dir), "utf8"));
const pk = hexToBytes(relay.mldsa65.pk);
const c = await mldsa65pCompile(pk, "X2");
writeFileSync(
  new URL("mldsa_main_vectors.json", dir),
  JSON.stringify({ blocks: [0, 15, 120], wires: [0, 15, 120].map((b) => bytesToHex(mldsa65WirePk(pk, b))), wires4x: [{ count: 0, per: 3 }, { count: 7, per: 3, extra: 3 }, { count: 6, per: 4, extra: 2 }, { count: 5, per: 2 }, { count: 30, per: 5 }].map((t) => bytesToHex(mldsa65Wire4xPk(pk, t))), slabs: c.programs.map(bytesToHex), tr: bytesToHex(c.tr), hintedSig: bytesToHex(mldsa65pHintedSig(pk, hexToBytes(relay.digest), hexToBytes(relay.mldsa65.verifierSig))) }) + "\n",
);
