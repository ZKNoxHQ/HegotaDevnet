// SHRINCS vectors for test/Shrincs.t.sol, signed with the SDK's software signer (sdk/src/shrincs.ts, byte-for-byte
// equal to the reference implementation, see sdk/test/shrincs.test.ts). From the repo root:
//   npx tsx contracts/test/gen/shrincs_vectors.ts > contracts/test/vectors/shrincs_vectors.json
import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { shrincsKeygen, shrincsSignStateful, shrincsSignStateless, shrincsVerify, bytesToHex, hexToBytes } from "../../../sdk/src/index.js";

const enc = (s: string) => new TextEncoder().encode(s);
const seed = new Uint8Array([...sha256(enc("pqh shrincs a")), ...sha256(enc("pqh shrincs b")).subarray(0, 16)]);
const { publicKey, secretKey } = shrincsKeygen(seed, { shape: 0, depth: 32 });
const vectors: { ctr: number; depth: number; hash: string; sig: string }[] = [];
for (const ctr of [0, 1, 9, 15, 19, 20, 31, 32]) {
  const hash = sha256(enc(`pqh shrincs msg ${ctr}`));
  const sig = shrincsSignStateful(secretKey, ctr, hash);
  if (!shrincsVerify(publicKey, hash, sig)) throw new Error("verify");
  vectors.push({ ctr, depth: 255 - sig[0], hash: bytesToHex(hash), sig: bytesToHex(sig) });
}
const slHash = sha256(enc("pqh shrincs stateless"));
const sl = shrincsSignStateless(secretKey, slHash);
const relay = JSON.parse(readFileSync(new URL("../vectors/relay_vectors.json", import.meta.url), "utf8"));
const digest = hexToBytes(relay.digest);
const r0 = shrincsSignStateful(secretKey, 0, digest);
const rsl = shrincsSignStateless(secretKey, digest);
console.log(
  JSON.stringify(
    {
      source: "sdk/src/shrincs.ts (SHRINCS draft BIP v0.2.0), key: unbalanced tree of depth 32, seed sha256('pqh shrincs a') || sha256('pqh shrincs b')[0:16]",
      verifierPk: bytesToHex(publicKey),
      vectors,
      stateless: { hash: bytesToHex(slHash), sig: bytesToHex(sl) },
      relay: { digest: relay.digest, verifierSig: bytesToHex(r0), verifierSigStateless: bytesToHex(rsl) },
    },
    null,
    1,
  ),
);
