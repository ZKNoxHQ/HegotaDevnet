// ETHSHRINCS (Keccak) vectors for test/EthShrincs.t.sol, signed with the SDK's software signer (sdk/src/shrincs.ts, byte-for-byte
// equal to the reference implementation, see sdk/test/shrincs.test.ts). From the repo root:
//   npx tsx contracts/test/gen/ethshrincs_vectors.ts > contracts/test/vectors/ethshrincs_vectors.json
import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { shrincsKeygen, shrincsSignStateful, shrincsSignStateless, shrincsVerify, SHRINCS_KECCAK, bytesToHex, hexToBytes } from "../../../sdk/src/index.js";

const enc = (s: string) => new TextEncoder().encode(s);
const seed = new Uint8Array([...sha256(enc("pqh ethshrincs a")), ...sha256(enc("pqh ethshrincs b")).subarray(0, 16)]);
const { publicKey, secretKey } = shrincsKeygen(seed, { shape: 0, depth: 32 }, SHRINCS_KECCAK);
const vectors: { ctr: number; depth: number; hash: string; sig: string }[] = [];
for (const ctr of [0, 1, 9, 15, 19, 20, 31, 32]) {
  const hash = sha256(enc(`pqh ethshrincs msg ${ctr}`));
  const sig = shrincsSignStateful(secretKey, ctr, hash, undefined, SHRINCS_KECCAK);
  if (!shrincsVerify(publicKey, hash, sig, undefined, SHRINCS_KECCAK)) throw new Error("verify");
  vectors.push({ ctr, depth: 255 - sig[0], hash: bytesToHex(hash), sig: bytesToHex(sig) });
}
const slHash = sha256(enc("pqh ethshrincs stateless"));
const sl = shrincsSignStateless(secretKey, slHash, undefined, undefined, SHRINCS_KECCAK);
const relay = JSON.parse(readFileSync(new URL("../vectors/relay_vectors.json", import.meta.url), "utf8"));
const digest = hexToBytes(relay.digest);
const r0 = shrincsSignStateful(secretKey, 0, digest, undefined, SHRINCS_KECCAK);
const rsl = shrincsSignStateless(secretKey, digest, undefined, undefined, SHRINCS_KECCAK);
console.log(
  JSON.stringify(
    {
      source: "sdk/src/shrincs.ts, variant ETHSHRINCS (SHRINCS draft BIP v0.2.0 with Keccak-256), key: unbalanced tree of depth 32, seed sha256('pqh ethshrincs a') || sha256('pqh ethshrincs b')[0:16]",
      verifierPk: bytesToHex(publicKey),
      vectors,
      stateless: { hash: bytesToHex(slHash), sig: bytesToHex(sl) },
      relay: { digest: relay.digest, verifierSig: bytesToHex(r0), verifierSigStateless: bytesToHex(rsl) },
    },
    null,
    1,
  ),
);
