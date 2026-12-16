// contracts/test/vectors/hss_vectors.json: RFC 8554 / RFC 9858 / NIST ACVP records (vectors/hss/verify.txt), the
// keycard-hss known answers (vectors/hss/card_kat.txt) and signatures of 32-byte hashes by the soft signer
// (= the Keycard in test mode with the KAT seed). Run: npx tsx scripts/gen-hss-vectors.ts
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { HssKey, bytesToHex, hexToBytes } from "../src/index.js";

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));
const records = (name: string) =>
  readFileSync(here(`../vectors/hss/${name}`), "utf8")
    .split(/\n\s*\n/)
    .map((b) => Object.fromEntries(b.split("\n").filter((l) => l.trim() && !l.startsWith("#")).map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()])))
    .filter((r) => Object.keys(r).length > 0) as Record<string, string>[];

const rfc = records("verify.txt").map((r) => ({
  name: r.name,
  hss: r.kind === "hss",
  valid: r.valid === "true",
  pk: `0x${r.public_key}`,
  msg: `0x${r.message}`,
  sig: `0x${r.signature}`,
}));
const katRecs = records("card_kat.txt");
const seed = hexToBytes(katRecs[0].seed);
const kat = katRecs.slice(1).map((r) => ({ q: Number(r.q), msg: `0x${r.message}`, sig: `0x${r.signature}` }));
const key = new HssKey(seed);
const hashes = [0, 1, 2, 31, 32, 100, 1023].map((q) => {
  const h = keccak_256(new TextEncoder().encode(`pq-hegota hss ${q}`));
  return { q, hash: bytesToHex(h), sig: bytesToHex(key.sign(q, h)) };
});
// signature 7 over the relay digest of contracts/test/vectors/relay_vectors.json (executeRelayed test)
const relayVec = JSON.parse(readFileSync(here("../../contracts/test/vectors/relay_vectors.json"), "utf8"));
const relay = { digest: relayVec.digest, sig: bytesToHex(key.sign(7, hexToBytes(relayVec.digest))) };
const out = { pk: bytesToHex(key.publicKey()), rfc, kat, hashes, relay };
writeFileSync(here("../../contracts/test/vectors/hss_vectors.json"), `${JSON.stringify(out, null, 1)}\n`);
console.log(`rfc ${rfc.length}, kat ${kat.length}, hashes ${hashes.length}`);
