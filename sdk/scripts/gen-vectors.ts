// Writes vectors/cross_vectors.json: for each scheme, keys from noble (deterministic seeds and
// deterministic signatures, so the file is reproducible) and from the Ledger traces of
// test/fixtures (ecml-signer under Speculos, ZKNOX-HW-FALCON on the host shim), with
// hash, rawSig, verifierPk, verifierSig and pkHash as the on-chain verifiers take them (SPEC §1).
// Usage: tsx scripts/gen-vectors.ts
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { shake256, keccak_256 } from "@noble/hashes/sha3.js";
import { nobleSigner, toVerifierPk, toVerifierSig, pkHash, bytesToHex, hexToBytes, NOBLE_SEED_BYTES } from "../src/index.js";
import type { Scheme } from "../src/index.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const enc = (s: string) => new TextEncoder().encode(s);
const HASHES = [
  hexToBytes("0x0000000000000000000000000000000000000000000000000000000000000001"),
  keccak_256(enc("pq-hegota cross vector")),
  hexToBytes("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
];

async function nobleEntries(scheme: Scheme) {
  const out = [];
  for (let k = 0; k < 2; k++) {
    const seed = shake256(enc(`pq-hegota sdk ${scheme} key ${k}`), { dkLen: NOBLE_SEED_BYTES[scheme] });
    const s = nobleSigner(scheme, seed, { deterministic: true });
    const rawPk = await s.getPublicKey();
    const verifierPk = toVerifierPk(scheme, rawPk);
    const sigs = [];
    for (const hash of k === 0 ? HASHES : HASHES.slice(0, 1)) {
      const rawSig = await s.signHash(hash);
      sigs.push({ hash: bytesToHex(hash), rawSig: bytesToHex(rawSig), verifierSig: bytesToHex(toVerifierSig(scheme, rawSig)) });
    }
    out.push({ signer: "noble", seed: bytesToHex(seed), rawPk: bytesToHex(rawPk), verifierPk: bytesToHex(verifierPk), pkHash: pkHash(verifierPk), signatures: sigs });
  }
  return out;
}

function traceEntry(scheme: Scheme, file: string, signer: string) {
  const t = JSON.parse(readFileSync(`${root}test/fixtures/${file}`, "utf8"));
  const rawPk = hexToBytes(t.pk);
  const verifierPk = toVerifierPk(scheme, rawPk);
  return {
    signer,
    source: t.source,
    rawPk: t.pk,
    verifierPk: bytesToHex(verifierPk),
    pkHash: pkHash(verifierPk),
    signatures: t.signatures.map((x: { hash: string; sig: string }) => ({
      hash: x.hash,
      rawSig: x.sig,
      verifierSig: bytesToHex(toVerifierSig(scheme, hexToBytes(x.sig))),
    })),
  };
}

const doc = {
  description:
    "Cross vectors for the on-chain verifiers (SPEC §1). verify(verifierPk, hash, verifierSig) must succeed; pkHash = keccak256(verifierPk). " +
    "mldsa65: ZKNOX_dilithium65.verify(bytes pk, bytes32 hash, bytes sig). falcon1024: ZKNOX_falcon1024.verify(abi.encodePacked(hash), verifierSig[0:40], " +
    "uint256[64] of verifierSig[40:], uint256[64] of verifierPk).",
  generator: "@pqh/sdk scripts/gen-vectors.ts (noble deterministic signatures; Ledger entries from test/fixtures traces)",
  sizes: { mldsa65: { verifierPk: 38112, verifierSig: 3309 }, falcon1024: { verifierPk: 2048, verifierSig: 2088 } },
  mldsa65: [...(await nobleEntries("mldsa65")), traceEntry("mldsa65", "ecml_speculos_trace.json", "ledger-ecml-speculos")],
  falcon1024: [...(await nobleEntries("falcon1024")), traceEntry("falcon1024", "falcon_sim_trace.json", "ledger-falcon-hostsim")],
};
writeFileSync(`${root}vectors/cross_vectors.json`, JSON.stringify(doc, null, 1) + "\n");
console.log("wrote vectors/cross_vectors.json");
