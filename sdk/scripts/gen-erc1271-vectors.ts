// contracts/test/vectors/erc1271_vectors.json: ERC-1271 signatures over PQAccount.messageDigest(hash) (audit
// 2026-12-16: isValidSignature checks a digest bound to the account and the chain, never the raw hash), for the
// 7702 test account of contracts/test (vm.addr(0xA11CE)) on chain 31337, with the keys of relay_vectors.json,
// hss_vectors.json, shrincs_vectors.json and ethshrincs_vectors.json. The digest is computed here with @noble/hashes, independently of the
// contract. Run: npx tsx scripts/gen-erc1271-vectors.ts
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { HssKey, bytesToHex, ethshrincsSigner, hexToBytes, nobleSigner, shrincsSigner, toVerifierPk, toVerifierSig } from "../src/index.js";

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));
const vec = (n: string) => JSON.parse(readFileSync(here(`../../contracts/test/vectors/${n}`), "utf8"));
const relay = vec("relay_vectors.json");
const k = (s: string) => keccak_256(new TextEncoder().encode(s));
const cat = (...a: Uint8Array[]) => {
  const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of a) (o.set(x, i), (i += x.length));
  return o;
};
const word = (n: bigint) => hexToBytes(`0x${n.toString(16).padStart(64, "0")}`);
const addrWord = (a: string) => cat(new Uint8Array(12), hexToBytes(a));
const sha = (s: string) => new Uint8Array(createHash("sha256").update(s).digest());

const chainId = BigInt(relay.chainId);
const account: string = relay.account;
const hash = k("pq-hegota erc1271 message");
const domain = keccak_256(cat(k("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"), k("PQAccount"), k("1"), word(chainId), addrWord(account)));
const struct = keccak_256(cat(k("PQAccountMessage(bytes32 hash)"), hash));
const md = keccak_256(cat(new Uint8Array([0x19, 0x01]), domain, struct));

const ml = nobleSigner("mldsa65", sha("pqh relay mldsa65").slice(0, 32), { deterministic: true });
const fseed = new Uint8Array(48);
fseed.set(sha("pqh relay falcon1024"));
const fa = nobleSigner("falcon1024", fseed, { deterministic: true });
const mlPk = toVerifierPk("mldsa65", await ml.getPublicKey());
const faPk = toVerifierPk("falcon1024", await fa.getPublicKey());
if (bytesToHex(mlPk) !== relay.mldsa65.verifierPk) throw new Error("ML-DSA-65 key differs from relay_vectors.json");
if (bytesToHex(faPk) !== relay.falcon1024.verifierPk) throw new Error("Falcon-1024 key differs from relay_vectors.json");

const hssVec = vec("hss_vectors.json");
const kat = readFileSync(here("../vectors/hss/card_kat.txt"), "utf8").match(/seed\s*=\s*([0-9a-fA-F]+)/)![1];
const hss = new HssKey(hexToBytes(`0x${kat}`));
if (bytesToHex(hss.publicKey()) !== hssVec.pk) throw new Error("HSS key differs from hss_vectors.json");

const shrVec = vec("shrincs_vectors.json");
const sseed = cat(sha("pqh shrincs a"), sha("pqh shrincs b").slice(0, 16));
const shr = shrincsSigner(sseed, { stateless: true });
if (bytesToHex(await shr.getPublicKey()) !== shrVec.verifierPk) throw new Error("SHRINCS key differs from shrincs_vectors.json");

const eshVec = vec("ethshrincs_vectors.json");
const eseed = cat(sha("pqh ethshrincs a"), sha("pqh ethshrincs b").slice(0, 16));
const esh = ethshrincsSigner(eseed, { stateless: true });
if (bytesToHex(await esh.getPublicKey()) !== eshVec.verifierPk) throw new Error("ETHSHRINCS key differs from ethshrincs_vectors.json");

const out = {
  chainId: chainId.toString(),
  account,
  hash: bytesToHex(hash),
  messageDigest: bytesToHex(md),
  mldsa65: { verifierPk: bytesToHex(mlPk), verifierSig: bytesToHex(toVerifierSig("mldsa65", await ml.signHash(md))) },
  falcon1024: { verifierPk: bytesToHex(faPk), verifierSig: bytesToHex(toVerifierSig("falcon1024", await fa.signHash(md))) },
  hss: { verifierPk: hssVec.pk, verifierSig: bytesToHex(hss.sign(8, md)) },
  shrincs: { verifierPk: shrVec.verifierPk, verifierSig: bytesToHex(await shr.signHash(md)) },
  ethshrincs: { verifierPk: eshVec.verifierPk, verifierSig: bytesToHex(await esh.signHash(md)) },
};
writeFileSync(here("../../contracts/test/vectors/erc1271_vectors.json"), `${JSON.stringify(out, null, 1)}\n`);
console.log(`messageDigest ${out.messageDigest} for ${account} on chain ${chainId}`);
