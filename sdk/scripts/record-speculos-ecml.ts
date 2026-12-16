// Records a real APDU trace of ledgerEcmlSigner against the ecml-signer release ELF under Speculos.
// Prerequisites (not run by the tests): speculos running with --apdu-port 9999 --api-port 5055 and
// blind signing enabled in the app settings. Usage: tsx scripts/record-speculos-ecml.ts <out.json>
import { writeFileSync } from "node:fs";
import { ledgerEcmlSigner, bytesToHex, toVerifierPk, toVerifierSig, pkHash } from "../src/index.js";
import { SpeculosTransport, approve } from "./speculos-lib.js";

const APDU_PORT = Number(process.env.SPECULOS_APDU_PORT ?? 9999);
const out = process.argv[2] ?? "ecml_speculos_trace.json";
const t = await SpeculosTransport.connect(APDU_PORT);
const signer = ledgerEcmlSigner(t as any);
const pk = await signer.getPublicKey();
const hashes = [
  "0x0000000000000000000000000000000000000000000000000000000000000001",
  "0x538cd4bfeaa871e48236f5c6856d5e4f9e4f62070d9205d223a74e9e419aa256",
];
const sigs: string[] = [];
for (const h of hashes) {
  let finished = false;
  const p = signer.signHash(Buffer.from(h.slice(2), "hex")).finally(() => (finished = true));
  await new Promise((r) => setTimeout(r, 500));
  await approve(() => finished);
  sigs.push(bytesToHex(await p));
}
const vpk = toVerifierPk("mldsa65", pk);
writeFileSync(
  out,
  JSON.stringify(
    {
      source: "ecml-signer build/nanos2/bin/app.elf (v2.4.0) under speculos (nanosp, default seed), path m/44'/60'/0'/0/0, P2=0x01",
      pk: bytesToHex(pk),
      pkHash: pkHash(vpk),
      signatures: hashes.map((h, i) => ({ hash: h, sig: sigs[i], verifierSig: bytesToHex(toVerifierSig("mldsa65", Buffer.from(sigs[i].slice(2), "hex"))) === sigs[i] })),
      exchanges: t.log,
    },
    null,
    1,
  ),
);
console.log("recorded", t.log.length, "exchanges ->", out);
await t.close();
