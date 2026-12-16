// Records a real APDU trace of ledgerFalconSigner against the ZKNOX-HW-FALCON handlers, unmodified,
// compiled on host with the app's tools/sim BOLOS shim (deterministic TRNG, seed of the "yellow x 12"
// mnemonic from tools/sim/derive_seed.py) behind a stdin/stdout APDU loop (see sdk/README.md).
// App >= 2.4.0: the server is started with Blind signing on and its simulated user approving every
// review (FALCON_SIM_BLIND=1, FALCON_SIM_UI=approve); the signer's APDUs are unchanged.
// Usage: tsx scripts/record-falcon-sim.ts <apdu_server binary> <out.json>   (cwd must hold seed_1024.bin)
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { writeFileSync } from "node:fs";
import Transport from "@ledgerhq/hw-transport";
import { ledgerFalconSigner, bytesToHex, toVerifierPk, toVerifierSig, pkHash } from "../src/index.js";

const [bin, out = "falcon_sim_trace.json"] = process.argv.slice(2);
const proc = spawn(bin, [], {
  stdio: ["pipe", "pipe", "inherit"],
  env: { ...process.env, FALCON_SIM_BLIND: "1", FALCON_SIM_UI: "approve" },
});
const rl = createInterface({ input: proc.stdout! });
const waiters: ((l: string) => void)[] = [];
rl.on("line", (l) => waiters.shift()?.(l));

class SimTransport extends (Transport as any) {
  log: { apdu: string; response: string }[] = [];
  async exchange(apdu: Buffer): Promise<Buffer> {
    const p = new Promise<string>((r) => waiters.push(r));
    proc.stdin!.write(apdu.toString("hex") + "\n");
    const line = await p;
    this.log.push({ apdu: apdu.toString("hex"), response: line });
    return Buffer.from(line, "hex");
  }
}

const t = new SimTransport();
const signer = ledgerFalconSigner(t as any);
const pk = await signer.getPublicKey();
const hashes = [
  "0x0000000000000000000000000000000000000000000000000000000000000001",
  "0x538cd4bfeaa871e48236f5c6856d5e4f9e4f62070d9205d223a74e9e419aa256",
];
const sigs: Uint8Array[] = [];
for (const h of hashes) sigs.push(await signer.signHash(Buffer.from(h.slice(2), "hex")));
const vpk = toVerifierPk("falcon1024", pk);
writeFileSync(
  out,
  JSON.stringify(
    {
      source:
        "ZKNOX-HW-FALCON 2.4.0 src/ (lowram, SCA=1) on host via tools/sim shim, mnemonic yellow x 12, P2=10, " +
        "blind signing on, every SIGN_ALL review approved by the simulated user",
      pk: bytesToHex(pk),
      verifierPk: bytesToHex(vpk),
      pkHash: pkHash(vpk),
      signatures: hashes.map((h, i) => ({ hash: h, sig: bytesToHex(sigs[i]), verifierSig: bytesToHex(toVerifierSig("falcon1024", sigs[i])) })),
      exchanges: t.log,
    },
    null,
    1,
  ),
);
console.log("recorded", t.log.length, "exchanges ->", out);
proc.stdin!.end();
