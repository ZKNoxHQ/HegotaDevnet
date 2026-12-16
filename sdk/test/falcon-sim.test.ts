// Live test against the ZKNOX-HW-FALCON handlers built on host (tools/falcon-sim/build.sh);
// skipped unless FALCON_SIM_DIR points at a directory holding apdu_server and seed_1024.bin.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { describe, expect, it } from "vitest";
import { falcon1024 } from "@noble/post-quantum/falcon.js";
import { ledgerFalconSigner, falconEncodeNistPk, falconDecodeLedgerPk, toVerifierSig } from "../src/index.js";

const dir = process.env.FALCON_SIM_DIR;

describe.skipIf(!dir)("ZKNOX-HW-FALCON host simulation (live)", () => {
  it("getPublicKey + 3 signHash; signatures verify with noble", async () => {
    const proc = spawn(`${dir}/apdu_server`, [], { cwd: dir, stdio: ["pipe", "pipe", "inherit"] });
    const waiters: ((l: string) => void)[] = [];
    createInterface({ input: proc.stdout! }).on("line", (l) => waiters.shift()?.(l));
    const transport = {
      async send(cla: number, ins: number, p1: number, p2: number, data: Uint8Array = new Uint8Array(0)) {
        const hex = Buffer.from([cla, ins, p1, p2, data.length, ...data]).toString("hex");
        const p = new Promise<string>((r) => waiters.push(r));
        proc.stdin!.write(hex + "\n");
        const line = await p;
        if (!line.endsWith("9000")) throw Object.assign(new Error("sw " + line.slice(-4)), { statusCode: parseInt(line.slice(-4), 16) });
        return new Uint8Array(Buffer.from(line, "hex"));
      },
    };
    try {
      const s = ledgerFalconSigner(transport);
      const pk = falconEncodeNistPk(falconDecodeLedgerPk(await s.getPublicKey()));
      for (let i = 0; i < 3; i++) {
        const hash = new Uint8Array(32).fill(i + 1);
        const sig = await s.signHash(hash);
        expect(falcon1024.verify(sig, hash, pk)).toBe(true);
        expect(toVerifierSig("falcon1024", sig).length).toBe(2088);
      }
    } finally {
      proc.stdin!.end();
    }
  });
});
