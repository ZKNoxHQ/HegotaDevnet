// Live test against the ZKNOX-HW-FALCON handlers built on host (tools/falcon-sim/build.sh);
// skipped unless FALCON_SIM_DIR points at a directory holding apdu_server and seed_1024.bin.
// App >= 2.4.0: the server runs with FALCON_SIM_UI=ask, so every SIGN_ALL review is answered by this
// test acting as the user (approve or reject), with Blind signing turned on by SET_SETTING first.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { describe, expect, it } from "vitest";
import { falcon1024 } from "@noble/post-quantum/falcon.js";
import {
  ledgerFalconSigner,
  falconEncodeNistPk,
  falconDecodeLedgerPk,
  toVerifierSig,
  bytesToHex,
  LedgerUserRejectedError,
  LedgerBlindSigningDisabledError,
} from "../src/index.js";

const dir = process.env.FALCON_SIM_DIR;

function server(user: () => "approve" | "reject") {
  const proc = spawn(`${dir}/apdu_server`, [], {
    cwd: dir,
    stdio: ["pipe", "pipe", "inherit"],
    env: { ...process.env, FALCON_SIM_UI: "ask", FALCON_SIM_BLIND: "0" },
  });
  const waiters: ((l: string) => void)[] = [];
  const reviews: string[] = [];
  createInterface({ input: proc.stdout! }).on("line", (l) => {
    if (l.startsWith("REVIEW ")) {
      reviews.push(l); // what the device shows: logn, hash, seed origin
      proc.stdin!.write(user() + "\n");
      return;
    }
    waiters.shift()?.(l);
  });
  const raw = (hex: string) => {
    const p = new Promise<string>((r) => waiters.push(r));
    proc.stdin!.write(hex + "\n");
    return p;
  };
  const transport = {
    async send(cla: number, ins: number, p1: number, p2: number, data: Uint8Array = new Uint8Array(0)) {
      const line = await raw(Buffer.from([cla, ins, p1, p2, data.length, ...data]).toString("hex"));
      if (!line.endsWith("9000")) throw Object.assign(new Error("sw " + line.slice(-4)), { statusCode: parseInt(line.slice(-4), 16) });
      return new Uint8Array(Buffer.from(line, "hex"));
    },
  };
  return { proc, raw, transport, reviews };
}

describe.skipIf(!dir)("ZKNOX-HW-FALCON host simulation (live)", () => {
  it("blind signing off -> 0xB00A; on -> review, approve (verifies) and reject (0x6985)", async () => {
    let answer: "approve" | "reject" = "approve";
    const { proc, raw, transport, reviews } = server(() => answer);
    try {
      const s = ledgerFalconSigner(transport);
      const pk = falconEncodeNistPk(falconDecodeLedgerPk(await s.getPublicKey()));
      const hash = new Uint8Array(32).fill(7);
      await expect(s.signHash(hash)).rejects.toBeInstanceOf(LedgerBlindSigningDisabledError);
      expect(reviews).toEqual([]);
      expect(await raw("e00d000100")).toBe("9000"); // SET_SETTING blind signing ON (test-only INS)
      for (let i = 0; i < 3; i++) {
        const h = new Uint8Array(32).fill(i + 1);
        const sig = await s.signHash(h);
        expect(falcon1024.verify(sig, h, pk)).toBe(true);
        expect(toVerifierSig("falcon1024", sig).length).toBe(2088);
        expect(reviews.at(-1)).toBe(`REVIEW 10 ${bytesToHex(h).slice(2)} rng`);
      }
      answer = "reject";
      const err = await s.signHash(hash).catch((e) => e);
      expect(err).toBeInstanceOf(LedgerUserRejectedError);
      expect(err.statusCode).toBe(0x6985);
      expect(reviews.length).toBe(4);
      answer = "approve";
      expect(falcon1024.verify(await s.signHash(hash), hash, pk)).toBe(true);
    } finally {
      proc.stdin!.end();
    }
  });
});
