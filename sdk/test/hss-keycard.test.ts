// keycardHssSigner against the real keycard-hss applet on jCardSim (tools/keycard-jcardsim, needs a JDK).
// Skipped when the bridge is not built: run tools/keycard-jcardsim/build.sh first.
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HssKey, bytesToHex, hexToBytes, hssSignatureIndex, hssVerify, keycardHssSigner } from "../src/index.js";
import { SpeculosTransport } from "../scripts/speculos-lib.js";

const dir = fileURLToPath(new URL("../tools/keycard-jcardsim/", import.meta.url));
const jar = `${dir}jcardsim-3.0.5.11.jar`;
const built = existsSync(`${dir}build/ApduServer.class`) && existsSync(jar);
const PORT = 19998;
const SEED = hexToBytes("0x404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");

describe.skipIf(!built)("keycardHssSigner on the keycard-hss applet (jCardSim, test instance)", () => {
  let proc: ChildProcess;
  let t: SpeculosTransport;
  beforeAll(async () => {
    proc = spawn("java", ["-cp", `${jar}:${dir}build`, "ApduServer", String(PORT)], { stdio: ["ignore", "pipe", "inherit"] });
    await new Promise<void>((res) => proc.stdout!.once("data", () => res()));
    t = await SpeculosTransport.connect(PORT);
  });
  afterAll(async () => {
    await t?.close();
    proc?.kill();
  });

  it("test key: public key and signatures byte for byte equal to the soft key, across a bottom-tree change", async () => {
    const steps: number[] = [];
    const card = keycardHssSigner(t as never, { onStep: (d) => steps.push(d) });
    expect((await card.status()).stateName).toBe("EMPTY");
    await expect(card.getPublicKey()).rejects.toThrow("no key");
    const pk = await card.keygen({ testSeed: SEED });
    expect(steps.length).toBe(128);
    const soft = new HssKey(SEED);
    expect(bytesToHex(pk)).toBe(bytesToHex(soft.publicKey()));
    for (let q = 0; q < 34; q++) {
      const h = new Uint8Array(32).fill(q);
      const sig = await card.signHash(h);
      expect(hssSignatureIndex(sig)).toBe(q);
      if (q === 0 || q === 31 || q === 32 || q === 33) expect(bytesToHex(sig)).toBe(bytesToHex(soft.sign(q, h)));
      expect(hssVerify(pk, h, sig)).toBe(true);
    }
    expect(steps.length).toBe(128 + 64); // the next bottom tree was built before signature 32
    const s = await card.status();
    expect(s.q).toBe(34);
    expect(s.testKey).toBe(true);
    expect(await card.remaining()).toBe(990);
  });

  it("a key is not replaced without P2 = A5", async () => {
    const card = keycardHssSigner(t as never);
    await expect(card.keygen({ testSeed: SEED })).rejects.toThrow("0x6985");
  });

  it("random key (replace)", async () => {
    const card = keycardHssSigner(t as never);
    const pk = await card.keygen({ replace: true });
    expect((await card.status()).testKey).toBe(false);
    const h = new Uint8Array(32).fill(0xee);
    const sig = await card.signHash(h);
    expect(hssVerify(pk, h, sig)).toBe(true);
    expect(bytesToHex(pk)).not.toBe(bytesToHex(new HssKey(SEED).publicKey()));
  });
});
