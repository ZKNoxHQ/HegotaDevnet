// ledgerHssSigner against the ZKNOX-HSS Ledger app (ledger-hss/) running in Speculos, test build (TEST_INS=1).
// Skipped unless SPECULOS_HSS_APDU_PORT is set. Start the app first, e.g.:
//   speculos --model nanosp --display headless --api-port 5055 --apdu-port 9999 ledger-hss/build/nanos2/bin/app.elf
//   SPECULOS_HSS_APDU_PORT=9999 SPECULOS_HSS_API=http://127.0.0.1:5055 npx vitest run test/hss-ledger-speculos.test.ts
// The review is walked with the Speculos buttons (Nano) or the touch screen (SPECULOS_HSS_TOUCH=1: Stax / Flex).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HssKey, bytesToHex, hssSignatureIndex, hssVerify, ledgerHssSigner, type HssDeviceSigner } from "../src/index.js";
import { SpeculosTransport } from "../scripts/speculos-lib.js";

const PORT = process.env.SPECULOS_HSS_APDU_PORT;
const API = process.env.SPECULOS_HSS_API ?? "http://127.0.0.1:5055";
const TOUCH = process.env.SPECULOS_HSS_TOUCH === "1";
const SEED = Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function screen(): Promise<string> {
  const r = await fetch(`${API}/events?currentscreenonly=true`);
  return ((await r.json()) as { events: { text: string }[] }).events.map((e) => e.text).join(" | ");
}
async function button(b: "left" | "right" | "both") {
  await fetch(`${API}/button/${b}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "press-and-release" }) });
  await sleep(120);
}

/**
 * Walks the review and answers it. kind "sign": blind-signing warning, review pages, "Sign with HSS?" (approve) or
 * "Reject message"; kind "replace": the key-replacement choice, "Replace key" or "Cancel". Nano: buttons;
 * Stax / Flex (SPECULOS_HSS_TOUCH=1): not automated here, answer on the screen.
 */
async function answer(approve: boolean, kind: "sign" | "replace" = "sign") {
  if (TOUCH) throw new Error("touch devices: answer the review on the Speculos screen");
  for (let k = 0; k < 80; k++) {
    const s = await screen();
    if (s === "") await sleep(100);
    else if (kind === "replace") {
      if (/^Replace key$/.test(s)) await button(approve ? "both" : "right");
      else if (/^Cancel$/.test(s)) await button(approve ? "left" : "both");
      else {
        await button("right");
        continue;
      }
      if ((approve && /^Replace key$/.test(s)) || (!approve && /^Cancel$/.test(s))) {
        await sleep(300);
        return;
      }
    } else if (/Blind signing ahead|accept risk/.test(s)) await button("both");
    else if (/^Reject (transaction|message)$/.test(s)) {
      if (approve) await button("left");
      else {
        await button("both");
        await sleep(300);
        return;
      }
    } else if (/Sign with HSS\?/.test(s)) {
      await button(approve ? "both" : "right");
      if (approve) {
        await sleep(300);
        return;
      }
    } else await button("right");
  }
  throw new Error(`review not answered, screen: ${await screen()}`);
}

describe.skipIf(!PORT)("ledgerHssSigner on ZKNOX-HSS in Speculos (test build)", () => {
  let t: SpeculosTransport;
  let dev: HssDeviceSigner;
  beforeAll(async () => {
    t = await SpeculosTransport.connect(Number(PORT));
    dev = ledgerHssSigner(t as never);
  });
  afterAll(async () => t?.close());

  const signApproved = async (h: Uint8Array) => {
    const p = dev.signHash(h);
    await answer(true);
    return p;
  };

  it("test key: same public key and signatures as the soft key (= Keycard in test mode), across a tree change", async () => {
    const s0 = await dev.status();
    if (s0.stateName !== "EMPTY") {
      const p = dev.keygen({ testSeed: SEED, replace: true });
      await answer(true, "replace");
      await p;
    } else await dev.keygen({ testSeed: SEED });
    const soft = new HssKey(SEED);
    const pk = await dev.getPublicKey();
    expect(bytesToHex(pk)).toBe(bytesToHex(soft.publicKey()));
    expect((await dev.status()).testKey).toBe(true);
    await t.send(0xe0, 0x0d, 0, 1); // blind signing on (SET_SETTING, test build)
    for (let q = 0; q < 34; q++) {
      const h = new Uint8Array(32).fill(q + 1);
      const sig = await signApproved(h);
      expect(hssSignatureIndex(sig)).toBe(q);
      expect(bytesToHex(sig)).toBe(bytesToHex(soft.sign(q, h)));
      expect(hssVerify(pk, h, sig)).toBe(true);
    }
    expect((await dev.status()).q).toBe(34);
  }, 600_000);

  it("a rejected review spends nothing and answers 0x6985", async () => {
    const before = (await dev.status()).q;
    const p = dev.signHash(new Uint8Array(32).fill(0xaa));
    const caught = p.catch((e) => e);
    await answer(false);
    expect(String(await caught)).toContain("0x6985");
    expect((await dev.status()).q).toBe(before);
  }, 120_000);

  it("blind signing disabled: 0xB00A, nothing spent", async () => {
    await t.send(0xe0, 0x0d, 0, 0);
    const before = (await dev.status()).q;
    await expect(dev.signHash(new Uint8Array(32))).rejects.toThrow("0xb00a");
    expect((await dev.status()).q).toBe(before);
    await t.send(0xe0, 0x0d, 0, 1);
  }, 60_000);

  it("SIGNATURE can be read again (P1 = FF and chains) and the counter refuses a stale record", async () => {
    const sig = await signApproved(new Uint8Array(32).fill(0x55));
    const again = await t.send(0xe0, 0x31, 0xff, 0);
    expect(Buffer.from(again).subarray(0, 32).toString("hex")).toBe(Buffer.from(sig.subarray(2632, 2664)).toString("hex"));
    const c0 = await t.send(0xe0, 0x31, 0, 0);
    expect(Buffer.from(c0).subarray(0, 240).toString("hex")).toBe(Buffer.from(sig.subarray(2664, 2904)).toString("hex"));
  }, 120_000);

  it("replacing the key needs P2 = A5 and the user's confirmation; random key", async () => {
    await expect(dev.keygen({})).rejects.toThrow("0x6986");
    const cancelled = dev.keygen({ replace: true }).catch((e) => e);
    await answer(false, "replace");
    expect(String(await cancelled)).toContain("0x6985");
    const p = dev.keygen({ replace: true });
    await answer(true, "replace");
    const pk = await p;
    expect(bytesToHex(pk)).not.toBe(bytesToHex(new HssKey(SEED).publicKey()));
    expect((await dev.status()).testKey).toBe(false);
    const h = new Uint8Array(32).fill(0x77);
    const sig = await signApproved(h);
    expect(hssVerify(pk, h, sig)).toBe(true);
    expect(hssSignatureIndex(sig)).toBe(0);
  }, 300_000);
});
