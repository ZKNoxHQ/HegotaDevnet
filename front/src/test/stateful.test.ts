import { describe, expect, it } from "vitest";
import { DEFAULT_CONFIG, type AppConfig } from "../config";
import { describeSigner, sendFrameTx } from "../lib/flows";
import { advanceCounter, createKey, hssStore, memoryBackend, shrincsStore } from "../lib/keystore";
import { createMockChain, MOCK_CHAIN_ID } from "../lib/mock/chain";
import { mockFrametx } from "../lib/mock/frametx";
import { mockSdk } from "../lib/mock/sdk";
import { shrincsSfSigBytes } from "../lib/sizes";
import type { Backend, Step } from "../lib/types";

const backend: Backend = { mock: true, sdk: mockSdk, frametx: mockFrametx };
const to = "0x00000000000000000000000000000000000000c3" as const;
const cfg: AppConfig = {
  ...DEFAULT_CONFIG,
  pqAccountImpl: "0x00000000000000000000000000000000000000a0",
  verifiers: {
    ...DEFAULT_CONFIG.verifiers,
    shrincs: { relayVerifier: "0x00000000000000000000000000000000000000c1", proofVerifier: "0x00000000000000000000000000000000000000c2" },
    ethshrincs: { relayVerifier: "0x00000000000000000000000000000000000000f1", proofVerifier: "0x00000000000000000000000000000000000000f2" },
    hss: { relayVerifier: "0x00000000000000000000000000000000000000d1", proofVerifier: "" },
  },
};

describe("browser keystore (stateful keys)", () => {
  it("counter only moves forward, duplicate seeds refused", async () => {
    const b = memoryBackend();
    const k = await createKey(b, { scheme: "hss", seed: new Uint8Array(32).fill(1), next: 5 });
    await expect(createKey(b, { scheme: "hss", seed: new Uint8Array(32).fill(1), next: 0 })).rejects.toThrow(/already in the keystore/);
    const s = hssStore(b, k.id);
    expect(await s.read()).toBe(5);
    await s.write(6);
    expect(await s.read()).toBe(6);
    await expect(advanceCounter(b, k.id, 6)).rejects.toThrow(/would not move forward/);
    await expect(advanceCounter(b, k.id, 3)).rejects.toThrow(/would not move forward/);
  });

  it("SHRINCS key without counter: stateless only", async () => {
    const b = memoryBackend();
    const k = await createKey(b, { scheme: "shrincs", seed: new Uint8Array(48).fill(2), next: null });
    expect(await shrincsStore(b, k.id).load()).toBeUndefined();
  });

  it("soft HSS signer writes the counter before signing", async () => {
    const b = memoryBackend();
    const k = await createKey(b, { scheme: "hss", seed: new Uint8Array(32).fill(3), next: 0 });
    const signer = mockSdk.softHssSigner!(new Uint8Array(32).fill(3), hssStore(b, k.id));
    await signer.signHash(new Uint8Array(32));
    await signer.signHash(new Uint8Array(32).fill(9));
    expect((await b.get(k.id))!.next).toBe(2);
  });
});

describe("SHRINCS / HSS flows (mock)", () => {
  it("SHRINCS: direct 8141 frame tx with a stateful signature", async () => {
    const b = memoryBackend();
    const seed = new Uint8Array(48).fill(4);
    const k = await createKey(b, { scheme: "shrincs", seed, next: 0 });
    const signer = mockSdk.shrincsSigner!(seed, { state: shrincsStore(b, k.id) });
    const info = await describeSigner(backend, signer, { nextSigLength: async () => shrincsSfSigBytes(1) });
    expect(info.rawPk.length).toBe(48);
    const steps: Step[] = [];
    const r = await sendFrameTx({
      backend, chain: createMockChain(), cfg, chainId: MOCK_CHAIN_ID, info,
      account: { address: to, route: "8141" }, calls: [{ to, value: 0n, data: "0x" }], onStep: (s) => steps.push(s),
    });
    expect(r.frameReceipts?.length).toBeGreaterThan(0);
    expect((await b.get(k.id))!.next).toBe(1);
  });

  it("ETHSHRINCS: direct 8141 frame tx with the ETHSHRINCS PROOF verifier", async () => {
    const b = memoryBackend();
    const seed = new Uint8Array(48).fill(6);
    const k = await createKey(b, { scheme: "ethshrincs", seed, next: 0 });
    const signer = mockSdk.ethshrincsSigner!(seed, { state: shrincsStore(b, k.id) });
    const info = await describeSigner(backend, signer, { nextSigLength: async () => shrincsSfSigBytes(1) });
    expect(info.scheme).toBe("ethshrincs");
    const steps: Step[] = [];
    await sendFrameTx({
      backend, chain: createMockChain(), cfg, chainId: MOCK_CHAIN_ID, info,
      account: { address: to, route: "8141" }, calls: [{ to, value: 0n, data: "0x" }], onStep: (s) => steps.push(s),
    });
    expect(steps.find((s) => s.label === "Frames")!.value).toContain(cfg.verifiers.ethshrincs.proofVerifier);
    expect((await b.get(k.id))!.next).toBe(1);
  });

  it("HSS: direct 8141 refused (relayed / sponsored only)", async () => {
    const signer = mockSdk.softHssSigner!(new Uint8Array(32).fill(5), { read: async () => 0, write: async () => {} });
    const info = await describeSigner(backend, signer);
    expect(info.rawPk.length).toBe(52);
    await expect(
      sendFrameTx({ backend, chain: createMockChain(), cfg, chainId: MOCK_CHAIN_ID, info, account: { address: to, route: "8141" }, calls: [{ to, value: 0n, data: "0x" }], onStep: () => {} }),
    ).rejects.toThrow();
  });
});

describe("keystore v17 migration", () => {
  it("a pre-v17 'ethshrincs' record is a SHRINCS (SHA-256) key; new ETHSHRINCS keys keep their scheme", async () => {
    const { memoryBackend, createKey } = await import("../lib/keystore");
    const b = memoryBackend();
    await b.put({ id: "old", scheme: "ethshrincs", seed: "00".repeat(48), next: 3, label: "old", created: 0 });
    expect((await b.get("old"))!.scheme).toBe("shrincs");
    const k = await createKey(b, { scheme: "ethshrincs", seed: new Uint8Array(48).fill(1), next: 0 });
    expect((await b.get(k.id))!.scheme).toBe("ethshrincs");
    expect((await b.list()).map((x) => x.scheme).sort()).toEqual(["ethshrincs", "shrincs"]);
  });
});
