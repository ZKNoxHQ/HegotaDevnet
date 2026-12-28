import { describe, expect, it } from "vitest";
import { DEFAULT_CONFIG, type AppConfig } from "../config";
import { ensureKeyData, relayPk, delegate7702, deployAccount8141, onboardAccount8141, describeSigner, disableEcdsa, sendFrameTx, sendRelayed, sendSponsoredFrameTx } from "../lib/flows";
import { createMockChain, MOCK_CHAIN_ID } from "../lib/mock/chain";
import { mockFrametx } from "../lib/mock/frametx";
import { mockSdk } from "../lib/mock/sdk";
import type { Backend, Step } from "../lib/types";

const backend: Backend = { mock: true, sdk: mockSdk, frametx: mockFrametx };
const cfg: AppConfig = {
  ...DEFAULT_CONFIG,
  pqAccountImpl: "0x00000000000000000000000000000000000000a0",
  verifiers: {
    mldsa65: { relayVerifier: "0x00000000000000000000000000000000000000a1", proofVerifier: "0x00000000000000000000000000000000000000a2" },
    falcon1024: { relayVerifier: "0x00000000000000000000000000000000000000b1", proofVerifier: "" },
    shrincs: { relayVerifier: "0x00000000000000000000000000000000000000c1", proofVerifier: "0x00000000000000000000000000000000000000c2" },
    ethshrincs: { relayVerifier: "0x00000000000000000000000000000000000000f1", proofVerifier: "0x00000000000000000000000000000000000000f2" },
    hss: { relayVerifier: "0x00000000000000000000000000000000000000d1", proofVerifier: "" },
    mldsa65p: { relayVerifier: "0x00000000000000000000000000000000000000e1", proofVerifier: "" },
  },
  mldsa65pLayout: "G3",
};
// Clés de test publiques (anvil #1, #2) : jamais de fonds réels.
const EOA_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as const;
const RELAYER_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" as const;
const to = "0x00000000000000000000000000000000000000c3" as const;

describe("parcours en mode mock", () => {
  it("signer ML-DSA-65 : tailles de la spec", async () => {
    const info = await describeSigner(backend, mockSdk.nobleSigner("mldsa65", new Uint8Array(32)));
    expect(info.rawPk.length).toBe(1952);
    expect(info.verifierPk.length).toBe(38_112);
    expect(info.pkHash).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("7702 + initialize, frame tx, relayer, puis désactivation ECDSA", async () => {
    const chain = createMockChain();
    const info = await describeSigner(backend, mockSdk.nobleSigner("mldsa65", new Uint8Array(32)));
    const steps: Step[] = [];
    const onStep = (s: Step) => steps.push(s);

    const account = await delegate7702({ chain, cfg, info, eoa: { kind: "local", privateKey: EOA_KEY }, onStep });
    expect((await chain.readAccountState(account.address)).pkHash).toBe(info.pkHash);
    expect(steps.find((s) => s.label === "On-chain delegation")?.kind).toBe("ok");

    steps.length = 0;
    const r = await sendFrameTx({ backend, chain, cfg, chainId: MOCK_CHAIN_ID, info, account, calls: [{ to, value: 1n, data: "0x" }], onStep });
    expect(r.frameReceipts).toHaveLength(3);
    const labels = steps.map((s) => s.label);
    for (const l of ["Hash to sign", "Signature", "Encoded tx (type 0x06)", "Computed hash", "Mempool", "Frame 0 (PROOF)", "Gas used"]) {
      expect(labels).toContain(l);
    }
    const computed = steps.find((s) => s.label === "Computed hash")!.value;
    expect(steps.find((s) => s.label === "Hash returned by the RPC")!.value).toBe(computed);

    await sendRelayed({ backend, chain, cfg, chainId: MOCK_CHAIN_ID, info, account, calls: [{ to, value: 0n, data: "0x" }], relayer: { kind: "local", privateKey: RELAYER_KEY }, onStep });
    expect(await chain.readRelayNonce(account.address)).toBe(1n);
    // the account's verifier is the wire front end: compact key in calldata, not the 38,112-byte one
    expect(steps.find((s) => s.label === "ML-DSA-65 key in calldata")!.value).toMatch(/wire key/);
    expect((await relayPk(chain, info, account.address, () => {})).length).toBe(info.wirePk!.length);
    // an account created before keeps a verifier that takes the expanded key
    const old = { ...chain, getCode: async () => "0x6080" as const };
    expect((await relayPk(old, info, account.address, () => {})).length).toBe(38_112);

    await disableEcdsa({ chain, cfg, account, onStep });
    expect((await chain.getCode(account.address)).startsWith("0xef0101")).toBe(true);
  });

  it("route 8141 refusée sans vérifieur PROOF (Falcon non configuré)", async () => {
    const chain = createMockChain();
    const info = await describeSigner(backend, mockSdk.nobleSigner("falcon1024", new Uint8Array(48)));
    const account = { address: to, route: "8141" as const };
    await expect(
      sendFrameTx({ backend, chain, cfg, chainId: MOCK_CHAIN_ID, info, account, calls: [{ to, value: 0n, data: "0x" }], onStep: () => {} }),
    ).rejects.toThrow(/PROOF verifier/);
  });

  it("8141 délégué : une tx d'activation pose 0xef0101||impl et initialise", async () => {
    const chain = createMockChain();
    const info = await describeSigner(backend, mockSdk.nobleSigner("mldsa65", new Uint8Array(32)));
    const steps: Step[] = [];
    const a = await onboardAccount8141({ backend, chain, cfg, chainId: MOCK_CHAIN_ID, info, funder: { kind: "local", privateKey: RELAYER_KEY }, onStep: (s) => steps.push(s) });
    expect(a.route).toBe("8141");
    expect((await chain.getCode(a.address)).toLowerCase()).toBe(`0xef0101${cfg.pqAccountImpl.slice(2)}`.toLowerCase());
    const st = await chain.readAccountState(a.address);
    expect(st.pkHash).toBe(info.pkHash);
    expect(steps.some((s) => s.kind === "error")).toBe(false);
    // the fresh EOA comes from a 12-word mnemonic, shown as a step
    const m = steps.find((s) => s.kind === "secret");
    expect(m?.value.split(" ")).toHaveLength(12);
  });

  it("déploiement 8141 : constructeur PQAccount avec pkHash", async () => {
    const chain = createMockChain();
    const info = await describeSigner(backend, mockSdk.nobleSigner("mldsa65", new Uint8Array(32)));
    const steps: Step[] = [];
    const a = await deployAccount8141({ chain, cfg, info, funder: { kind: "local", privateKey: RELAYER_KEY }, bytecode: "0x6080", onStep: (s) => steps.push(s) });
    expect(a.route).toBe("8141");
    const st = await chain.readAccountState(a.address);
    expect(st.pkHash).toBe(info.pkHash);
    expect(st.scheme).toBe(1);
  });

  it("8141 sponsored: PQ signature in executeRelayed, sponsor pays, prefix under MAX_VERIFY_GAS", async () => {
    const chain = createMockChain();
    const info = await describeSigner(backend, mockSdk.nobleSigner("mldsa65", new Uint8Array(32)));
    const account = await deployAccount8141({ chain, cfg, info, funder: { kind: "local", privateKey: RELAYER_KEY }, bytecode: "0x6080", onStep: () => {} });
    const steps: Step[] = [];
    const sponsor = { kind: "local" as const, privateKey: EOA_KEY };
    const r = await sendSponsoredFrameTx({ backend, chain, cfg, chainId: MOCK_CHAIN_ID, info, account, calls: [{ to, value: 5n, data: "0x" }], sponsor, onStep: (s) => steps.push(s) });
    expect(r.frameReceipts).toHaveLength(4);
    const labels = steps.map((s) => s.label);
    for (const l of ["Hash to sign", "Validation prefix gas", "Sponsor signature", "Frame 3 (SENDER executeRelayed)", "Payer check"]) expect(labels).toContain(l);
    expect(steps.find((s) => s.label === "Validation prefix gas")!.kind).toBe("ok");
    expect(steps.find((s) => s.label === "Payer check")!.kind).toBe("ok");
    expect(await chain.readRelayNonce(account.address)).toBe(1n);
    // the sponsor must be a local key, and not the account
    await expect(
      sendSponsoredFrameTx({ backend, chain, cfg, chainId: MOCK_CHAIN_ID, info, account, calls: [], sponsor: { kind: "injected", address: to, provider: {} as never }, onStep: () => {} }),
    ).rejects.toThrow(/local ECDSA key/);
  });

  it("ML-DSA-65p : clé compilée installée on-chain (une seule fois), verifierPk = adresse de la racine", async () => {
    const chain = createMockChain();
    await expect(describeSigner(backend, mockSdk.nobleSigner("mldsa65p", new Uint8Array(32)))).rejects.toThrow(/DeployMldsaMain/);
    const info = await describeSigner(backend, mockSdk.nobleSigner("mldsa65p", new Uint8Array(32)), {}, { slabRegistry: cfg.verifiers.mldsa65p.relayVerifier, mldsa65pLayout: "G3" });
    expect(info.verifierPk.length).toBe(20);
    expect(info.keyData?.contracts).toHaveLength(2);
    const steps: Step[] = [];
    const account = await delegate7702({ chain, cfg, info, eoa: { kind: "local", privateKey: EOA_KEY }, onStep: (s) => steps.push(s) });
    expect((await chain.readAccountState(account.address)).scheme).toBe(5);
    for (const c of info.keyData!.contracts) expect(await chain.getCode(c.address)).toBe(c.code);
    expect(steps.filter((s) => s.label.startsWith("Key contract") && s.kind === "warn")).toHaveLength(2);
    // second time: nothing to deposit
    const again: Step[] = [];
    await ensureKeyData({ chain, cfg, info, payer: { kind: "local", privateKey: RELAYER_KEY }, onStep: (s) => again.push(s) });
    expect(again.every((s) => s.kind === "ok")).toBe(true);
    // relayed send with the 20-byte verifierPk
    const r = await sendRelayed({ backend, chain, cfg, chainId: MOCK_CHAIN_ID, info, account, calls: [{ to, value: 1n, data: "0x" }], relayer: { kind: "local", privateKey: RELAYER_KEY }, onStep: () => {} });
    expect(r.status).toBe("0x1");
    // no PROOF verifier: the direct 8141 route is refused
    await expect(sendFrameTx({ backend, chain, cfg, chainId: MOCK_CHAIN_ID, info, account, calls: [{ to, value: 1n, data: "0x" }], onStep: () => {} })).rejects.toThrow(/no 8141 PROOF verifier/);
  });
});
