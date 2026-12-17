import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { PayerContext } from "../components/common";
import { PayerPicker } from "../components/Wallet";
import { QuickStart } from "../components/QuickStart";
import { DEFAULT_CONFIG, type AppConfig } from "../config";
import type { AccountInfo, SignerInfo } from "../lib/flows";
import { memoryBackend, type KeyBackend } from "../lib/keystore";
import { createMockChain, MOCK_CHAIN_ID } from "../lib/mock/chain";
import { mockFrametx } from "../lib/mock/frametx";
import { mockSdk } from "../lib/mock/sdk";

afterEach(cleanup);

// public test key (anvil #1): never real funds
const PAYER = { kind: "local", privateKey: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" } as const;
const cfg: AppConfig = {
  ...DEFAULT_CONFIG,
  pqAccountImpl: "0x00000000000000000000000000000000000000a0",
  verifiers: { ...DEFAULT_CONFIG.verifiers, ethshrincs: { relayVerifier: "0x00000000000000000000000000000000000000f1", proofVerifier: "0x00000000000000000000000000000000000000f2" } },
};

describe("Quick start", () => {
  it("one click: new ETHSHRINCS key in the keystore, signer, delegated 8141 account paid by the session payer", async () => {
    const ks: KeyBackend = { ...memoryBackend(), durable: true };
    let info: SignerInfo | undefined;
    let account: AccountInfo | undefined;
    render(
      <PayerContext.Provider value={{ payer: PAYER, setPayer: () => {} }}>
        <QuickStart
          backend={{ mock: true, mockReason: "test", sdk: mockSdk, frametx: mockFrametx }}
          chain={createMockChain()}
          chainId={MOCK_CHAIN_ID}
          config={cfg}
          keyBackend={ks}
          onSigner={(i) => (info = i)}
          onAccount={(a) => (account = a)}
        />
      </PayerContext.Provider>,
    );
    expect(screen.getByText(/session wallet/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Create key & account" }));
    await waitFor(() => expect(account).toBeDefined(), { timeout: 5000 });
    expect(info?.scheme).toBe("ethshrincs");
    expect(info?.keyId).toBeTruthy();
    expect((await ks.list()).map((k) => k.scheme)).toEqual(["ethshrincs"]);
    expect(account?.route).toBe("8141");
  });

  it("ML-DSA-65: key from a new seed phrase (HybridSigner derivation), the same phrase reused afterwards", async () => {
    localStorage.clear();
    let account: AccountInfo | undefined;
    const infos: SignerInfo[] = [];
    const ui = (
      <PayerContext.Provider value={{ payer: PAYER, setPayer: () => {} }}>
        <QuickStart
          backend={{ mock: true, mockReason: "test", sdk: mockSdk, frametx: mockFrametx }}
          chain={createMockChain()}
          chainId={MOCK_CHAIN_ID}
          config={{ ...cfg, verifiers: { ...cfg.verifiers, mldsa65: { relayVerifier: "0x00000000000000000000000000000000000000a1", proofVerifier: "0x00000000000000000000000000000000000000a2" } } }}
          keyBackend={{ ...memoryBackend(), durable: true }}
          onSigner={(i) => infos.push(i)}
          onAccount={(a) => (account = a)}
        />
      </PayerContext.Provider>
    );
    render(ui);
    fireEvent.click(screen.getByRole("radio", { name: "ML-DSA-65" }));
    fireEvent.click(screen.getByRole("button", { name: "Create key & account" }));
    await waitFor(() => expect(account).toBeDefined(), { timeout: 5000 });
    expect(infos[0].scheme).toBe("mldsa65");
    expect(infos[0].source).toBe("phrase");
    expect(infos[0].path).toBe("m/44'/60'/0'/0/0");
    const phrase = localStorage.getItem("pqh.secret.pqMnemonic");
    expect(phrase?.split(" ")).toHaveLength(12);
    expect(localStorage.getItem("pqh.secret.seed")).toBeNull();
    account = undefined;
    fireEvent.click(screen.getByRole("button", { name: "Create key & account" }));
    await waitFor(() => expect(account).toBeDefined(), { timeout: 5000 });
    expect(localStorage.getItem("pqh.secret.pqMnemonic")).toBe(phrase);
    expect(infos[1].pkHash).toBe(infos[0].pkHash);
    localStorage.clear();
  });

  it("the gas payer is entered once and shared", () => {
    let set: unknown = null;
    render(
      <PayerContext.Provider value={{ payer: null, setPayer: (s) => (set = s) }}>
        <PayerPicker role="Sponsor" localOnly />
      </PayerContext.Provider>,
    );
    fireEvent.change(screen.getByPlaceholderText("0x… or 12 words"), { target: { value: PAYER.privateKey } });
    expect(set).toEqual({ ...PAYER, source: "imported" });
  });
});
