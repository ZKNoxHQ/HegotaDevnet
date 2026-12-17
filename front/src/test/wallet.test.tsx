import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { PayerContext } from "../components/common";
import { WalletCard, WalletPill } from "../components/Wallet";
import { DEFAULT_CONFIG, FAUCET_URL } from "../config";
import { evmAddressSync, type EvmSigner } from "../lib/chain";
import { createMockChain, MOCK_CHAIN_ID } from "../lib/mock/chain";
import { generateTestMnemonic, loadTestMnemonic, mnemonicSigner, normalizeMnemonic, restoreTestWallet, watchWallets } from "../lib/wallet";

afterEach(() => {
  cleanup();
  localStorage.clear();
});

// public Hardhat / Anvil test mnemonic: never real funds
const TEST_WORDS = "test test test test test test test test test test test junk";

describe("wallet lib", () => {
  it("mnemonic → m/44'/60'/0'/0/0 (Anvil account #0)", () => {
    const s = mnemonicSigner(TEST_WORDS, "imported");
    expect(s.privateKey).toBe("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
    expect(evmAddressSync(s)).toBe("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
  });
  it("generated mnemonic: 12 known words; normalization", () => {
    const m = generateTestMnemonic();
    expect(m.split(" ")).toHaveLength(12);
    expect(normalizeMnemonic(`  ${m.toUpperCase()} `)).toBe(m);
    expect(normalizeMnemonic("hello world")).toBeNull();
    expect(normalizeMnemonic(TEST_WORDS.replace("junk", "notaword"))).toBeNull();
  });
  it("EIP-6963 discovery", async () => {
    const found: string[][] = [];
    const stop = watchWallets((w) => found.push(w.map((x) => x.info.name)));
    window.addEventListener("eip6963:requestProvider", () => {}, { once: true });
    window.dispatchEvent(
      new CustomEvent("eip6963:announceProvider", {
        detail: { info: { uuid: "u1", name: "Rabby Wallet", icon: "data:image/svg+xml,", rdns: "io.rabby" }, provider: { request: async () => [] } },
      }),
    );
    stop();
    expect(found.at(-1)).toEqual(["Rabby Wallet"]);
  });
});

function Harness(props: { initial: EvmSigner | null }) {
  const [payer, setPayer] = useState<EvmSigner | null>(props.initial);
  return (
    <PayerContext.Provider value={{ payer, setPayer }}>
      <WalletPill onOpen={() => {}} />
      <WalletCard chain={createMockChain()} chainId={MOCK_CHAIN_ID} config={DEFAULT_CONFIG} />
    </PayerContext.Provider>
  );
}

describe("WalletCard", () => {
  it("not connected: Connect wallet with Rabby and MetaMask, test wallet, faucet", () => {
    render(<Harness initial={null} />);
    expect(screen.getByRole("button", { name: "Connect wallet" })).toBeTruthy();
    expect(screen.getByText("Rabby")).toBeTruthy();
    expect(screen.getByText("MetaMask")).toBeTruthy();
    expect(screen.getByRole("link", { name: /faucet/ }).getAttribute("href")).toBe(FAUCET_URL);
    expect(screen.getByText(/Need Hegota ETH\?/)).toBeTruthy();
  });

  it("generate a test wallet: address shown (card + top bar), mnemonic shown and remembered, restored after reload", async () => {
    render(<Harness initial={null} />);
    fireEvent.click(screen.getByRole("button", { name: "Generate a test wallet" }));
    const m = loadTestMnemonic()!;
    expect(m.split(" ")).toHaveLength(12);
    const addr = evmAddressSync(mnemonicSigner(m, "generated"));
    await screen.findByText(addr);
    expect(screen.getByTitle(`Test wallet: ${addr}`)).toBeTruthy();
    expect(screen.getByText("Test wallet mnemonic (m/44'/60'/0'/0/0)")).toBeTruthy();
    for (const w of m.split(" ")) expect(screen.getAllByText(w).length).toBeGreaterThan(0);
    await waitFor(() => expect(screen.getByText(/ETH$/)).toBeTruthy());
    expect(evmAddressSync(restoreTestWallet()!)).toBe(addr);
    // forget: two steps
    fireEvent.click(screen.getByRole("button", { name: "forget this test wallet" }));
    fireEvent.click(screen.getByRole("button", { name: /Forget it/ }));
    expect(loadTestMnemonic()).toBeNull();
    expect(screen.getByRole("button", { name: "Connect wallet" })).toBeTruthy();
  });

  it("injected wallet: name, address and EIP-1193 badge", async () => {
    const provider = { request: async ({ method }: { method: string }) => (method === "eth_chainId" ? `0x${MOCK_CHAIN_ID.toString(16)}` : []) };
    const s: EvmSigner = { kind: "injected", address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", provider: provider as never, name: "Rabby Wallet" };
    render(<Harness initial={s} />);
    expect(screen.getByText("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")).toBeTruthy();
    expect(screen.getByText("EIP-1193")).toBeTruthy();
    expect(screen.getByTitle("Rabby Wallet: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266")).toBeTruthy();
  });
});
