/**
 * Ethereum (ECDSA) wallet of the session: an injected EIP-1193 wallet (Rabby, MetaMask… found by EIP-6963), or a test
 * wallet generated here as a BIP-39 mnemonic (12 English words, no passphrase, address m/44'/60'/0'/0/0).
 *
 * The generated mnemonic is a TEST secret: it is shown on screen and remembered IN PLAIN TEXT in localStorage
 * (key "pqh.secret.mnemonic", see secrets.ts) so that a reload keeps the same funded address. Devnet only.
 */
import { bytesToHex, type Address, type EIP1193Provider, type Hex } from "viem";
import { english, generateMnemonic, mnemonicToAccount } from "viem/accounts";
import metamaskIcon from "../assets/wallets/metamask.svg";
import rabbyIcon from "../assets/wallets/rabby.svg";
import { UPSTREAM_RPC_URL } from "../config";
import type { EvmSigner } from "./chain";
import { loadSecret, storeSecret } from "./secrets";

/** Standard Ethereum path, the one of the Ethereum Ledger app and of MetaMask / Rabby for their first account. */
export const ETH_PATH = "m/44'/60'/0'/0/0";

export function generateTestMnemonic(): string {
  return generateMnemonic(english, 128);
}

/** 12 to 24 known English BIP-39 words (the checksum is not checked here). Returns the normalized phrase or null. */
export function normalizeMnemonic(raw: string): string | null {
  const words = raw.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (![12, 15, 18, 21, 24].includes(words.length)) return null;
  const known = new Set(english);
  return words.every((w) => known.has(w)) ? words.join(" ") : null;
}

/** First Ethereum account of a mnemonic (m/44'/60'/0'/0/0). */
export function mnemonicSigner(mnemonic: string, source: "generated" | "imported"): Extract<EvmSigner, { kind: "local" }> {
  const acc = mnemonicToAccount(mnemonic);
  const pk = acc.getHdKey().privateKey;
  if (!pk) throw new Error("no private key derived from the mnemonic");
  return { kind: "local", privateKey: bytesToHex(pk) as Hex, mnemonic, source };
}

export function loadTestMnemonic(storage?: Storage): string | null {
  return normalizeMnemonic(loadSecret("mnemonic", storage));
}
export function rememberTestMnemonic(m: string | null, storage?: Storage) {
  storeSecret("mnemonic", m ?? "", !!m, storage);
}

/** Test wallet remembered in this browser, if any. */
export function restoreTestWallet(storage?: Storage): EvmSigner | null {
  const m = loadTestMnemonic(storage);
  try {
    return m ? mnemonicSigner(m, "generated") : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- injected wallets (EIP-1193 / EIP-6963)

export interface WalletInfo {
  uuid: string;
  name: string;
  /** data: URI or URL. */
  icon: string;
  rdns: string;
}
export interface DetectedWallet {
  info: WalletInfo;
  provider: EIP1193Provider;
}

/** Wallets always listed (with an install link when absent). */
export const KNOWN_WALLETS: { rdns: string; name: string; icon: string; install: string }[] = [
  { rdns: "io.rabby", name: "Rabby", icon: rabbyIcon, install: "https://rabby.io/" },
  { rdns: "io.metamask", name: "MetaMask", icon: metamaskIcon, install: "https://metamask.io/download/" },
];

type Flags = { isRabby?: boolean; isMetaMask?: boolean };

/**
 * EIP-6963: asks the installed wallets to announce themselves; calls `onChange` with the full list each time one
 * answers. Falls back to `window.ethereum` when nothing answers. Returns the unsubscribe function.
 */
export function watchWallets(onChange: (w: DetectedWallet[]) => void, win: Window | undefined = globalThis.window): () => void {
  if (!win) return () => {};
  const found = new Map<string, DetectedWallet>();
  const emit = () => onChange([...found.values()]);
  const onAnnounce = (e: Event) => {
    const d = (e as CustomEvent<DetectedWallet>).detail;
    if (!d?.info?.uuid || !d.provider) return;
    found.set(d.info.rdns || d.info.uuid, d);
    emit();
  };
  win.addEventListener("eip6963:announceProvider", onAnnounce);
  win.dispatchEvent(new Event("eip6963:requestProvider"));
  const legacy = setTimeout(() => {
    const eth = win.ethereum as (EIP1193Provider & Flags) | undefined;
    if (found.size || !eth) return;
    const known = eth.isRabby ? KNOWN_WALLETS[0] : eth.isMetaMask ? KNOWN_WALLETS[1] : null;
    found.set(known?.rdns ?? "injected", {
      info: { uuid: "legacy", name: known?.name ?? "Browser wallet", icon: known?.icon ?? "", rdns: known?.rdns ?? "injected" },
      provider: eth,
    });
    emit();
  }, 400);
  return () => {
    win.removeEventListener("eip6963:announceProvider", onAnnounce);
    clearTimeout(legacy);
  };
}

/** eth_requestAccounts on the chosen wallet. */
export async function connectInjected(w: DetectedWallet): Promise<Extract<EvmSigner, { kind: "injected" }>> {
  const accounts = (await w.provider.request({ method: "eth_requestAccounts" })) as Address[];
  if (!accounts?.[0]) throw new Error("no account authorized by the wallet");
  return { kind: "injected", address: accounts[0], provider: w.provider, name: w.info.name, icon: w.info.icon || KNOWN_WALLETS.find((k) => k.rdns === w.info.rdns)?.icon };
}

export async function walletChainId(provider: EIP1193Provider): Promise<number | null> {
  try {
    return Number(await provider.request({ method: "eth_chainId" }));
  } catch {
    return null;
  }
}

/** Switches the wallet to hegota-devnet-0, adding the network first if the wallet does not know it (EIP-3085). */
export async function switchToHegota(provider: EIP1193Provider, chainId: number, explorerUrl?: string) {
  const hex = `0x${chainId.toString(16)}` as const;
  try {
    await provider.request({ method: "wallet_switchEthereumChain", params: [{ chainId: hex }] });
  } catch (e) {
    const code = (e as { code?: number; data?: { originalError?: { code?: number } } }).code ?? (e as { data?: { originalError?: { code?: number } } }).data?.originalError?.code;
    if (code !== 4902 && code !== -32603) throw e;
    await provider.request({
      method: "wallet_addEthereumChain",
      params: [
        {
          chainId: hex,
          chainName: "Hegota devnet 0",
          nativeCurrency: { name: "Hegota Ether", symbol: "ETH", decimals: 18 },
          rpcUrls: [UPSTREAM_RPC_URL],
          blockExplorerUrls: explorerUrl ? [explorerUrl] : undefined,
        },
      ],
    });
  }
}
