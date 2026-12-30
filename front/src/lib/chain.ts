/**
 * Accès à la chaîne. Deux implémentations : viem sur la RPC configurée, ou une chaîne simulée (mock).
 * Les reçus sont renvoyés en JSON brut : viem ne connaît pas les champs 8141 (payer, frameReceipts).
 */
import {
  createPublicClient,
  createWalletClient,
  custom,
  defineChain,
  http,
  type Address,
  type Chain as ViemChain,
  type EIP1193Provider,
  type Hex,
  type PublicClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { NETWORK_NAME, resolveRpcUrl } from "../config";
import { switchToHegota } from "./wallet";
import { GAS_GATE_ABI, PQ_ACCOUNT_ABI, PQ_ACCOUNT_VIEWS, type GasKey } from "./account";
import { SLAB_REGISTRY_ABI } from "./keydata";
import type { Fees } from "./types";

/**
 * ECDSA signer: a local key (generated test wallet from a mnemonic, or a key / mnemonic imported by hand) or an
 * injected EIP-1193 wallet.
 */
export type EvmSigner =
  | { kind: "local"; privateKey: Hex; mnemonic?: string; source?: "generated" | "imported" }
  | { kind: "injected"; address: Address; provider: EIP1193Provider; name?: string; icon?: string };

export interface FrameReceipt {
  status: Hex;
  gasUsed?: Hex;
  executionGasUsed?: Hex;
  stateGasUsed?: Hex;
  logs?: unknown[];
}

export interface RawReceipt {
  transactionHash: Hex;
  blockNumber?: Hex;
  status?: Hex;
  gasUsed?: Hex;
  effectiveGasPrice?: Hex;
  contractAddress?: Address | null;
  payer?: Address;
  frameReceipts?: FrameReceipt[];
  [k: string]: unknown;
}

export interface AccountState {
  code: Hex;
  scheme: number | null;
  pkHash: Hex | null;
  relayNonce: bigint | null;
  /** ERC-7913 verifier the account calls (null: unreadable) */
  relayVerifier: Address | null;
  balance: bigint;
}

export interface EvmTxRequest {
  to?: Address;
  data: Hex;
  value?: bigint;
  /** gas limit; default: eth_estimateGas */
  gas?: bigint;
  /** Si présent : tx type 4, autorisation 7702 signée par l'EOA vers ce contrat (executor = self). */
  delegateTo?: Address;
}

export interface Chain {
  mock: boolean;
  getChainId(): Promise<number>;
  getNonce(address: Address): Promise<bigint>;
  getFees(): Promise<Fees>;
  getBalance(address: Address): Promise<bigint>;
  getCode(address: Address): Promise<Hex>;
  /** relayNonce() si le getter existe, sinon null. */
  readRelayNonce(account: Address): Promise<bigint | null>;
  /** gasKey() of a PQGasGate account: undefined = no gas key registered, null = the account has no gas gate. */
  readGasKey(account: Address): Promise<GasKey | undefined | null>;
  /** frameOps() de l'implémentation PQAccount (argument du constructeur d'un compte dédié). */
  readFrameOps(impl: Address): Promise<Address>;
  /** Address of the per-key instance of a compiled ML-DSA-65p key (ZKNOX_mldsa65p_slab_7913.instanceOf). */
  readSlabInstance(registry: Address, root: Address): Promise<Address>;
  /** État PQAccount lisible (null si le getter échoue : pas de code, pas initialisé…). */
  readAccountState(account: Address): Promise<AccountState>;
  sendRawTransaction(raw: Hex): Promise<Hex>;
  /** `frames`: 0x06 tx, whose receipt is asked again for up to 45 s while the RPC omits its frameReceipts. */
  waitForReceipt(hash: Hex, opts?: { timeoutMs?: number; frames?: boolean }): Promise<RawReceipt>;
  evmAddress(signer: EvmSigner): Promise<Address>;
  sendEvmTx(signer: EvmSigner, req: EvmTxRequest): Promise<Hex>;
}

export function evmAddressSync(signer: EvmSigner): Address {
  return signer.kind === "local" ? privateKeyToAccount(signer.privateKey).address : signer.address;
}

export function createRpcChain(rpcUrlRaw: string, chainId: number): Chain {
  const rpcUrl = resolveRpcUrl(rpcUrlRaw);
  const transport = http(rpcUrl, { timeout: 60_000 });
  const chain: ViemChain = defineChain({
    id: chainId,
    name: NETWORK_NAME,
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  const client: PublicClient = createPublicClient({ chain, transport });

  return {
    mock: false,
    getChainId: () => client.getChainId(),
    getNonce: async (address) => BigInt(await client.getTransactionCount({ address, blockTag: "pending" })),
    async getFees() {
      const [f, block] = await Promise.all([client.estimateFeesPerGas(), client.getBlock({ blockTag: "latest" })]);
      return { maxFeePerGas: f.maxFeePerGas, maxPriorityFeePerGas: f.maxPriorityFeePerGas, baseFeePerGas: block.baseFeePerGas ?? 0n };
    },
    getBalance: (address) => client.getBalance({ address }),
    getCode: async (address) => (await client.getCode({ address })) ?? "0x",
    async readRelayNonce(account) {
      try {
        return await client.readContract({ address: account, abi: PQ_ACCOUNT_ABI, functionName: "relayNonce" });
      } catch {
        return null;
      }
    },
    async readGasKey(account) {
      try {
        const [key, maxFeePerTx] = await client.readContract({ address: account, abi: GAS_GATE_ABI, functionName: "gasKey" });
        return /^0x0{40}$/.test(key) ? undefined : { key, maxFeePerTx };
      } catch {
        return null;
      }
    },
    readFrameOps: (impl) => client.readContract({ address: impl, abi: PQ_ACCOUNT_VIEWS, functionName: "frameOps" }),
    readSlabInstance: (registry, root) => client.readContract({ address: registry, abi: SLAB_REGISTRY_ABI, functionName: "instanceOf", args: [root] }),
    async readAccountState(account) {
      const opt = <T,>(p: Promise<T>) => p.catch(() => null);
      const [code, scheme, pkHash, relayNonce, relayVerifier, balance] = await Promise.all([
        client.getCode({ address: account }).then((c) => c ?? "0x"),
        opt(client.readContract({ address: account, abi: PQ_ACCOUNT_VIEWS, functionName: "scheme" })),
        opt(client.readContract({ address: account, abi: PQ_ACCOUNT_VIEWS, functionName: "pkHash" })),
        opt(client.readContract({ address: account, abi: PQ_ACCOUNT_ABI, functionName: "relayNonce" })),
        opt(client.readContract({ address: account, abi: PQ_ACCOUNT_VIEWS, functionName: "relayVerifier" })),
        client.getBalance({ address: account }),
      ]);
      return { code: code as Hex, scheme, pkHash, relayNonce, relayVerifier, balance };
    },
    sendRawTransaction: (raw) => client.request({ method: "eth_sendRawTransaction", params: [raw] }),
    async waitForReceipt(hash, { timeoutMs = 180_000, frames = false } = {}) {
      const start = Date.now();
      let incomplete: { receipt: RawReceipt; since: number } | undefined;
      while (Date.now() - start < timeoutMs) {
        const r = (await client.request({ method: "eth_getTransactionReceipt", params: [hash] } as never)) as RawReceipt | null;
        if (r && (!frames || r.frameReceipts?.length)) return r;
        if (r) incomplete ??= { receipt: r, since: Date.now() };
        if (incomplete && Date.now() - incomplete.since >= 45_000) break;
        await new Promise((res) => setTimeout(res, incomplete ? 3_000 : 1_500));
      }
      if (incomplete) return incomplete.receipt;
      throw new Error(`no receipt for ${hash} after ${timeoutMs / 1000} s`);
    },
    evmAddress: async (s) => evmAddressSync(s),
    async sendEvmTx(signer, req) {
      if (signer.kind === "local") {
        const account = privateKeyToAccount(signer.privateKey);
        const wallet = createWalletClient({ account, chain, transport });
        if (req.delegateTo) {
          const authorization = await wallet.signAuthorization({ account, contractAddress: req.delegateTo, executor: "self" });
          return wallet.sendTransaction({ account, chain, to: req.to, data: req.data, value: req.value, authorizationList: [authorization] });
        }
        return wallet.sendTransaction({ account, chain, to: req.to ?? null, data: req.data, value: req.value, gas: req.gas });
      }
      const wallet = createWalletClient({ account: signer.address, chain, transport: custom(signer.provider) });
      if (req.delegateTo) {
        // L'API EIP-1193 standard n'expose pas la signature d'autorisation 7702 : viem refuse pour un compte JSON-RPC.
        try {
          const authorization = await wallet.signAuthorization({ account: signer.address, contractAddress: req.delegateTo, executor: "self" });
          return wallet.sendTransaction({ account: signer.address, chain, to: req.to, data: req.data, value: req.value, authorizationList: [authorization] });
        } catch (e) {
          throw new Error(
            "The injected wallet cannot sign an EIP-7702 authorization through the standard API. " +
              `Use the "ECDSA private key" option. Details: ${(e as Error).message}`,
          );
        }
      }
      try {
        await switchToHegota(signer.provider, chainId);
      } catch {
        /* user refused or unknown method: try anyway, the wallet will say if it is on another chain */
      }
      return wallet.sendTransaction({ account: signer.address, chain, to: req.to ?? null, data: req.data, value: req.value, gas: req.gas });
    },
  };
}

/** Lit le chain id directement par eth_chainId (avant de construire le client complet). */
export async function fetchChainId(rpcUrl: string): Promise<number> {
  const client = createPublicClient({ transport: http(resolveRpcUrl(rpcUrl), { timeout: 15_000 }) });
  return client.getChainId();
}
