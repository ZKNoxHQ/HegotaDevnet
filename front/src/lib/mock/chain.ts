/**
 * Chaîne simulée en mémoire : nonces, code (délégations 7702, clones), reçus avec frameReceipts.
 * Ne vérifie aucune signature.
 */
import { SLAB_REGISTRY_ABI, slabAddress } from "../keydata";
import { decodeFunctionData, getContractAddress, keccak256, toFunctionSelector, type Address, type Hex } from "viem";
import { GAS_GATE_ABI, PQ_ACCOUNT_ABI, type GasKey } from "../account";
import { evmAddressSync, type Chain, type RawReceipt } from "../chain";

export const MOCK_CHAIN_ID = 7_011_893_082; // valeur arbitraire pour le mock

const RELAY_SELECTOR = toFunctionSelector(
  "function executeRelayed((address,uint256,bytes)[],uint256,uint256,bytes,bytes)",
);

const INIT_SELECTOR = toFunctionSelector("function initialize(uint8,bytes32,address,address)");
const SLAB_SELECTORS = ["function deployCode(bytes)", "function register(address)"].map((f) => toFunctionSelector(f));
/** mock verifiers are all ZKNOX_mldsa_wire4x: the code holds the verifier65() and keccak4x() selectors */
const WIRE_CODE: Hex = `${toFunctionSelector("function verifier65()")}${toFunctionSelector("function keccak4x()").slice(2)}`;
/** ... and ZKNOX_mldsa65p_hinted_7913 for scheme 5 */
const HINTED_CODE = toFunctionSelector("function hintBytes()");
const mockInstance = (registry: Address, root: Address): Address => `0x${keccak256(`0x${registry.slice(2)}${root.slice(2)}`).slice(-40)}`;
const DISABLE_SELECTOR = toFunctionSelector("function disableEcdsa()");
export const MOCK_FRAME_OPS: Address = "0x00000000000000000000000000000000000f0a05";

const hex = (n: bigint | number) => `0x${n.toString(16)}` as Hex;

export function createMockChain(): Chain & { receipts: Map<Hex, RawReceipt> } {
  const nonces = new Map<string, bigint>();
  const code = new Map<string, Hex>();
  const receipts = new Map<Hex, RawReceipt>();
  const relayNonces = new Map<string, bigint>();
  /** scheme / pkHash connus après un initialize ou un déploiement (décodés du calldata). */
  const accounts = new Map<string, { scheme: number; pkHash: Hex; relayVerifier: Address }>();
  const known = (scheme: number, pkHash: Hex, relayWord: string) => {
    const relayVerifier = `0x${relayWord.slice(-40)}` as Address;
    if (scheme === 1) code.set(relayVerifier.toLowerCase(), WIRE_CODE);
    if (scheme === 5) code.set(relayVerifier.toLowerCase(), HINTED_CODE);
    return { scheme, pkHash, relayVerifier };
  };
  /** gas keys (PQGasGate); an account created by a constructor has no gate */
  const gasKeys = new Map<string, GasKey>();
  let block = 1000n;

  const bump = (a: Address) => {
    const k = a.toLowerCase();
    const n = nonces.get(k) ?? 0n;
    nonces.set(k, n + 1n);
    return n;
  };

  return {
    mock: true,
    receipts,
    getChainId: async () => MOCK_CHAIN_ID,
    getNonce: async (a) => nonces.get(a.toLowerCase()) ?? 0n,
    getFees: async () => ({ maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n, baseFeePerGas: 500_000_000n }),
    getBalance: async () => 10n ** 18n,
    getCode: async (a) => code.get(a.toLowerCase()) ?? "0x",
    readRelayNonce: async (a) => relayNonces.get(a.toLowerCase()) ?? 0n,
    readGasKey: async (a) => (code.get(a.toLowerCase())?.startsWith("0xef010") ? gasKeys.get(a.toLowerCase()) : null),
    readFrameOps: async () => MOCK_FRAME_OPS,
    readSlabInstance: async (registry, root) => mockInstance(registry, root),
    async readAccountState(a) {
      const k = a.toLowerCase();
      const st = accounts.get(k);
      return { code: code.get(k) ?? "0x", scheme: st?.scheme ?? null, pkHash: st?.pkHash ?? null, relayNonce: relayNonces.get(k) ?? 0n, relayVerifier: st?.relayVerifier ?? null, balance: 10n ** 18n };
    },
    async sendRawTransaction(raw) {
      if (!raw.startsWith("0x06")) throw new Error("mock: only type 0x06 is accepted by eth_sendRawTransaction");
      const hash = keccak256(raw);
      const len = (raw.length - 2) / 2;
      if (raw.slice(4, 10) === "0b0a4d") {
        // onboarding (mock/frametx.ts): 0x06 ‖ 0b0a4d ‖ account ‖ implementation ‖ scheme ‖ pkHash ‖ relayVerifier ‖ proof
        const account = `0x${raw.slice(10, 50)}`.toLowerCase();
        const impl = `0x${raw.slice(50, 90)}`;
        bump(account as Address);
        code.set(account, `0xef0101${impl.slice(2)}` as Hex);
        accounts.set(account, known(parseInt(raw.slice(90, 92), 16), `0x${raw.slice(92, 156)}`, raw.slice(156, 196)));
        const gasKey = `0x${raw.slice(196, 236)}` as Address;
        const withKey = !/^0x0{40}$/.test(gasKey);
        if (withKey) gasKeys.set(account, { key: gasKey, maxFeePerTx: BigInt(`0x${raw.slice(236, 260)}`) });
        const g = [4_000n, 100n, 9_100n, 54_722n, ...(withKey ? [24_000n] : [])];
        const st = [0n, 0n, 35_190n, 391_680n, ...(withKey ? [97_920n] : [])];
        const frames = g.map((x, i) => ({ status: "0x1" as Hex, gasUsed: hex(x + st[i]), executionGasUsed: hex(x), stateGasUsed: hex(st[i]), logs: [] }));
        receipts.set(hash, {
          transactionHash: hash,
          blockNumber: hex(++block),
          status: "0x1",
          gasUsed: hex(withKey ? 628_208n : 512_040n),
          effectiveGasPrice: hex(1_500_000_000n),
          payer: account as Address,
          frameReceipts: frames,
        });
        return hash;
      }
      if (raw.slice(4, 10) === "6a5e00") {
        // gas-key tx (mock/frametx.ts): 0x06 ‖ 6a5e00 ‖ gas key ‖ account ‖ …; the account pays
        const account = `0x${raw.slice(50, 90)}`.toLowerCase();
        if (gasKeys.get(account)?.key.toLowerCase() !== `0x${raw.slice(10, 50)}`.toLowerCase()) throw new Error("mock: not the gas key of the account");
        relayNonces.set(account, (relayNonces.get(account) ?? 0n) + 1n);
        bump(account as Address);
        const g = [4_000n, 5_658n, 760_000n];
        receipts.set(hash, {
          transactionHash: hash,
          blockNumber: hex(++block),
          status: "0x1",
          gasUsed: hex(g.reduce((s, x) => s + x, 0n) + BigInt(len) * 16n),
          effectiveGasPrice: hex(1_500_000_000n),
          payer: account as Address,
          frameReceipts: g.map((x) => ({ status: "0x1" as Hex, gasUsed: hex(x), executionGasUsed: hex(x), stateGasUsed: "0x0" as Hex, logs: [] })),
        });
        return hash;
      }
      if (raw.slice(4, 10) === "5b0b50") {
        // sponsored tx (mock/frametx.ts): 0x06 ‖ 5b0b50 ‖ sponsor ‖ account ‖ …
        const sponsor = `0x${raw.slice(10, 50)}` as Address;
        const account = `0x${raw.slice(50, 90)}`.toLowerCase();
        relayNonces.set(account, (relayNonces.get(account) ?? 0n) + 1n);
        bump(account as Address);
        const g = [4_000n, 9_000n, 3_000n, len > 30_000 ? 1_100_000n : 760_000n];
        const frames = g.map((x) => ({ status: "0x1" as Hex, gasUsed: hex(x), executionGasUsed: hex(x), stateGasUsed: "0x0" as Hex, logs: [] }));
        receipts.set(hash, {
          transactionHash: hash,
          blockNumber: hex(++block),
          status: "0x1",
          gasUsed: hex(g.reduce((s, x) => s + x, 0n) + BigInt(len) * 16n),
          effectiveGasPrice: hex(1_500_000_000n),
          payer: sponsor,
          frameReceipts: frames,
        });
        return hash;
      }
      // Gas fictif mais ordre de grandeur plausible : vérification PQ très au-dessus de 100k.
      const proofGas = len > 30_000 ? 6_500_000n : 1_800_000n;
      const frames = [
        { status: "0x1" as Hex, gasUsed: hex(proofGas), executionGasUsed: hex(proofGas), stateGasUsed: "0x0" as Hex, logs: [] },
        { status: "0x1" as Hex, gasUsed: hex(9_000n), executionGasUsed: hex(9_000n), stateGasUsed: "0x0" as Hex, logs: [] },
        { status: "0x1" as Hex, gasUsed: hex(31_000n), executionGasUsed: hex(31_000n), stateGasUsed: "0x0" as Hex, logs: [] },
      ];
      const total = frames.reduce((s, f) => s + BigInt(f.gasUsed), 0n) + BigInt(len) * 16n;
      receipts.set(hash, {
        transactionHash: hash,
        blockNumber: hex(++block),
        status: "0x1",
        gasUsed: hex(total),
        effectiveGasPrice: hex(1_500_000_000n),
        payer: undefined,
        frameReceipts: frames,
      });
      return hash;
    },
    async waitForReceipt(hash) {
      await new Promise((r) => setTimeout(r, 200));
      const r = receipts.get(hash);
      if (!r) throw new Error(`mock: unknown receipt ${hash}`);
      return r;
    },
    evmAddress: async (s) => evmAddressSync(s),
    async sendEvmTx(signer, req) {
      const from = evmAddressSync(signer);
      if (req.delegateTo && signer.kind === "injected") {
        throw new Error("mock: as in reality, an injected wallet cannot sign a 7702 authorization");
      }
      const nonce = bump(from);
      if (req.delegateTo) code.set(from.toLowerCase(), `0xef0100${req.delegateTo.slice(2).toLowerCase()}` as Hex);
      let contractAddress: Address | null = null;
      if (!req.to) {
        contractAddress = getContractAddress({ from, nonce });
        // Constructeur PQAccount(frameOps, scheme, pkHash, relayVerifier, proofVerifier) : 5 mots en fin de data.
        const args = req.data.slice(-5 * 64);
        accounts.set(contractAddress.toLowerCase(), known(Number(BigInt(`0x${args.slice(64, 128)}`)), `0x${args.slice(128, 192)}`, args.slice(192, 256)));
        code.set(contractAddress.toLowerCase(), "0x608060405200");
      }
      if (req.to && req.data.slice(0, 10) === INIT_SELECTOR) {
        accounts.set(req.to.toLowerCase(), known(Number(BigInt(`0x${req.data.slice(10, 74)}`)), `0x${req.data.slice(74, 138)}`, req.data.slice(138, 202)));
      }
      if (req.to && req.data.slice(0, 10) === DISABLE_SELECTOR) {
        const k = req.to.toLowerCase();
        const cur = code.get(k);
        if (!cur?.startsWith("0xef0100")) throw new Error("mock: disableEcdsa on a non-delegated account");
        code.set(k, `0xef0101${cur.slice(8)}` as Hex);
      }
      // registre des clés ML-DSA-65p compilées : deployCode crée un contrat à son adresse CREATE2, register l'instance
      if (req.to && SLAB_SELECTORS.includes(req.data.slice(0, 10) as Hex)) {
        const { functionName, args } = decodeFunctionData({ abi: SLAB_REGISTRY_ABI, data: req.data });
        const x = args[0] as Hex;
        if (functionName === "deployCode") code.set(slabAddress(req.to, x).toLowerCase(), x);
        else code.set(mockInstance(req.to, x).toLowerCase(), "0x363d");
      }
      // executeRelayed : incrémente le nonce relayer du compte cible
      if (req.to && req.data.slice(0, 10) === RELAY_SELECTOR) {
        const k = req.to.toLowerCase();
        relayNonces.set(k, (relayNonces.get(k) ?? 0n) + 1n);
        // a PQ-signed call of the account to itself: setGasKey
        const { args } = decodeFunctionData({ abi: PQ_ACCOUNT_ABI, data: req.data });
        for (const c of (args?.[0] ?? []) as readonly { to: Address; data: Hex }[])
          if (c.to.toLowerCase() === k && c.data.length > 2) {
            const f = decodeFunctionData({ abi: GAS_GATE_ABI, data: c.data });
            if (f.functionName === "setGasKey") gasKeys.set(k, { key: f.args[0], maxFeePerTx: f.args[1] });
          }
      }
      const hash = keccak256(`0x${from.slice(2)}${nonce.toString(16).padStart(16, "0")}${req.data.slice(2, 66)}` as Hex);
      receipts.set(hash, {
        transactionHash: hash,
        blockNumber: hex(++block),
        status: "0x1",
        gasUsed: hex(req.delegateTo ? 95_000n : contractAddress ? 180_000n : 450_000n),
        effectiveGasPrice: hex(1_500_000_000n),
        contractAddress,
        type: req.delegateTo ? "0x4" : "0x2",
      });
      return hash;
    },
  };
}

