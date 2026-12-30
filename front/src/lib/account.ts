/**
 * ABI de PQAccount (§2 de la spec) et encodages côté front.
 * Hypothèses non fixées par la spec, signalées dans le README :
 *  - callsHash = keccak256(abi.encode(Call[]))
 *  - getter `relayNonce()` (lecture du nonce relayer ; sinon saisie manuelle)
 *  - valeurs uint8 de `scheme` (config.schemeIds)
 */
import {
  encodeAbiParameters,
  encodeDeployData,
  encodeFunctionData,
  hashTypedData,
  keccak256,
  parseAbi,
  type Address,
  type Hex,
} from "viem";
import type { Call } from "./types";

export const PQ_ACCOUNT_ABI = parseAbi([
  "struct Call { address to; uint256 value; bytes data; }",
  "function initialize(uint8 scheme, bytes32 pkHash, address relayVerifier, address proofVerifier)",
  "function verify()",
  "function execute(Call[] calls)",
  "function executeRelayed(Call[] calls, uint256 nonce, uint256 deadline, bytes pk, bytes sig)",
  "function disableEcdsa()",
  "function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)",
  "function relayNonce() view returns (uint256)",
]);

const CALL_TUPLE = {
  type: "tuple[]",
  components: [
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "data", type: "bytes" },
  ],
} as const;

export interface InitParams {
  schemeId: number;
  pkHash: Hex;
  relayVerifier: Address;
  proofVerifier: Address;
}

export function encodeInitialize(p: InitParams): Hex {
  return encodeFunctionData({
    abi: PQ_ACCOUNT_ABI,
    functionName: "initialize",
    args: [p.schemeId, p.pkHash, p.relayVerifier, p.proofVerifier],
  });
}

export function encodeExecute(calls: Call[]): Hex {
  return encodeFunctionData({ abi: PQ_ACCOUNT_ABI, functionName: "execute", args: [calls] });
}

export function encodeDisableEcdsa(): Hex {
  return encodeFunctionData({ abi: PQ_ACCOUNT_ABI, functionName: "disableEcdsa" });
}

export function encodeExecuteRelayed(calls: Call[], nonce: bigint, deadline: bigint, pk: Hex, sig: Hex): Hex {
  return encodeFunctionData({ abi: PQ_ACCOUNT_ABI, functionName: "executeRelayed", args: [calls, nonce, deadline, pk, sig] });
}

export function callsHash(calls: Call[]): Hex {
  return keccak256(encodeAbiParameters([CALL_TUPLE], [calls]));
}

/** Digest EIP-712 RelayedExecution, domaine ("PQAccount","1",chainid,account). */
export function relayedDigest(p: { chainId: number; account: Address; calls: Call[]; nonce: bigint; deadline: bigint }): Hex {
  return hashTypedData({
    domain: { name: "PQAccount", version: "1", chainId: p.chainId, verifyingContract: p.account },
    types: {
      RelayedExecution: [
        { name: "callsHash", type: "bytes32" },
        { name: "nonce", type: "uint256" },
        { name: "deadline", type: "uint256" },
      ],
    },
    primaryType: "RelayedExecution",
    message: { callsHash: callsHash(p.calls), nonce: p.nonce, deadline: p.deadline },
  });
}

/** Constructeur de PQAccount (contracts/src/PQAccount.sol) : pkHash non nul = compte initialisé pour une clé. */
const PQ_ACCOUNT_CTOR = parseAbi([
  "constructor(address frameOps, uint8 scheme, bytes32 pkHash, address relayVerifier, address proofVerifier)",
]);

/** Getters de PQAccount utilisés pour l'affichage et le déploiement. */
export const PQ_ACCOUNT_VIEWS = parseAbi([
  "function frameOps() view returns (address)",
  "function implementation() view returns (address)",
  "function scheme() view returns (uint8)",
  "function pkHash() view returns (bytes32)",
  "function relayVerifier() view returns (address)",
  "function proofVerifier() view returns (address)",
]);

/** Données de déploiement d'un PQAccount dédié à une clé (route 8141). */
export function encodePQAccountDeploy(bytecode: Hex, frameOps: Address, p: InitParams): Hex {
  return encodeDeployData({
    abi: PQ_ACCOUNT_CTOR,
    bytecode,
    args: [frameOps, p.schemeId, p.pkHash, p.relayVerifier, p.proofVerifier],
  });
}

/** Indicateur de délégation 7702 : 0xef0100 ‖ adresse. */
export function delegationOf(code: Hex | undefined): Address | null {
  if (!code || !code.toLowerCase().startsWith("0xef0100") || code.length !== 2 + 46) return null;
  return `0x${code.slice(8)}` as Address;
}

/** PQGasGate (contracts/yul/PQGasGate.yul): what it answers itself, in front of PQAccount. */
export const GAS_GATE_ABI = parseAbi([
  "function setGasKey(address key, uint96 maxFeePerTx)",
  "function gasKey() view returns (address key, uint96 maxFeePerTx)",
]);
/** secp256k1 key that may make the account pay the gas of its own executeRelayed transactions, up to maxFeePerTx each. */
export interface GasKey {
  key: Address;
  maxFeePerTx: bigint;
}
/** Default cap of one transaction's max_fee: 0.05 ETH (same value as DEFAULT_MAX_FEE_PER_TX of @pqh/frametx). */
export const DEFAULT_MAX_FEE_PER_TX = 5n * 10n ** 16n;
export const encodeSetGasKey = (k: GasKey): Hex => encodeFunctionData({ abi: GAS_GATE_ABI, functionName: "setGasKey", args: [k.key, k.maxFeePerTx] });
