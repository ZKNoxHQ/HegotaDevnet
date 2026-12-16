/**
 * Interfaces des packages @pqh/sdk et @pqh/frametx, recopiées de docs/SPEC.md (§3, §4).
 * Le front ne dépend que de ces types : les vrais packages et les mocks y sont adaptés.
 */
import type { Address, Hex } from "viem";

export type Scheme = "mldsa65" | "falcon1024";
export type SignerKind = "noble" | "ledger";

/** §3 */
export interface PQSigner {
  scheme: Scheme;
  kind: SignerKind;
  getPublicKey(): Promise<Uint8Array>;
  signHash(hash: Uint8Array): Promise<Uint8Array>;
}

/** Transport Ledger (interface @ledgerhq/hw-transport). */
export type LedgerTransport = unknown;

/** §3 : surface de @pqh/sdk utilisée par le front. */
export interface SdkApi {
  nobleSigner(scheme: Scheme, seed?: Uint8Array): PQSigner;
  ledgerEcmlSigner(transport: LedgerTransport, opts?: { path?: string }): PQSigner;
  ledgerFalconSigner(transport: LedgerTransport): PQSigner;
  toVerifierPk(scheme: Scheme, rawPk: Uint8Array): Uint8Array;
  toVerifierSig(scheme: Scheme, rawSig: Uint8Array): Uint8Array;
  pkHash(verifierPk: Uint8Array): Hex;
}

/** Call = (address to, uint256 value, bytes data) (§2). */
export interface Call {
  to: Address;
  value: bigint;
  data: Hex;
}

export interface Fees {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  /** Base fee du dernier bloc (le builder réel en déduit son budget maxFee). */
  baseFeePerGas: bigint;
}

export interface BuildPqFrameTxParams {
  chainId: bigint;
  sender: Address;
  nonce: bigint;
  fees: Fees;
  proofVerifier: Address;
  verifierPk: Uint8Array;
  sigLength: number;
  calls: Call[];
}

/**
 * Sponsored 8141 route: PROOF secp256k1 (sponsor) | VERIFY only_verify (account, verifySponsored()) |
 * VERIFY pay (sponsor, default code) | SENDER executeRelayed(calls, relayNonce, deadline, verifierPk, verifierSig).
 */
export interface BuildSponsoredPqFrameTxParams {
  chainId: bigint;
  sender: Address;
  nonce: bigint;
  sponsor: Address;
  fees: Fees;
  calls: Call[];
  relayNonce: bigint;
  deadline: bigint;
  verifierPk: Uint8Array;
  verifierSig: Uint8Array;
}

/** Objet transaction opaque pour le front. */
export type FrameTx = unknown;

/** §4 : surface de @pqh/frametx utilisée par le front. Les sorties binaires peuvent être Hex ou Uint8Array. */
export interface FrameTxApi {
  buildPqFrameTx(p: BuildPqFrameTxParams): FrameTx;
  attachProof(tx: FrameTx, proof: Uint8Array): FrameTx | void;
  computeSigHash(tx: FrameTx): Hex | Uint8Array;
  computeTxHash(tx: FrameTx): Hex | Uint8Array;
  serialize(tx: FrameTx): Hex | Uint8Array;
  /** Optionnel : gas du préfixe de validation, à comparer à MAX_VERIFY_GAS. */
  validationPrefixGas?(tx: FrameTx): { execution: bigint; state: bigint };
  /** Sponsored route (optional: absent in older frametx builds). */
  buildSponsoredPqFrameTx?(p: BuildSponsoredPqFrameTxParams): FrameTx;
  /** Signs compute_sig_hash(tx) with the sponsor's secp256k1 key and attaches v ‖ r ‖ s to the PROOF frame. */
  signSponsoredFrameTx?(tx: FrameTx, sponsorPrivateKey: Hex): Promise<{ tx: FrameTx; sigHash: Hex }>;
}

export interface Backend {
  mock: boolean;
  /** Raison du mode mock (variable d'env ou packages absents). */
  mockReason?: string;
  sdk: SdkApi;
  frametx: FrameTxApi;
}

/** Une étape affichée dans l'UI. */
export interface Step {
  label: string;
  value: string;
  kind?: "info" | "hash" | "warn" | "error" | "ok" | "json" | "link";
  href?: string;
}
export type StepFn = (s: Step) => void;
