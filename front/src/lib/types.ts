/**
 * Interfaces des packages @pqh/sdk et @pqh/frametx, recopiées de docs/SPEC.md (§3, §4).
 * Le front ne dépend que de ces types : les vrais packages et les mocks y sont adaptés.
 */
import type { Address, Hex } from "viem";

/** mldsa65p: ML-DSA-65 with the key compiled into contracts, once per key (scheme 5); same keys and signers as mldsa65. */
export type Scheme = "mldsa65" | "falcon1024" | "shrincs" | "hss" | "mldsa65p" | "ethshrincs";
/** noble: ML-DSA-65 / Falcon-1024 in software; software: SHRINCS / HSS in software (stateful, counter in IndexedDB). */
export type SignerKind = "noble" | "ledger" | "software";

/** §3 */
export interface PQSigner {
  scheme: Scheme;
  kind: SignerKind;
  getPublicKey(): Promise<Uint8Array>;
  signHash(hash: Uint8Array): Promise<Uint8Array>;
}

/** DFQ65 layouts of a compiled ML-DSA-65 key: G3 (2 contracts of 44 kB, Amsterdam chains), X2 (4 of 22 kB). */
export type Mldsa65pLayout = "G3" | "X2";
export interface Mldsa65pPrograms {
  layout: Mldsa65pLayout;
  programs: Uint8Array[];
  tr: Uint8Array;
}

/** Transport Ledger (interface @ledgerhq/hw-transport). */
export type LedgerTransport = unknown;

/** §3 : surface de @pqh/sdk utilisée par le front. */
export interface SdkApi {
  nobleSigner(scheme: Scheme, seed?: Uint8Array): PQSigner;
  ledgerEcmlSigner(transport: LedgerTransport, opts?: { path?: string }): PQSigner;
  ledgerFalconSigner(transport: LedgerTransport): PQSigner;
  /** SHRINCS (stateful then stateless). `state` holds the next stateful counter (undefined = stateless only). */
  shrincsSigner?(seed: Uint8Array, opts: { state: ShrincsStateStore; stateless?: boolean }): PQSigner & { structure: ShrincsStructure };
  /** ETHSHRINCS (SHRINCS with Keccak-256), software signer on the noble fork: same options as shrincsSigner. */
  ethshrincsSigner?(seed: Uint8Array, opts: { state: ShrincsStateStore; stateless?: boolean }): PQSigner & { structure: ShrincsStructure };
  ledgerShrincsSigner?(transport: LedgerTransport, opts: { slot?: number; stateless?: boolean; onConfirmationRequest?: (what: "keygen" | "sign") => void }): PQSigner & { info(): Promise<ShrincsDeviceInfo> };
  shrincsLeafSelect?(s: ShrincsStructure, ctr: number): { index: number; height: number } | undefined;
  shrincsSfSigBytes?(p: number): number;
  /** HSS (1024 signatures). The counter is written before each signature. */
  softHssSigner?(seed: Uint8Array, store: HssStateStore): PQSigner & { remaining(): Promise<number> };
  ledgerHssSigner?(transport: LedgerTransport, opts?: { onStep?: (done: number, total: number, job: "keygen" | "renew") => void; onConfirmationRequest?: (hash: Uint8Array) => void }): HssDeviceSigner;
  /** HybridSigner Ledger app (one app for every scheme; replaces the four single-scheme apps). */
  ledgerHybridSigner?(transport: LedgerTransport, scheme: Scheme, opts?: HybridLedgerOptions): HybridDeviceSigner;
  /** BIP-39 seed (64 B) of a seed phrase, no passphrase. */
  mnemonicToBip39Seed?(mnemonic: string): Uint8Array;
  /**
   * Key seed of the HybridSigner Ledger app for `scheme` on `path` (32 B ML-DSA / Falcon, 48 B SHRINCS family): the
   * software signer then holds the SAME key as a Ledger restored with the same seed phrase.
   */
  hybridSoftSeed?(bip39Seed: Uint8Array, scheme: Exclude<Scheme, "hss">, path?: string): Uint8Array;
  /** Software signer with the HybridSigner key (Falcon: the device keygen and signer compiled to WebAssembly). */
  hybridSoftSigner?(bip39Seed: Uint8Array, scheme: "mldsa65" | "mldsa65p" | "falcon1024", opts?: { path?: string }): Promise<PQSigner>;
  /** compact ML-DSA-65 key for ZKNOX_mldsa_wire, sent instead of the 38,112-byte expanded key */
  mldsa65WirePk?(rawPk: Uint8Array, blocks?: number): Uint8Array;
  /** the same for ZKNOX_mldsa_wire4x (another field order) */
  mldsa65Wire4xPk?(rawPk: Uint8Array): Uint8Array;
  mldsa65pCompile?(rawPk: Uint8Array, layout: Mldsa65pLayout): Promise<Mldsa65pPrograms>;
  mldsa65pRoot?(c: Mldsa65pPrograms, children: readonly string[]): Uint8Array;
  toVerifierPk(scheme: Scheme, rawPk: Uint8Array): Uint8Array;
  toVerifierSig(scheme: Scheme, rawSig: Uint8Array): Uint8Array;
  pkHash(verifierPk: Uint8Array): Hex;
}

export interface HybridLedgerOptions {
  path?: string;
  depth?: number;
  stateless?: boolean;
  onConfirmationRequest?: (what: "keygen" | "sign") => void;
  onStep?: (done: number, total: number, job: "keygen" | "renew") => void;
}
/** PQ_GET_INFO of HybridSigner. */
export interface HybridInfo {
  keyState: number;
  flags: number;
  exhausted: boolean;
  next: number;
  capacity: number;
  done: number;
  total: number;
  pkLen: number;
  sigMax: number;
}
export type HybridDeviceSigner = PQSigner & { info(): Promise<HybridInfo>; remaining(): Promise<number> };

export interface ShrincsStructure {
  shape: 0 | 1;
  depth: number;
}
export interface ShrincsStateStore {
  load(): Promise<number | undefined> | number | undefined;
  save(next: number): Promise<void> | void;
}
export interface ShrincsDeviceInfo {
  ready: boolean;
  shape: number;
  depth: number;
  exhausted: boolean;
  nextCounter: number;
  capacity: number;
  publicKey: Uint8Array;
  fingerprint: string;
}
export interface HssStateStore {
  read(): Promise<number>;
  write(next: number): Promise<void>;
}
export interface HssDeviceStatus {
  state: number;
  stateName: string;
  q: number;
  jobDone: number;
  jobTotal: number;
  testKey: boolean;
}
export interface HssDeviceSigner extends PQSigner {
  remaining(): Promise<number>;
  status(): Promise<HssDeviceStatus>;
  keygen(opts?: { replace?: boolean }): Promise<Uint8Array>;
  finishJob(): Promise<void>;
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
  /** 48-byte keys: "shrincs" (default) or "ethshrincs" (the PROOF gas limit differs) */
  scheme?: Scheme;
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

/**
 * Gas-key 8141 route (devnet-1 public mempool): PROOF secp256k1 (gas key) | VERIFY execution and payment (account,
 * verifyGasKey() of PQGasGate) | SENDER executeRelayed(...), where the PQ signature is checked.
 */
export type BuildGasKeyFrameTxParams = Omit<BuildSponsoredPqFrameTxParams, "sponsor"> & { gasKey: Address; maxFeePerTx?: bigint };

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
  /** Gas-key route (optional: absent in older frametx builds). */
  buildGasKeyFrameTx?(p: BuildGasKeyFrameTxParams): FrameTx;
  /** Signs compute_sig_hash(tx) with the account's gas key and attaches v ‖ r ‖ s to the PROOF frame. */
  signGasKeyFrameTx?(tx: FrameTx, gasPrivateKey: Hex): Promise<{ tx: FrameTx; sigHash: Hex }>;
  /** Why a public devnet-1 node refuses the shape of `tx` (undefined: it does not). */
  publicMempoolRejection?(tx: FrameTx): string | undefined;
  /** Delegated 8141 account: onboarding of a fresh EOA (PROOF secp256k1 · VERIFY default code · SENDER set-delegate · SENDER initialize). */
  buildOnboardFrameTx?(p: BuildOnboardFrameTxParams): FrameTx;
  /** The EOA's secp256k1 signature of the sig hash (its only use: the key is disabled by the set-delegate). */
  signOnboardFrameTx?(tx: FrameTx, eoaPrivateKey: Hex): Promise<{ tx: FrameTx; sigHash: Hex }>;
}

export interface BuildOnboardFrameTxParams {
  chainId: bigint;
  account: Address;
  nonce: bigint;
  implementation: Address;
  scheme: Scheme;
  pkHash: Hex;
  relayVerifier: Address;
  proofVerifier: Address;
  fees: { maxPriorityFeePerGas: bigint; baseFeePerGas: bigint };
  /** adds a SENDER setGasKey frame (the implementation must be PQGasGate) */
  gasKey?: { key: Address; maxFeePerTx: bigint };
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
  kind?: "info" | "hash" | "warn" | "error" | "ok" | "json" | "link" | "secret";
  href?: string;
}
export type StepFn = (s: Step) => void;
