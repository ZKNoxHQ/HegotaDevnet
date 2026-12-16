/**
 * PQAccount frame transactions (SPEC §4):
 *
 *   frame 0  PROOF   target = proofVerifier  flags 0  data = pkHash(32) || 0x00*32 || verifierPk || verifierSig
 *   frame 1  VERIFY  target = null (sender)  flags 3  data = verify()          -> HASCLAIM + APPROVE(3)
 *   frame 2  SENDER  target = null (sender)  flags 0  data = execute(calls)
 *
 * msg = 0 means "the canonical signature hash", so the PQ signer signs computeSigHash(tx) (= TXPARAM(0x08)).
 * The proof is elided from that hash but its LENGTH is committed: build with the final sizes, sign, then attach.
 */
import { bytesToHex, concat, hexToBytes, keccak256, type Address, type Hex } from 'viem';
import {
  SCHEME_SIZES,
  encodeExecute,
  encodeVerify,
  schemeOfVerifierPk,
  type Call,
  type PQSigner,
  type Scheme,
} from './account.ts';
import {
  Mode,
  SIG_HASH_MSG,
  Scope,
  byteLength,
  computeSigHash,
  isProof,
  proofData,
  proofOf,
  validateStatic,
  type FrameTx,
} from './frametx.ts';
import { CPSB, checkTxGasCap, gasBreakdown, suggestMaxFee } from './gas.ts';

/**
 * Frame limits. A PROOF frame is charged its FULL limits.execution whatever the verifier uses, so its margin
 * is paid for: keep it tight once the verifier's gas is measured (see proofGasFromMeasured).
 */
/**
 * Execution gas of the PROOF-frame verifiers (contracts/src/proof: ZKNOX_dilithium65_proof,
 * ZKNOX_falcon1024_proof, Keccak-f[1600] inside the contract), the maximum over every valid test vector, measured
 * by forge (contracts/test/ProofVerifiers.t.sol, test_gas_max_over_all_vectors: vm.lastCallGas, the callee's
 * execution only). ML-DSA-65: 10 signatures (3 Ledger ECML, 1 relay, 6 SDK cross vectors), 1,105,259-1,109,561.
 * Falcon-1024: 13 signatures (6 noble, 1 relay, 6 SDK cross vectors), 982,398-990,372 (hash-to-point rejection
 * sampling makes it vary by a few thousand).
 */
export const PROOF_VERIFIER_GAS_MEASURED = { mldsa65: 1_109_561n, falcon1024: 990_372n } as Record<Scheme, bigint>;

export const DEFAULT_GAS = {
  /**
   * proofGasFromMeasured(PROOF_VERIFIER_GAS_MEASURED): +10% + 10k, which covers the cold access to the verifier
   * that the frame pays at entry (2,600). ML-DSA-65 1,230,517; Falcon-1024 1,099,409.
   */
  proof: {
    mldsa65: (PROOF_VERIFIER_GAS_MEASURED.mldsa65 * 110n) / 100n + 10_000n,
    falcon1024: (PROOF_VERIFIER_GAS_MEASURED.falcon1024 * 110n) / 100n + 10_000n,
  } as Record<Scheme, bigint>,
  /** verify(): delegation resolution + 3-4 cold SLOADs + HASCLAIM + APPROVE ~ 15k; x4 margin. */
  verify: 60_000n,
  /** execute(calls): base + per call (refunded if unused, only escrowed). */
  senderBase: 50_000n,
  senderPerCall: 100_000n,
  /** State gas of the SENDER frame: 2 new storage slots (64 B each) + 1 new account (120 B), at CPSB. */
  senderState: (2n * 64n + 120n) * CPSB,
} as const;

/** limits.execution for a PROOF frame from a measured verifier cost: +10% + 10k (cold access 2,600, margin). */
export const proofGasFromMeasured = (measured: bigint): bigint => (measured * 110n) / 100n + 10_000n;

export type BuildPqFrameTxParams = {
  chainId: bigint | number;
  sender: Address;
  nonce: bigint | number;
  fees: {
    maxPriorityFeePerGas: bigint;
    /** Total wei budget. If omitted, computed from baseFeePerGas with suggestMaxFee (2x base fee + tip). */
    maxFee?: bigint;
    baseFeePerGas?: bigint;
  };
  proofVerifier: Address;
  verifierPk: Hex;
  /** Byte length of verifierSig (fixed per scheme: 3309 ML-DSA-65, 2088 Falcon-1024). */
  sigLength: number;
  calls: readonly Call[];
  gas?: { proof?: bigint; verify?: bigint; sender?: bigint; senderState?: bigint; verifyState?: bigint };
  /** Encode the sender explicitly in VERIFY/SENDER targets (default null: same semantics, 40 bytes less). */
  explicitTargets?: boolean;
};

export function buildPqFrameTx(p: BuildPqFrameTxParams): FrameTx {
  const scheme = schemeOfVerifierPk(p.verifierPk);
  if (scheme && SCHEME_SIZES[scheme].verifierSig !== p.sigLength)
    throw new Error(`${scheme}: sigLength ${p.sigLength} != ${SCHEME_SIZES[scheme].verifierSig}`);
  const proofGas = p.gas?.proof ?? (scheme ? DEFAULT_GAS.proof[scheme] : undefined);
  if (proofGas === undefined) throw new Error('unknown verifierPk length: pass gas.proof explicitly');

  const key = keccak256(p.verifierPk); // pkHash
  const placeholder = concat([p.verifierPk, bytesToHex(new Uint8Array(p.sigLength))]);
  const target = p.explicitTargets ? p.sender : null;
  const tx: FrameTx = {
    chainId: BigInt(p.chainId),
    nonceKeys: [],
    nonce: BigInt(p.nonce),
    sender: p.sender,
    frames: [
      {
        mode: Mode.PROOF,
        flags: 0,
        target: p.proofVerifier,
        gasLimit: proofGas,
        stateGasLimit: 0n,
        value: 0n,
        data: proofData(key, SIG_HASH_MSG, placeholder),
      },
      {
        mode: Mode.VERIFY,
        flags: Scope.EXECUTION_AND_PAYMENT,
        target,
        gasLimit: p.gas?.verify ?? DEFAULT_GAS.verify,
        stateGasLimit: p.gas?.verifyState ?? 0n,
        value: 0n,
        data: encodeVerify(),
      },
      {
        mode: Mode.SENDER,
        flags: 0,
        target,
        gasLimit: p.gas?.sender ?? DEFAULT_GAS.senderBase + DEFAULT_GAS.senderPerCall * BigInt(p.calls.length),
        stateGasLimit: p.gas?.senderState ?? DEFAULT_GAS.senderState,
        value: 0n,
        data: encodeExecute(p.calls),
      },
    ],
    fees: { maxFee: p.fees.maxFee ?? 0n, maxPriorityFeePerGas: p.fees.maxPriorityFeePerGas },
    blobVersionedHashes: [],
  };
  if (p.fees.maxFee === undefined) {
    if (p.fees.baseFeePerGas === undefined) throw new Error('fees: give maxFee or baseFeePerGas');
    tx.fees.maxFee = suggestMaxFee(gasBreakdown(tx).maxGas, p.fees.baseFeePerGas, p.fees.maxPriorityFeePerGas);
  }
  validateStatic(tx);
  checkTxGasCap(tx);
  return tx;
}

/**
 * Puts `proof` (= verifierPk || verifierSig) into PROOF frame `proofIndex` (default: the first one).
 * Its length must equal the placeholder's, otherwise the signature hash would change.
 */
export function attachProof(tx: FrameTx, proof: Hex, proofIndex?: number): FrameTx {
  const i = proofIndex ?? tx.frames.findIndex(isProof);
  const f = tx.frames[i];
  if (!f || !isProof(f)) throw new Error(`frame ${i} is not a PROOF frame`);
  const expected = byteLength(proofOf(f));
  if (byteLength(proof) !== expected)
    throw new Error(`proof is ${byteLength(proof)} bytes, the signed length is ${expected}`);
  const before = computeSigHash(tx);
  const frames = tx.frames.map((g, j) => (j === i ? { ...g, data: concat([f.data.slice(0, 2 + 128) as Hex, proof]) } : g));
  const out: FrameTx = { ...tx, frames };
  if (computeSigHash(out) !== before) throw new Error('internal: attachProof changed the signature hash');
  return out;
}

/**
 * Convenience: sign computeSigHash(tx) with a §3 PQSigner and attach verifierPk || toVerifierSig(rawSig).
 * `toVerifierSig` is @pqh/sdk's (passed in so that this package does not depend on the SDK at runtime).
 */
export async function signPqFrameTx(
  tx: FrameTx,
  signer: PQSigner,
  verifierPk: Hex,
  toVerifierSig: (scheme: Scheme, rawSig: Uint8Array) => Uint8Array,
): Promise<{ tx: FrameTx; sigHash: Hex }> {
  const sigHash = computeSigHash(tx);
  const raw = await signer.signHash(hexToBytes(sigHash));
  const verifierSig = bytesToHex(toVerifierSig(signer.scheme, raw));
  return { tx: attachProof(tx, concat([verifierPk, verifierSig])), sigHash };
}
