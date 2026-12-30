/**
 * EIP-8141 @ 19ca3abf (hegota-devnet-1) §Gas Accounting: intrinsic gas, EIP-7976 calldata floor, max_gas, fee budget.
 * Everything here depends only on fields the signature hash commits to (proof bytes are priced by length),
 * so it can be computed with a placeholder proof of the final length, before signing.
 */
import { toRlp, type Hex } from 'viem';
import { byteLength, claimOf, frameItem, isProof, LEANSPHINCS_VERIFIER, proofOf, SECP256K1_VERIFIER, type Frame, type FrameTx } from './frametx.ts';

export const FRAME_TX_INTRINSIC_COST = 12_000n;
export const FRAME_TX_PER_FRAME_COST = 475n;
export const TX_VALUE_COST = 6_000n;
export const STANDARD_TOKEN_COST = 4n;
export const FLOOR_GAS_PER_BYTE = 64n; // TOTAL_COST_FLOOR_PER_TOKEN (16) * 4
/** Floor per proof byte of a PROOF frame whose explicit target is a protocol verifier (secp256k1, leanSPHINCS). */
export const PROOF_FLOOR_GAS_PER_BYTE = 48n;
export const TX_MAX_GAS_LIMIT = 16_777_216n; // EIP-7825
export const TX_MAX_TOTAL_GAS_LIMIT = 4_294_967_295n; // EIP-8037, execution + state
export const GAS_PER_BLOB = 131_072n;
/** EIP-8037 cost per state byte; a new storage slot is 64 state bytes, a new account 120. */
export const CPSB = 1_530n;
/** Public mempool policy (not consensus): sum of the validation prefix's limits.execution, PROOF frames included. */
export const MAX_VERIFY_GAS = 100_000n;
export const MAX_VERIFY_STATE_GAS = 500_000n;

/** EIP-7976 tokens: zero byte = 1, non-zero byte = 4. */
export function tokensIn(data: Hex): bigint {
  let t = 0n;
  for (let i = 2; i < data.length; i += 2) t += data.slice(i, i + 2) === '00' ? 1n : 4n;
  return t;
}

export const floorTokensIn = (data: Hex): bigint => 4n * BigInt(byteLength(data));

export type GasBreakdown = {
  /** frame_tx_intrinsic_gas */
  intrinsic: bigint;
  sumExecution: bigint;
  sumState: bigint;
  /** standard_gas_limit = intrinsic + Σexecution + Σstate */
  standard: bigint;
  /** Σ len(rlp(frame)), frames as in the payload (proof bytes included) */
  contentBytes: bigint;
  /** proof bytes billed 48 instead of 64 in the floor (protocol verifiers only) */
  protocolProofBytes: bigint;
  /** calldata_floor_gas = 12000 + 64 * (content_bytes - protocol_proof_bytes) + 48 * protocol_proof_bytes */
  calldataFloor: bigint;
  /** max_gas = max(standard, floor + Σstate) */
  maxGas: bigint;
  /** max(intrinsic + Σexecution, floor): must be <= TX_MAX_GAS_LIMIT */
  executionReservation: bigint;
  /** true when the EIP-7976 floor, not the frames' limits, sets max_gas */
  floorBinds: boolean;
};

/** Proof bytes priced at PROOF_FLOOR_GAS_PER_BYTE: 0 for a contract verifier (ours) and for every other frame. */
export function protocolProofBytesOf(f: Frame): bigint {
  const t = f.target?.toLowerCase();
  return isProof(f) && (t === SECP256K1_VERIFIER || t === LEANSPHINCS_VERIFIER) ? BigInt(byteLength(proofOf(f))) : 0n;
}

export function gasBreakdown(tx: FrameTx): GasBreakdown {
  const sender = tx.sender.toLowerCase();
  let dataTokens = 0n;
  let valueCost = 0n;
  let contentBytes = 0n;
  let protocolProofBytes = 0n;
  let sumExecution = 0n;
  let sumState = 0n;
  for (const f of tx.frames) {
    dataTokens += isProof(f) ? tokensIn(claimOf(f)) + floorTokensIn(proofOf(f)) : tokensIn(f.data);
    if (f.value > 0n && f.target !== null && f.target.toLowerCase() !== sender) valueCost += TX_VALUE_COST;
    contentBytes += BigInt(byteLength(toRlp(frameItem(f) as never)));
    protocolProofBytes += protocolProofBytesOf(f);
    sumExecution += f.gasLimit;
    sumState += f.stateGasLimit;
  }
  const intrinsic =
    FRAME_TX_INTRINSIC_COST +
    BigInt(tx.frames.length) * FRAME_TX_PER_FRAME_COST +
    STANDARD_TOKEN_COST * dataTokens +
    valueCost;
  const standard = intrinsic + sumExecution + sumState;
  const calldataFloor =
    FRAME_TX_INTRINSIC_COST + FLOOR_GAS_PER_BYTE * (contentBytes - protocolProofBytes) + PROOF_FLOOR_GAS_PER_BYTE * protocolProofBytes;
  const maxGas = standard > calldataFloor + sumState ? standard : calldataFloor + sumState;
  const execStd = intrinsic + sumExecution;
  const executionReservation = execStd > calldataFloor ? execStd : calldataFloor;
  return {
    intrinsic,
    sumExecution,
    sumState,
    standard,
    contentBytes,
    protocolProofBytes,
    calldataFloor,
    maxGas,
    executionReservation,
    floorBinds: calldataFloor + sumState > standard,
  };
}

export const maxGas = (tx: FrameTx): bigint => gasBreakdown(tx).maxGas;

/** Throws if max(intrinsic + Σexecution, floor) exceeds the EIP-7825 cap, or max_gas the EIP-8037 one (consensus). */
export function checkTxGasCap(tx: FrameTx): void {
  const { executionReservation, maxGas: total } = gasBreakdown(tx);
  if (total > TX_MAX_TOTAL_GAS_LIMIT) throw new Error(`max_gas ${total} > TX_MAX_TOTAL_GAS_LIMIT ${TX_MAX_TOTAL_GAS_LIMIT}`);
  if (executionReservation > TX_MAX_GAS_LIMIT)
    throw new Error(`execution reservation ${executionReservation} > TX_MAX_GAS_LIMIT ${TX_MAX_GAS_LIMIT}`);
}

/**
 * max_fee is a TOTAL wei budget. The tx is invalid if max_fee < max_gas * base_fee (+ blob gas).
 * Default: max_gas * (2 * baseFee + tip), like EIP-1559 wallets (survives ~6 full blocks of +12.5%).
 * The payer escrows min(max_fee, required + tip*max_gas) and is refunded the unused part.
 */
export function suggestMaxFee(
  maxGasValue: bigint,
  baseFeePerGas: bigint,
  maxPriorityFeePerGas: bigint,
  opts: { baseFeeMultiplier?: bigint; blobCount?: number; blobBaseFee?: bigint } = {},
): bigint {
  const mult = opts.baseFeeMultiplier ?? 2n;
  const blobGas = BigInt(opts.blobCount ?? 0) * GAS_PER_BLOB;
  return maxGasValue * (mult * baseFeePerGas + maxPriorityFeePerGas) + blobGas * (opts.blobBaseFee ?? 0n) * mult;
}

/** EIP-8141 §Fee budget, for display: what the payer escrows at a given base fee. */
export function maxCost(tx: FrameTx, baseFeePerGas: bigint, blobBaseFee = 0n): bigint {
  const g = maxGas(tx);
  const required = g * baseFeePerGas + BigInt(tx.blobVersionedHashes.length) * GAS_PER_BLOB * blobBaseFee;
  if (tx.fees.maxFee < required) throw new Error(`max_fee ${tx.fees.maxFee} < required ${required}`);
  const tipCap = tx.fees.maxPriorityFeePerGas * g;
  const slack = tx.fees.maxFee - required;
  return required + (tipCap < slack ? tipCap : slack);
}

/**
 * Sum of limits.execution over the validation prefix (the frames up to and including the first VERIFY frame
 * whose flags carry APPROVE_PAYMENT), PROOF frames included. Public mempools reject the tx if it exceeds
 * MAX_VERIFY_GAS (geth: "frame validation prefix exceeds gas limit"; ethrex: "...exceed MAX_VERIFY_GAS").
 */
export function validationPrefixGas(tx: FrameTx): { execution: bigint; state: bigint; endIndex: number } {
  let execution = 0n;
  let state = 0n;
  for (let i = 0; i < tx.frames.length; i++) {
    const f = tx.frames[i];
    execution += f.gasLimit;
    state += f.stateGasLimit;
    if (f.mode === 1 && f.flags & 1) return { execution, state, endIndex: i };
  }
  return { execution, state, endIndex: -1 };
}
