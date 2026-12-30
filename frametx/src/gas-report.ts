/**
 * Exact gas decomposition of the transactions our e2e scripts send, reconciled against the receipt.
 *
 * Pure functions only (no RPC): the RPC side lives in scripts/lib/gas-report.ts. Everything is bigint.
 *
 * Specs (hegota-devnet-1 = Amsterdam + Hegota):
 *  - classic tx (type 2 / 4): EIP-2780 intrinsic (12,000 base, 3,000 cold recipient, 6,000 value, 12,000
 *    CREATE_ACCESS, 7,816 per authorization), calldata at 4 / 16 gas per zero / non-zero byte (EIP-2028), initcode
 *    words (EIP-3860), access lists (EIP-2930 + EIP-7981 data surcharge 64 gas/byte), EIP-7976 floor
 *    `base + 64 * (calldata bytes + access-list bytes)` with the EIP-2780 base (sender + recipient + value, or
 *    CREATE_ACCESS), EIP-8037 state gas (CPSB = 1,530 per state byte: 64 per new slot, 120 per new account, the
 *    code length for a deposit, 23 per new delegation indicator), EIP-3529 refund (cap gas/5).
 *    Payer's gas (receipt): max(intrinsic + execution + state - refund, floor)  (EIP-8037 §Transaction gas used:
 *    for a classic tx the floor is compared with the TOTAL, state included).
 *  - frame tx (type 0x06): EIP-8141 @ 19ca3abf §Gas Accounting. Intrinsic = 12,000 + 475 per frame + 6,000 per
 *    value-carrying frame to another account + 4 * tokens (frame data weighted, PROOF proof uniform at 4 tokens per
 *    byte). Floor = 12,000 + 64 * Σ len(rlp(frame)), the
 *    proof bytes of an explicit protocol verifier at 48. A PROOF frame is charged its full limits.execution.
 *    gas_used = max(intrinsic + Σ exec + Σ state - refund - Σ state, floor) + Σ state  (the floor is compared with
 *    the EXECUTION part only; state gas never absorbs into it).
 */
import { toRlp, type Address, type Hex } from 'viem';
import { byteLength, claimOf, frameItem, isProof, LEANSPHINCS_VERIFIER, Mode, proofOf, SECP256K1_VERIFIER, type FrameTx } from './frametx.ts';
import { CPSB, floorTokensIn, gasBreakdown, tokensIn } from './gas.ts';

/** The constants used, written into every JSON report. */
export const GAS_CONSTANTS = {
  // EIP-2780 / EIP-8038 (Amsterdam)
  TX_BASE_COST: 12_000n,
  COLD_ACCOUNT_ACCESS: 3_000n,
  WARM_ACCESS: 100n,
  TX_VALUE_COST: 6_000n,
  CREATE_ACCESS: 12_000n,
  ACCOUNT_WRITE: 9_000n,
  EXECUTION_PER_AUTH_BASE_COST: 7_816n,
  // EIP-2028 / EIP-2930 / EIP-7981 / EIP-3860
  CALLDATA_ZERO_BYTE: 4n,
  CALLDATA_NONZERO_BYTE: 16n,
  ACCESS_LIST_ADDRESS_COST: 2_400n,
  ACCESS_LIST_STORAGE_KEY_COST: 1_900n,
  INITCODE_WORD_COST: 2n,
  // EIP-7623 / EIP-7976
  STANDARD_TOKEN_COST: 4n,
  TOTAL_COST_FLOOR_PER_TOKEN: 16n,
  FLOOR_GAS_PER_BYTE: 64n,
  // EIP-3529
  MAX_REFUND_QUOTIENT: 5n,
  // EIP-8037
  CPSB,
  STATE_BYTES_PER_STORAGE_SET: 64n,
  STATE_BYTES_PER_NEW_ACCOUNT: 120n,
  STATE_BYTES_PER_AUTH_BASE: 23n,
  // EIP-8141
  FRAME_TX_INTRINSIC_COST: 12_000n,
  FRAME_TX_PER_FRAME_COST: 475n,
  SECP256K1_VERIFIER_GAS: 3_000n,
  LEANSPHINCS_VERIFIER_GAS: 23_500n,
} as const;
const C = GAS_CONSTANTS;

/** A measured value and how it was obtained (shown in the tables and the JSON). */
export type Measured = { value: bigint; method: string };

const max = (a: bigint, b: bigint) => (a > b ? a : b);
const bytesOf = (h: Hex) => byteLength(h);

function zeroBytes(data: Hex): number {
  let z = 0;
  for (let i = 2; i < data.length; i += 2) if (data.slice(i, i + 2) === '00') z++;
  return z;
}

// ======================================================================== classic transactions

export type AccessListEntry = { address: Address; storageKeys: Hex[] };

/** The fields of a type 0/1/2/4 transaction that intrinsic gas depends on. `to = null` is a contract creation. */
export type ClassicTx = {
  type: number;
  from: Address;
  to: Address | null;
  value: bigint;
  input: Hex;
  accessList?: AccessListEntry[];
  authorizationCount?: number;
  gas?: bigint;
};

export type ClassicIntrinsic = {
  base: bigint;
  /** cold recipient access (3,000), or CREATE_ACCESS (12,000) for a creation; 0 for a self-transfer */
  recipient: bigint;
  /** TX_VALUE_COST if value > 0 to another account (not for a creation) */
  value: bigint;
  /** 4 per zero byte, 16 per non-zero byte */
  calldata: bigint;
  calldataBytes: number;
  calldataZeroBytes: number;
  /** EIP-3860: 2 per 32-byte word of initcode (creation only) */
  initcodeWords: bigint;
  /** EIP-2930: 2,400 per address + 1,900 per key */
  accessList: bigint;
  /** EIP-7981: 64 gas per access-list byte (20 per address, 32 per key) */
  accessListData: bigint;
  /** EIP-2780: 7,816 per authorization (runtime charges come later) */
  authorizations: bigint;
  authorizationCount: number;
  total: bigint;
};

function recipientCharges(tx: ClassicTx): { recipient: bigint; value: bigint } {
  if (tx.to === null) return { recipient: C.CREATE_ACCESS, value: 0n };
  if (tx.to.toLowerCase() === tx.from.toLowerCase()) return { recipient: 0n, value: 0n };
  return { recipient: C.COLD_ACCOUNT_ACCESS, value: tx.value > 0n ? C.TX_VALUE_COST : 0n };
}

const accessListBytes = (al: AccessListEntry[] = []) =>
  al.reduce((a, e) => a + 20n + 32n * BigInt(e.storageKeys.length), 0n);

export function classicIntrinsic(tx: ClassicTx): ClassicIntrinsic {
  const n = bytesOf(tx.input);
  const z = zeroBytes(tx.input);
  const calldata = BigInt(z) * C.CALLDATA_ZERO_BYTE + BigInt(n - z) * C.CALLDATA_NONZERO_BYTE;
  const { recipient, value } = recipientCharges(tx);
  const initcodeWords = tx.to === null ? C.INITCODE_WORD_COST * BigInt(Math.ceil(n / 32)) : 0n;
  const al = tx.accessList ?? [];
  const accessList = al.reduce(
    (a, e) => a + C.ACCESS_LIST_ADDRESS_COST + C.ACCESS_LIST_STORAGE_KEY_COST * BigInt(e.storageKeys.length),
    0n,
  );
  const accessListData = C.FLOOR_GAS_PER_BYTE * accessListBytes(al);
  const authorizationCount = tx.authorizationCount ?? 0;
  const authorizations = C.EXECUTION_PER_AUTH_BASE_COST * BigInt(authorizationCount);
  const base = C.TX_BASE_COST;
  return {
    base,
    recipient,
    value,
    calldata,
    calldataBytes: n,
    calldataZeroBytes: z,
    initcodeWords,
    accessList,
    accessListData,
    authorizations,
    authorizationCount,
    total: base + recipient + value + calldata + initcodeWords + accessList + accessListData + authorizations,
  };
}

export type ClassicFloor = {
  /** EIP-2780 base under the floor: sender + recipient + value (no authorization, no initcode words) */
  base: bigint;
  /** 64 gas per calldata byte (zero or not) */
  data: bigint;
  /** EIP-7981: access-list bytes fold into the floor tokens */
  accessListData: bigint;
  total: bigint;
};

export function classicFloor(tx: ClassicTx): ClassicFloor {
  const { recipient, value } = recipientCharges(tx);
  const base = C.TX_BASE_COST + recipient + value;
  const data = C.FLOOR_GAS_PER_BYTE * BigInt(bytesOf(tx.input));
  const accessListData = C.FLOOR_GAS_PER_BYTE * accessListBytes(tx.accessList);
  return { base, data, accessListData, total: base + data + accessListData };
}

// ------------------------------------------------------------------------ state gas from a prestate diff

/** geth / ethrex prestateTracer, diffMode: only the touched fields, `post` omits unchanged ones. */
export type PrestateAccount = { balance?: Hex; nonce?: number | Hex; code?: Hex; codeHash?: Hex; storage?: Record<Hex, Hex> };
export type PrestateDiff = { pre: Record<string, PrestateAccount>; post: Record<string, PrestateAccount> };

export type StateGasDetail = {
  newAccounts: Address[];
  newSlots: { address: Address; slot: Hex }[];
  codeDeposits: { address: Address; bytes: number }[];
  /** 0xef0100 || address written on an account that had no code (EIP-7702) */
  newDelegations: Address[];
  /** slots non-zero before and zero after (no state-gas change under EIP-8037; a refund may apply) */
  clearedSlots: number;
  stateBytes: bigint;
  gas: bigint;
};

const isZeroWord = (v: Hex | undefined) => v === undefined || /^0x0*$/.test(v);
const nonzeroQty = (v: unknown) => v !== undefined && v !== null && BigInt(v as never) !== 0n;
const hasCode = (c: Hex | undefined) => c !== undefined && c.length > 2;

function existsIn(a: PrestateAccount | undefined): boolean {
  return !!a && (nonzeroQty(a.balance) || nonzeroQty(a.nonce) || hasCode(a.code));
}

/**
 * EIP-8037 state gas of a classic transaction, from its prestate diff. `ignore`: addresses whose changes are not
 * charged to the tx (the block's fee recipient, credited outside the EVM).
 */
export function stateGasFromPrestateDiff(diff: PrestateDiff, ignore: string[] = []): StateGasDetail {
  const skip = new Set(ignore.map((a) => a.toLowerCase()));
  const pre = Object.fromEntries(Object.entries(diff.pre ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const out: StateGasDetail = { newAccounts: [], newSlots: [], codeDeposits: [], newDelegations: [], clearedSlots: 0, stateBytes: 0n, gas: 0n };
  for (const [addrRaw, post] of Object.entries(diff.post ?? {})) {
    const addr = addrRaw.toLowerCase() as Address;
    if (skip.has(addr)) continue;
    const before = pre[addr];
    const merged: PrestateAccount = { ...before, ...post };
    if (!existsIn(before) && existsIn(merged)) out.newAccounts.push(addr);
    if (!hasCode(before?.code) && hasCode(post.code)) {
      const n = bytesOf(post.code!);
      if (n === 23 && post.code!.toLowerCase().startsWith('0xef0100')) out.newDelegations.push(addr);
      else out.codeDeposits.push({ address: addr, bytes: n });
    }
    for (const [slot, v] of Object.entries(post.storage ?? {})) {
      const was = before?.storage?.[slot as Hex];
      if (isZeroWord(was) && !isZeroWord(v)) out.newSlots.push({ address: addr, slot: slot as Hex });
    }
  }
  // cleared slots (diffMode keeps only changed slots in `pre`): non-zero before, zero or omitted after
  const postLc = Object.fromEntries(Object.entries(diff.post ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  for (const [addr, before] of Object.entries(pre)) {
    if (skip.has(addr)) continue;
    for (const [slot, v] of Object.entries(before.storage ?? {}))
      if (!isZeroWord(v) && isZeroWord(postLc[addr]?.storage?.[slot as Hex])) out.clearedSlots++;
  }
  out.stateBytes =
    C.STATE_BYTES_PER_NEW_ACCOUNT * BigInt(out.newAccounts.length) +
    C.STATE_BYTES_PER_STORAGE_SET * BigInt(out.newSlots.length) +
    out.codeDeposits.reduce((a, d) => a + BigInt(d.bytes), 0n) +
    C.STATE_BYTES_PER_AUTH_BASE * BigInt(out.newDelegations.length);
  out.gas = out.stateBytes * C.CPSB;
  return out;
}

// ------------------------------------------------------------------------ classic reconciliation

export type Reconciliation = {
  /** 'exacte': independent components sum to the receipt; 'écart': they do not; 'déduite': the EVM execution is
   * the receipt minus the other components (no independent check); 'plancher': the receipt equals the computed
   * floor (exact check of the floor; execution only bounded). */
  status: 'exacte' | 'écart' | 'déduite' | 'plancher';
  /** receipt - Σ components (0 when exact) */
  gap: bigint;
  sum: bigint;
  receipt: bigint;
  note?: string;
};

export type ClassicBreakdown = {
  kind: 'classic';
  intrinsic: ClassicIntrinsic;
  floor: ClassicFloor;
  /** EVM execution (execution gas only, state excluded, before refund) */
  execution: Measured;
  state: Measured & { detail?: StateGasDetail };
  refund: Measured;
  /** what the floor adds on top of intrinsic + execution + state - refund (0 if it does not bind) */
  floorTopUp: bigint;
  floorBinds: boolean;
  reconciliation: Reconciliation;
};

export type ClassicInputs = {
  tx: ClassicTx;
  gasUsed: bigint;
  state: Measured & { detail?: StateGasDetail };
  /** EIP-3529 refund, if known (client trace) */
  refund?: Measured;
  /**
   * Gas consumed by the top-level call measured independently (eth_call meter): EVM execution + the state gas the
   * call charged (state charges draw from gas_left when there is no reservoir). Absent: execution is deduced.
   */
  callGas?: Measured;
};

export function reconcileClassic(p: ClassicInputs): ClassicBreakdown {
  const intrinsic = classicIntrinsic(p.tx);
  const floor = classicFloor(p.tx);
  const refund = p.refund ?? { value: 0n, method: 'supposé nul (non mesuré)' };
  const state = p.state;
  if (p.callGas) {
    const execution = { value: p.callGas.value - state.value, method: `${p.callGas.method} − state gas` };
    const beforeRefund = intrinsic.total + p.callGas.value;
    const applied = refund.value < beforeRefund / C.MAX_REFUND_QUOTIENT ? refund.value : beforeRefund / C.MAX_REFUND_QUOTIENT;
    const afterRefund = beforeRefund - applied;
    const floorBinds = floor.total > afterRefund;
    const floorTopUp = floorBinds ? floor.total - afterRefund : 0n;
    const sum = afterRefund + floorTopUp;
    const gap = p.gasUsed - sum;
    return {
      kind: 'classic',
      intrinsic,
      floor,
      execution,
      state,
      refund: { value: applied, method: refund.method },
      floorTopUp,
      floorBinds,
      reconciliation: {
        status: gap === 0n ? 'exacte' : 'écart',
        gap,
        sum,
        receipt: p.gasUsed,
        note:
          gap !== 0n
            ? 'Σ composantes mesurées indépendamment ≠ gasUsed du reçu'
            : floorBinds
              ? 'plancher contraignant : le reçu égale le plancher calculé ; l’exécution mesurée est absorbée (sa valeur n’est pas vérifiée par le reçu)'
              : undefined,
      },
    };
  }
  // no independent execution measure
  if (p.gasUsed === floor.total) {
    const maxExec = p.gasUsed + refund.value - intrinsic.total - state.value;
    return {
      kind: 'classic',
      intrinsic,
      floor,
      execution: { value: maxExec < 0n ? 0n : maxExec, method: 'non séparable : le reçu égale le plancher (valeur = borne haute)' },
      state,
      refund,
      floorTopUp: 0n,
      floorBinds: true,
      reconciliation: {
        status: 'plancher',
        gap: 0n,
        sum: floor.total,
        receipt: p.gasUsed,
        note: 'gasUsed = plancher EIP-7976 calculé (vérification exacte du plancher) ; exécution non mesurée',
      },
    };
  }
  const exec = p.gasUsed + refund.value - intrinsic.total - state.value;
  const sum = intrinsic.total + exec + state.value - refund.value;
  return {
    kind: 'classic',
    intrinsic,
    floor,
    execution: { value: exec, method: 'déduite : reçu − intrinsèque − state + refund' },
    state,
    refund,
    floorTopUp: 0n,
    floorBinds: false,
    reconciliation: {
      status: exec < 0n || p.gasUsed < floor.total ? 'écart' : 'déduite',
      gap: p.gasUsed - sum,
      sum,
      receipt: p.gasUsed,
      note:
        exec < 0n
          ? `exécution déduite négative (${exec}) : intrinsèque ou state gas surestimé`
          : p.gasUsed < floor.total
            ? `reçu ${p.gasUsed} sous le plancher calculé ${floor.total}`
            : 'exécution déduite du reçu (pas de mesure indépendante)',
    },
  };
}

// ======================================================================== frame transactions (0x06)

export type FrameIntrinsicDetail = {
  base: bigint;
  perFrame: bigint;
  frameCount: number;
  value: bigint;
  /** frame data at the weighted rate (4 * tokens_in), PROOF claims included */
  dataWeighted: bigint;
  /** PROOF proofs at the uniform rate (4 * 4 per byte) */
  proofUniform: bigint;
  perFrameData: { index: number; weighted: bigint; uniform: bigint; bytes: number }[];
  total: bigint;
};

export function frameIntrinsicDetail(tx: FrameTx): FrameIntrinsicDetail {
  const sender = tx.sender.toLowerCase();
  let value = 0n;
  let dataWeighted = 0n;
  let proofUniform = 0n;
  const perFrameData: FrameIntrinsicDetail['perFrameData'] = [];
  tx.frames.forEach((f, index) => {
    if (f.value > 0n && f.target !== null && f.target.toLowerCase() !== sender) value += C.TX_VALUE_COST;
    const weighted = C.STANDARD_TOKEN_COST * (isProof(f) ? tokensIn(claimOf(f)) : tokensIn(f.data));
    const uniform = isProof(f) ? C.STANDARD_TOKEN_COST * floorTokensIn(proofOf(f)) : 0n;
    dataWeighted += weighted;
    proofUniform += uniform;
    perFrameData.push({ index, weighted, uniform, bytes: bytesOf(f.data) });
  });
  const base = C.FRAME_TX_INTRINSIC_COST;
  const perFrame = C.FRAME_TX_PER_FRAME_COST * BigInt(tx.frames.length);
  const total = base + perFrame + value + dataWeighted + proofUniform;
  const check = gasBreakdown(tx).intrinsic;
  if (check !== total) throw new Error(`internal: frame intrinsic ${total} != gasBreakdown ${check}`);
  return { base, perFrame, frameCount: tx.frames.length, value, dataWeighted, proofUniform, perFrameData, total };
}

export type FrameReceiptGas = { status?: number; execution?: bigint; state?: bigint };

export type FrameLine = {
  index: number;
  mode: 'DEFAULT' | 'VERIFY' | 'SENDER' | 'PROOF' | string;
  flags: number;
  label?: string;
  status?: number;
  limitExecution: bigint;
  limitState: bigint;
  /** frame receipt gas_used.execution (what is billed: a PROOF frame reports its full limit) */
  executionBilled: bigint;
  /** what the frame actually consumed, if known (PROOF: entry access + verifier, measured or from the table) */
  executionConsumed?: Measured;
  state: bigint;
  unusedExecution: bigint;
  unusedState: bigint;
  /** gas_used.content bytes of the frame (len(rlp(frame))), for the floor */
  rlpBytes: number;
};

export type FrameBreakdown = {
  kind: 'frame';
  intrinsic: FrameIntrinsicDetail;
  floor: { base: bigint; contentBytes: bigint; data: bigint; total: bigint };
  frames: FrameLine[];
  sumExecution: bigint;
  sumState: bigint;
  /** standard_gas_limit and max_gas (reserved) */
  standardGasLimit: bigint;
  maxGas: bigint;
  unused: bigint;
  refund: Measured;
  /** max(... , floor) - (...) on the execution side */
  floorTopUp: bigint;
  floorBinds: boolean;
  reconciliation: Reconciliation;
  warnings: string[];
};

/**
 * EIP-8141 §Transaction settlement, from the intrinsic gas, the floor, and each frame's limits and receipt:
 *   gas_used_before_refund = standard_gas_limit - tx_unused_gas = intrinsic + Σ exec + Σ state
 *   tx_execution_gas = max(before - refund - Σ state, calldata_floor) ; gas_used = tx_execution_gas + Σ state
 */
export function settleFrameGas(p: {
  intrinsic: bigint;
  calldataFloor: bigint;
  frames: { limitExecution: bigint; limitState: bigint; execution: bigint; state: bigint }[];
  refund?: Measured;
}) {
  const sumLimits = p.frames.reduce((a, f) => a + f.limitExecution + f.limitState, 0n);
  const sumState = p.frames.reduce((a, f) => a + f.state, 0n);
  const sumExecution = p.frames.reduce((a, f) => a + f.execution, 0n);
  const sumLimitState = p.frames.reduce((a, f) => a + f.limitState, 0n);
  const standardGasLimit = p.intrinsic + sumLimits;
  const maxGas = max(standardGasLimit, p.calldataFloor + sumLimitState);
  const unused = sumLimits - sumExecution - sumState;
  const beforeRefund = standardGasLimit - unused;
  const cap = beforeRefund / C.MAX_REFUND_QUOTIENT;
  const refundIn = p.refund ?? { value: 0n, method: 'supposé nul (non mesuré)' };
  const refund = { value: refundIn.value < cap ? refundIn.value : cap, method: refundIn.method };
  const execSide = beforeRefund - refund.value - sumState;
  const floorBinds = p.calldataFloor > execSide;
  const floorTopUp = floorBinds ? p.calldataFloor - execSide : 0n;
  const expected = max(execSide, p.calldataFloor) + sumState;
  return { standardGasLimit, maxGas, sumExecution, sumState, unused, beforeRefund, cap, refund, floorBinds, floorTopUp, expected };
}

const MODE_NAMES: Record<number, string> = { [Mode.DEFAULT]: 'DEFAULT', [Mode.VERIFY]: 'VERIFY', [Mode.SENDER]: 'SENDER', [Mode.PROOF]: 'PROOF' };

/** Consumption of a PROOF frame whose verifier is a protocol verifier: warm entry access + the table's cost. */
export function protocolProofConsumption(target: Address | null): bigint | undefined {
  const t = target?.toLowerCase();
  if (t === SECP256K1_VERIFIER) return C.WARM_ACCESS + C.SECP256K1_VERIFIER_GAS;
  if (t === LEANSPHINCS_VERIFIER) return C.WARM_ACCESS + C.LEANSPHINCS_VERIFIER_GAS;
  return undefined;
}

export function reconcileFrame(
  tx: FrameTx,
  receipt: { gasUsed: bigint; frames: FrameReceiptGas[] },
  opts: { refund?: Measured; labels?: string[]; proofConsumed?: Record<number, Measured> } = {},
): FrameBreakdown {
  const warnings: string[] = [];
  const intrinsic = frameIntrinsicDetail(tx);
  const g = gasBreakdown(tx);
  if (receipt.frames.length !== tx.frames.length)
    warnings.push(`le reçu a ${receipt.frames.length} frame receipts pour ${tx.frames.length} frames`);
  const frames: FrameLine[] = tx.frames.map((f, index) => {
    const r = receipt.frames[index] ?? {};
    const executionBilled = r.execution ?? 0n;
    const state = r.state ?? 0n;
    if (isProof(f) && executionBilled !== f.gasLimit)
      warnings.push(`frame ${index} PROOF : gas_used.execution ${executionBilled} ≠ limits.execution ${f.gasLimit} (EIP-8141 : facturée à sa limite)`);
    if (executionBilled > f.gasLimit) warnings.push(`frame ${index} : exécution ${executionBilled} > limite ${f.gasLimit}`);
    if (state > f.stateGasLimit) warnings.push(`frame ${index} : state ${state} > limite ${f.stateGasLimit}`);
    let executionConsumed: Measured | undefined = opts.proofConsumed?.[index];
    if (!executionConsumed && isProof(f)) {
      const p = protocolProofConsumption(f.target);
      if (p !== undefined) executionConsumed = { value: p, method: 'table EIP-8141 : accès chaud 100 + coût du vérifieur protocolaire' };
    }
    if (!executionConsumed && !isProof(f)) executionConsumed = { value: executionBilled, method: 'frameReceipts (consommé = facturé hors PROOF)' };
    return {
      index,
      mode: MODE_NAMES[f.mode] ?? String(f.mode),
      flags: f.flags,
      label: opts.labels?.[index],
      status: r.status,
      limitExecution: f.gasLimit,
      limitState: f.stateGasLimit,
      executionBilled,
      executionConsumed,
      state,
      unusedExecution: f.gasLimit - executionBilled,
      unusedState: f.stateGasLimit - state,
      rlpBytes: bytesOf(toRlp(frameItem(f) as never)),
    };
  });
  const settled = settleFrameGas({
    intrinsic: intrinsic.total,
    calldataFloor: g.calldataFloor,
    frames: frames.map((f) => ({ limitExecution: f.limitExecution, limitState: f.limitState, execution: f.executionBilled, state: f.state })),
    refund: opts.refund,
  });
  const { sumExecution, sumState, unused, refund, floorTopUp, floorBinds, expected, cap } = settled;
  const gap = receipt.gasUsed - expected;
  let note: string | undefined;
  if (gap !== 0n) {
    note =
      gap < 0n && -gap <= cap && !opts.refund
        ? `reçu inférieur de ${-gap} au calcul sans refund : refund EIP-3529 non mesuré ? (plafond ${cap})`
        : 'Σ composantes (intrinsèque + frames + plancher − refund) ≠ gasUsed du reçu';
  }
  return {
    kind: 'frame',
    intrinsic,
    floor: { base: C.FRAME_TX_INTRINSIC_COST, contentBytes: g.contentBytes, data: g.calldataFloor - C.FRAME_TX_INTRINSIC_COST, total: g.calldataFloor },
    frames,
    sumExecution,
    sumState,
    standardGasLimit: g.standard,
    maxGas: g.maxGas,
    unused,
    refund,
    floorTopUp,
    floorBinds,
    reconciliation: { status: gap === 0n ? 'exacte' : 'écart', gap, sum: expected, receipt: receipt.gasUsed, note },
    warnings,
  };
}

// ======================================================================== eth_call gas meter

/** A code-less, precompile-free address used to calibrate the meter (a CALL that executes nothing). */
export const METER_EMPTY_TARGET: Address = '0x000000000000000000000000000000000000dEaD';

const OP = { PUSH1: 0x60, PUSH2: 0x61, PUSH3: 0x62, PUSH20: 0x73, CODECOPY: 0x39, MSTORE: 0x52, EXTCODESIZE: 0x3b, POP: 0x50, GAS: 0x5a, CALL: 0xf1, SWAP1: 0x90, SUB: 0x03, RETURN: 0xf3 } as const;

function pushN(n: 1 | 2 | 3 | 20, v: bigint | Hex): number[] {
  const hex = typeof v === 'string' ? v.slice(2).padStart(n * 2, '0') : v.toString(16).padStart(n * 2, '0');
  if (hex.length !== n * 2) throw new Error(`push${n}: value too large`);
  const op = n === 1 ? OP.PUSH1 : n === 2 ? OP.PUSH2 : n === 3 ? OP.PUSH3 : OP.PUSH20;
  const out: number[] = [op];
  for (let i = 0; i < hex.length; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16));
  return out;
}

/**
 * Initcode for an eth_call (no `to`): copies `payload` to memory, warms `target` and an empty address, then
 * measures with GAS the same CALL (value 0, same arguments) to the empty address and to `target`. The difference of
 * the two measurements is exactly the gas the call to `target` consumed (callee execution + any state gas it
 * charged + extra access costs on the caller's side such as a 7702 delegation resolution), the CALL's own overhead
 * cancelling out. Returns 128 bytes: return word, success, measured(target), measured(empty).
 */
export function meterInitcode(target: Address, payload: Hex, empty: Address = METER_EMPTY_TARGET): Hex {
  const len = BigInt(bytesOf(payload));
  if (len + 160n >= 1n << 24n) throw new Error('meter payload too large');
  const body = (P: bigint): number[] => {
    const call = (addr: Address) => [
      OP.GAS,
      ...pushN(1, 0x20n),
      ...pushN(3, len),
      ...pushN(3, len),
      ...pushN(1, 0n),
      ...pushN(1, 0n),
      ...pushN(20, addr),
      OP.GAS,
      OP.CALL,
      OP.GAS,
    ];
    return [
      ...pushN(3, len), ...pushN(2, P), ...pushN(1, 0n), OP.CODECOPY,
      ...pushN(1, 0n), ...pushN(3, len + 128n), OP.MSTORE,
      ...pushN(20, target), OP.EXTCODESIZE, OP.POP,
      ...pushN(20, empty), OP.EXTCODESIZE, OP.POP,
      ...call(empty), OP.SWAP1, OP.POP, OP.SWAP1, OP.SUB, // [de]
      ...call(target), // [de, g0, s, g1]
      OP.SWAP1, ...pushN(3, len + 32n), OP.MSTORE, // [de, g0, g1]
      OP.SWAP1, OP.SUB, ...pushN(3, len + 64n), OP.MSTORE, // [de]
      ...pushN(3, len + 96n), OP.MSTORE,
      ...pushN(1, 0x80n), ...pushN(3, len), OP.RETURN,
    ];
  };
  const P = BigInt(body(0n).length);
  const code = body(P);
  return `0x${code.map((b) => b.toString(16).padStart(2, '0')).join('')}${payload.slice(2)}` as Hex;
}

export type MeterResult = { success: boolean; returnWord: Hex; measured: bigint; calibration: bigint; callGas: bigint };

export function decodeMeterResult(ret: Hex): MeterResult {
  if (bytesOf(ret) !== 128) throw new Error(`meter: ${bytesOf(ret)} bytes returned, 128 expected`);
  const word = (i: number) => `0x${ret.slice(2 + i * 64, 2 + (i + 1) * 64)}` as Hex;
  const measured = BigInt(word(2));
  const calibration = BigInt(word(3));
  return { returnWord: word(0), success: BigInt(word(1)) === 1n, measured, calibration, callGas: measured - calibration };
}

// ======================================================================== JSON helpers

/** JSON.stringify with bigint as decimal strings. */
export const toJson = (x: unknown, space = 2) =>
  JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? v.toString() : v), space);
