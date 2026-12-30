/**
 * Sponsored PQ frame transaction ("8141 sponsorisée"): the PQ signature is checked in the execution body, and a
 * separate EOA approves the payment.
 *
 * hegota-devnet-1: valid in blocks, but NOT admitted by the public mempool any more (EIP-8141 @19ca3abf §Mempool: the
 * sender must approve execution and payment in one frame). It needs a node that accepts it locally or privately. The
 * route for the public RPC is the gas key (gaskey.ts).
 *
 *   frame 0  PROOF   flags 0  target 0x81a1 (SECP256K1_VERIFIER)
 *                    data = 0x2020 ‖ sponsor left-padded to 32 B ‖ 0x00×32 (= sig hash) ‖ v(1) ‖ r(32) ‖ s(32)
 *   frame 1  VERIFY  flags 2 (only_verify)  target ∅ = the PQ account   data = verifySponsored()
 *                    -> APPROVE(EXECUTION) iff every SENDER frame is executeRelayed(...) on the account
 *   frame 2  VERIFY  flags 1 (pay)          target = sponsor (EOA, no code: default code)   data = empty
 *                    -> default code: HASCLAIM(0x81a1, sponsor, sig hash) then APPROVE(PAYMENT); payer = sponsor
 *   frame 3  SENDER  flags 0  target ∅ = the PQ account   data = executeRelayed(calls, relayNonce, deadline, pk, sig)
 *                    -> the ERC-7913 verifier checks the PQ signature over the EIP-712 digest (no gas cap)
 *
 * Order of signatures: the PQ key signs the EIP-712 relayed digest first (it does not depend on the frame tx);
 * executeRelayed's calldata is in frame 3, which the sig hash covers; then the sponsor signs compute_sig_hash(tx)
 * with secp256k1 (raw hash, no EIP-191 prefix), and the 65-byte proof replaces the placeholder (same length, so
 * the sig hash does not change).
 *
 * Prefix shape: [proof, only_verify, pay]. devnet-0 mempools recognized it, devnet-1 ones do not.
 */
import {
  concat,
  encodeFunctionData,
  hexToBigInt,
  pad,
  parseSignature,
  recoverAddress,
  sliceHex,
  type Address,
  type Hex,
} from 'viem';
import { sign } from 'viem/accounts';
import {
  SCHEME_SIZES,
  sigLengthOk,
  encodeExecuteRelayed,
  pqAccountAbi,
  schemeOfVerifierPk,
  type Call,
  type Scheme,
} from './account.ts';
import {
  Mode,
  PROOF_CLAIM_LENGTH,
  SECP256K1_VERIFIER,
  SIG_HASH_MSG,
  Scope,
  computeSigHash,
  isProof,
  proofData,
  validateStatic,
  type FrameTx,
} from './frametx.ts';
import { CPSB, MAX_VERIFY_GAS, checkTxGasCap, gasBreakdown, suggestMaxFee, validationPrefixGas } from './gas.ts';
import { attachProof } from './pq.ts';

export const SECP256K1N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
/** EIP-8141 protocol verifier table: SECP256K1_VERIFIER gas cost. */
export const SECP256K1_VERIFIER_GAS = 3_000n;
/** v (1) ‖ r (32) ‖ s (32) */
export const SECP256K1_PROOF_LENGTH = 65;

export const encodeVerifySponsored = (): Hex => encodeFunctionData({ abi: sponsoredAbi, functionName: 'verifySponsored' });

export const sponsoredAbi = [
  ...pqAccountAbi,
  { type: 'function', name: 'verifySponsored', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  {
    type: 'error',
    name: 'SponsoredRejected',
    inputs: [
      { name: 'reason', type: 'uint256' },
      { name: 'frameIndex', type: 'uint256' },
    ],
  },
] as const;

/** reason codes of PQAccount.SponsoredRejected(reason, frameIndex) */
export const SPONSORED_REJECT_REASON: Record<number, string> = {
  1: 'the VERIFY frame of the account does not have flags = APPROVE_EXECUTION (2)',
  2: 'a SENDER frame targets another account',
  3: 'a SENDER frame does not call executeRelayed',
  4: 'no SENDER frame',
};

/**
 * Frame limits of the sponsored route. The validation prefix (frames 0-2) must stay <= MAX_VERIFY_GAS (100,000)
 * in DECLARED limits; Amsterdam access costs (EIP-8038): warm 100, cold account 3,000.
 *  - proof:  100 (warm entry: protocol verifiers are in a proof frame's own access set) + 3,000 (verifier table)
 *            = 3,100 minimum; a PROOF frame is charged its full limit, 4,000 leaves a 900 margin.
 *  - verify: the account's verifySponsored(): sender access (warm, 100), dispatch, DELEGATECALL to PQFrameOps
 *            (cold, 3,000), ~100 gas per frame of the loop, APPROVE. A few thousand; 7702-delegated accounts add
 *            the cold access to the delegate (3,000). 40,000, unused gas is refunded.
 *  - pay:    the sponsor's default code: cold access to the sponsor (3,000) and nothing else. 6,000.
 *  Prefix total 50,000 (half of MAX_VERIFY_GAS).
 *  - sender: executeRelayed, measured (forge, 2 calls) 1,059,228 ML-DSA-65 / 741,233 Falcon-1024 execution;
 *            ML-DSA-65 with a wire key ~1.25M (14 SHAKE128 blocks rebuilt on chain; the expanded key needs 1.06M);
 *            1,800,000 / 1,100,000 + 50,000 per call, refunded if unused.
 */
export const SPONSORED_GAS = {
  proof: 4_000n,
  verify: 40_000n,
  pay: 6_000n,
  /** shrincs: executeRelayed measured 184k (forge, 2 calls, stateful); stateless signatures ~0.45M more */
  sender: { mldsa65: 1_800_000n, falcon1024: 1_100_000n, shrincs: 800_000n, hss: 700_000n, mldsa65p: 1_300_000n, ethshrincs: 500_000n } as Record<Scheme, bigint>, // HSS: 327,389 measured (forge, 2 calls)
  senderPerCall: 50_000n,
  /** relayNonce slot (0 -> 1 the first time: one new slot, 64 B) + up to 1 new account (120 B) + 1 slot, at CPSB */
  senderState: (2n * 64n + 120n) * CPSB,
} as const;

export type BuildSponsoredPqFrameTxParams = {
  chainId: bigint | number;
  /** The PQ account: tx.sender, target of frames 1 and 3. */
  sender: Address;
  /** The account's protocol nonce (eth_getTransactionCount), consumed by the sponsor's APPROVE(PAYMENT). */
  nonce: bigint | number;
  /** The sponsor EOA (no code): signs the sig hash with secp256k1 and pays the gas. */
  sponsor: Address;
  fees: { maxPriorityFeePerGas: bigint; maxFee?: bigint; baseFeePerGas?: bigint };
  /** executeRelayed arguments: the PQ signature over relayedExecutionDigest({chainId, account: sender, ...}). */
  calls: readonly Call[];
  relayNonce: bigint;
  deadline: bigint;
  verifierPk: Hex;
  verifierSig: Hex;
  gas?: { proof?: bigint; verify?: bigint; pay?: bigint; sender?: bigint; senderState?: bigint };
  /** Encode the account explicitly in frames 1 and 3 (default null: same semantics, 40 bytes less). */
  explicitTargets?: boolean;
};

/** Left-pads an address to the 32-byte claim key of SECP256K1_VERIFIER. */
export const secp256k1Key = (signer: Address): Hex => pad(signer, { size: 32 }).toLowerCase() as Hex;

/** Builds the 4-frame sponsored tx with a 65-byte zero placeholder in the sponsor's PROOF frame. */
export function buildSponsoredPqFrameTx(p: BuildSponsoredPqFrameTxParams): FrameTx {
  const scheme = schemeOfVerifierPk(p.verifierPk);
  if (scheme && !sigLengthOk(scheme, (p.verifierSig.length - 2) / 2))
    throw new Error(`${scheme}: verifierSig is ${(p.verifierSig.length - 2) / 2} bytes, expected ${SCHEME_SIZES[scheme].verifierSig}`);
  const senderGas =
    p.gas?.sender ??
    (scheme ? SPONSORED_GAS.sender[scheme] + SPONSORED_GAS.senderPerCall * BigInt(p.calls.length) : undefined);
  if (senderGas === undefined) throw new Error('unknown verifierPk length: pass gas.sender explicitly');
  if (p.sponsor.toLowerCase() === p.sender.toLowerCase()) throw new Error('the sponsor must not be the PQ account');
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
        target: SECP256K1_VERIFIER,
        gasLimit: p.gas?.proof ?? SPONSORED_GAS.proof,
        stateGasLimit: 0n,
        value: 0n,
        data: proofData(secp256k1Key(p.sponsor), SIG_HASH_MSG, `0x${'00'.repeat(SECP256K1_PROOF_LENGTH)}`),
      },
      {
        mode: Mode.VERIFY,
        flags: Scope.EXECUTION,
        target,
        gasLimit: p.gas?.verify ?? SPONSORED_GAS.verify,
        stateGasLimit: 0n,
        value: 0n,
        data: encodeVerifySponsored(),
      },
      {
        mode: Mode.VERIFY,
        flags: Scope.PAYMENT,
        target: p.sponsor,
        gasLimit: p.gas?.pay ?? SPONSORED_GAS.pay,
        stateGasLimit: 0n,
        value: 0n,
        data: '0x', // default code reverts on non-empty data
      },
      {
        mode: Mode.SENDER,
        flags: 0,
        target,
        gasLimit: senderGas,
        stateGasLimit: p.gas?.senderState ?? SPONSORED_GAS.senderState,
        value: 0n,
        data: encodeExecuteRelayed(p.calls, p.relayNonce, p.deadline, p.verifierPk, p.verifierSig),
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
  const prefix = validationPrefixGas(tx);
  if (prefix.endIndex !== 2) throw new Error('internal: the validation prefix must end at the pay frame');
  if (prefix.execution > MAX_VERIFY_GAS)
    throw new Error(`validation prefix ${prefix.execution} > MAX_VERIFY_GAS ${MAX_VERIFY_GAS}: lower gas.proof/verify/pay`);
  return tx;
}

/** v ‖ r ‖ s, as SECP256K1_VERIFIER takes it: v = recovery id 0/1, 0 < r < n, 0 < s <= n/2 (EIP-2 low s). */
export function secp256k1Proof(sig: { r: Hex; s: Hex; yParity?: number; v?: bigint }): Hex {
  const r = hexToBigInt(sig.r);
  const s = hexToBigInt(sig.s);
  const yParity = sig.yParity ?? (sig.v === 28n || sig.v === 1n ? 1 : sig.v === 27n || sig.v === 0n ? 0 : -1);
  if (yParity !== 0 && yParity !== 1) throw new Error(`recovery id ${sig.yParity ?? sig.v} is not 0 or 1`);
  if (!(r > 0n && r < SECP256K1N)) throw new Error('r out of range');
  if (!(s > 0n && s <= SECP256K1N / 2n)) throw new Error('s is not low (EIP-2): the verifier rejects it');
  return concat([yParity === 0 ? '0x00' : '0x01', pad(sig.r, { size: 32 }), pad(sig.s, { size: 32 })]);
}

/** A 65-byte serialized signature (r ‖ s ‖ v, v = 27/28 or 0/1, e.g. viem account.sign({hash})) -> proof. */
export function secp256k1ProofFromSerialized(signature: Hex): Hex {
  return secp256k1Proof(parseSignature(signature));
}

/** Index of the sponsor's PROOF frame (the first PROOF frame targeting SECP256K1_VERIFIER). */
function secpProofIndex(tx: FrameTx): number {
  const i = tx.frames.findIndex((f) => isProof(f) && f.target?.toLowerCase() === SECP256K1_VERIFIER);
  if (i < 0) throw new Error('no SECP256K1_VERIFIER PROOF frame');
  return i;
}

/**
 * Sponsor signature. `signer` is either a private key, or any function that signs a raw 32-byte hash and returns
 * a 65-byte serialized signature (viem LocalAccount.sign({hash}), a hardware wallet's raw-hash signing, ...).
 * NOT signMessage (EIP-191 prefix): the protocol verifier recovers from the sig hash itself.
 */
export async function signSponsoredFrameTx(
  tx: FrameTx,
  signer: Hex | ((hash: Hex) => Promise<Hex>),
): Promise<{ tx: FrameTx; sigHash: Hex; sponsor: Address }> {
  const sigHash = computeSigHash(tx);
  const proof =
    typeof signer === 'string'
      ? secp256k1Proof(await sign({ hash: sigHash, privateKey: signer }))
      : secp256k1ProofFromSerialized(await signer(sigHash));
  const out = attachProof(tx, proof, secpProofIndex(tx));
  const check = await checkSecp256k1Claim(out);
  if (!check.ok) throw new Error(`sponsor signature does not prove the claim: ${check.reason}`);
  return { tx: out, sigHash, sponsor: check.signer! };
}

/**
 * Offline mirror of EIP-8141 secp256k1_verifier(key ‖ msg ‖ proof) for the sponsor's PROOF frame (msg = 0 resolved
 * to the sig hash). Mirrors the client checks (geth core/vm/protocol_verifiers.go secp256k1Verifier).
 */
export async function checkSecp256k1Claim(tx: FrameTx): Promise<{ ok: boolean; reason?: string; signer?: Address }> {
  const f = tx.frames[secpProofIndex(tx)];
  const data = f.data;
  if ((data.length - 2) / 2 !== PROOF_CLAIM_LENGTH + SECP256K1_PROOF_LENGTH || !data.startsWith('0x2020'))
    return { ok: false, reason: 'data is not a 66-byte claim (0x2020 || key || msg) and a 65-byte proof' };
  const key = sliceHex(data, 2, 34);
  let msg = sliceHex(data, 34, 66);
  if (msg === SIG_HASH_MSG) msg = computeSigHash(tx);
  const v = Number(hexToBigInt(sliceHex(data, 66, 67)));
  const r = hexToBigInt(sliceHex(data, 67, 99));
  const s = hexToBigInt(sliceHex(data, 99, 131));
  if (v > 1) return { ok: false, reason: `v = ${v} (must be 0 or 1)` };
  if (!(r > 0n && r < SECP256K1N)) return { ok: false, reason: 'r out of range' };
  if (!(s > 0n && s <= SECP256K1N / 2n)) return { ok: false, reason: 'high s' };
  let signer: Address;
  try {
    signer = await recoverAddress({ hash: msg, signature: { r: pad(sliceHex(data, 67, 99)), s: pad(sliceHex(data, 99, 131)), yParity: v } });
  } catch (e) {
    return { ok: false, reason: `recovery failed: ${(e as Error).message}` };
  }
  if (secp256k1Key(signer) !== key.toLowerCase()) return { ok: false, reason: `recovered ${signer}, key ${key}`, signer };
  return { ok: true, signer };
}

/** Human summary of the sponsored layout's gas (prefix vs MAX_VERIFY_GAS). */
export function describeSponsoredGas(tx: FrameTx): string {
  const p = validationPrefixGas(tx);
  const g = gasBreakdown(tx);
  return (
    `validation prefix (frames 0-${p.endIndex}) limits.execution ${p.execution} / MAX_VERIFY_GAS ${MAX_VERIFY_GAS}, ` +
    `state ${p.state}; intrinsic ${g.intrinsic}, calldata floor ${g.calldataFloor}, max_gas ${g.maxGas}`
  );
}
