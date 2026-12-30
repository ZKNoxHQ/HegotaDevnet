/**
 * Gas-key PQ frame transaction: the route of hegota-devnet-1's PUBLIC mempool for every scheme.
 *
 *   frame 0  PROOF   flags 0  target 0x81a1 (SECP256K1_VERIFIER)
 *                    data = 0x2020 ‖ gas key left-padded to 32 B ‖ 0x00×32 (= sig hash) ‖ v(1) ‖ r(32) ‖ s(32)
 *   frame 1  VERIFY  flags 3 (execution and payment)  target ∅ = the PQ account   data = verifyGasKey()
 *                    -> PQGasGate: tx max_fee <= maxFeePerTx, HASCLAIM(gas key), every following frame is
 *                       SENDER -> the account -> executeRelayed(...), then APPROVE(3); payer = the account itself
 *   frame 2  SENDER  flags 0  target ∅ = the PQ account   data = executeRelayed(calls, relayNonce, deadline, pk, sig)
 *                    -> the ERC-7913 verifier checks the PQ signature over the EIP-712 digest
 *
 * Why (EIP-8141 @19ca3abf §Mempool): public nodes only take PROOF frames that target protocol verifiers, followed by one
 * VERIFY frame in which the sender approves execution and payment itself, without calling another contract. A PQ
 * signature cannot be checked there, so it is checked in the body and a secp256k1 key answers for the gas only.
 *
 * The gas key never moves funds: without a valid PQ signature executeRelayed reverts. Its holder can still make the
 * account pay up to maxFeePerTx per transaction, as many times as it likes, until a PQ-signed setGasKey changes it.
 */
import { decodeFunctionResult, encodeFunctionData, type Address, type Hex } from 'viem';
import { SCHEME_SIZES, encodeExecuteRelayed, schemeOfVerifierPk, sigLengthOk, type Call } from './account.ts';
import { Mode, SECP256K1_VERIFIER, SIG_HASH_MSG, Scope, proofData, validateStatic, type FrameTx } from './frametx.ts';
import { CPSB, MAX_VERIFY_GAS, checkTxGasCap, gasBreakdown, suggestMaxFee, validationPrefixGas } from './gas.ts';
import { rpc } from './rpc.ts';
import { SECP256K1_PROOF_LENGTH, SPONSORED_GAS, secp256k1Key, signSponsoredFrameTx } from './sponsored.ts';

/** What PQGasGate (contracts/yul/PQGasGate.yul) answers itself; any other call reaches PQAccount (pqAccountAbi). */
export const gasGateAbi = [
  { type: 'function', name: 'verifyGasKey', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  {
    type: 'function',
    name: 'setGasKey',
    inputs: [
      { name: 'key', type: 'address' },
      { name: 'maxFeePerTx', type: 'uint96' },
    ],
    outputs: [],
    stateMutability: 'nonpayable',
  },
  {
    type: 'function',
    name: 'gasKey',
    inputs: [],
    outputs: [
      { name: 'key', type: 'address' },
      { name: 'maxFeePerTx', type: 'uint96' },
    ],
    stateMutability: 'view',
  },
  { type: 'function', name: 'implementation', inputs: [], outputs: [{ type: 'address' }], stateMutability: 'view' },
  { type: 'function', name: 'pqAccount', inputs: [], outputs: [{ type: 'address' }], stateMutability: 'view' },
  { type: 'function', name: 'disableEcdsa', inputs: [], outputs: [], stateMutability: 'nonpayable' },
  {
    type: 'event',
    name: 'GasKeySet',
    inputs: [
      { name: 'key', type: 'address', indexed: true },
      { name: 'maxFeePerTx', type: 'uint96', indexed: false },
    ],
  },
  {
    type: 'error',
    name: 'GasKeyRejected',
    inputs: [
      { name: 'reason', type: 'uint256' },
      { name: 'frameIndex', type: 'uint256' },
    ],
  },
] as const;

/** reason codes of PQGasGate's GasKeyRejected(reason, frameIndex) */
export const GAS_KEY_REJECT_REASON: Record<number, string> = {
  1: 'the VERIFY frame of the account does not have flags = 3 (execution and payment)',
  2: 'the account has no gas key',
  3: 'the transaction max_fee is above the maxFeePerTx of the gas key',
  4: 'no proof of the gas key over the signature hash',
  5: 'a frame after the VERIFY frame is not a SENDER frame',
  6: 'a SENDER frame targets another account',
  7: 'a SENDER frame does not call executeRelayed',
  8: 'no SENDER frame',
};

const MAX_UINT96 = 2n ** 96n - 1n;
/** Default maxFeePerTx: 0.05 ETH, well above a relayed ML-DSA-65 transaction at 1 gwei of priority fee (~0.003). */
export const DEFAULT_MAX_FEE_PER_TX = 5n * 10n ** 16n;

export const encodeVerifyGasKey = (): Hex => encodeFunctionData({ abi: gasGateAbi, functionName: 'verifyGasKey' });

/** setGasKey(key, maxFeePerTx): the account calls itself (PQ-signed call, or a SENDER frame of the onboarding). */
export function encodeSetGasKey(key: Address, maxFeePerTx: bigint): Hex {
  if (maxFeePerTx < 0n || maxFeePerTx > MAX_UINT96) throw new Error('maxFeePerTx does not fit in 96 bits');
  if (maxFeePerTx === 0n && !/^0x0{40}$/.test(key)) throw new Error('maxFeePerTx is 0: the gas key could pay for nothing');
  return encodeFunctionData({ abi: gasGateAbi, functionName: 'setGasKey', args: [key, maxFeePerTx] });
}

export type GasKey = { key: Address; maxFeePerTx: bigint };

/** Decodes the return of gasKey(); undefined when no key is registered. */
export function decodeGasKey(ret: Hex): GasKey | undefined {
  const [key, maxFeePerTx] = decodeFunctionResult({ abi: gasGateAbi, functionName: 'gasKey', data: ret });
  return /^0x0{40}$/.test(key) ? undefined : { key, maxFeePerTx };
}

/** The gas key registered in `account`, undefined if none (throws if the delegate is not PQGasGate). */
export async function readGasKey(rpcUrl: string, account: Address): Promise<GasKey | undefined> {
  const data = encodeFunctionData({ abi: gasGateAbi, functionName: 'gasKey' });
  return decodeGasKey(await rpc<Hex>(rpcUrl, 'eth_call', [{ to: account, data }, 'latest']));
}

/**
 * Frame limits. Prefix = 24,000 declared, a quarter of MAX_VERIFY_GAS: the VERIFY frame pays the account, its delegate
 * (cold), one cold SLOAD and a few dozen gas per frame. The SENDER limit is the sponsored route's plus the gate:
 * PQAccount's cold access and the copy of the calldata (up to 41 kB) to memory.
 */
export const GAS_KEY_GAS = { proof: 4_000n, verify: 20_000n, gate: 25_000n } as const;

export type BuildGasKeyFrameTxParams = {
  chainId: bigint | number;
  /** The PQ account (delegate: PQGasGate): tx.sender and payer. */
  sender: Address;
  /** Its protocol nonce (eth_getTransactionCount). */
  nonce: bigint | number;
  /** The gas key registered in the account (gasKey()). */
  gasKey: Address;
  /** Refuses to build above it, as the account would (reason 3). */
  maxFeePerTx?: bigint;
  fees: { maxPriorityFeePerGas: bigint; maxFee?: bigint; baseFeePerGas?: bigint };
  /** executeRelayed arguments: the PQ signature over relayedExecutionDigest({chainId, account: sender, ...}). */
  calls: readonly Call[];
  relayNonce: bigint;
  deadline: bigint;
  verifierPk: Hex;
  verifierSig: Hex;
  gas?: { proof?: bigint; verify?: bigint; sender?: bigint; senderState?: bigint };
};

/** Builds the 3-frame tx with a 65-byte zero placeholder in the PROOF frame; sign it with signGasKeyFrameTx. */
export function buildGasKeyFrameTx(p: BuildGasKeyFrameTxParams): FrameTx {
  const scheme = schemeOfVerifierPk(p.verifierPk);
  const sigLength = (p.verifierSig.length - 2) / 2;
  if (scheme && !sigLengthOk(scheme, sigLength))
    throw new Error(`${scheme}: verifierSig is ${sigLength} bytes, expected ${SCHEME_SIZES[scheme].verifierSig}`);
  const senderGas =
    p.gas?.sender ??
    (scheme ? SPONSORED_GAS.sender[scheme] + GAS_KEY_GAS.gate + SPONSORED_GAS.senderPerCall * BigInt(p.calls.length) : undefined);
  if (senderGas === undefined) throw new Error('unknown verifierPk length: pass gas.sender explicitly');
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
        gasLimit: p.gas?.proof ?? GAS_KEY_GAS.proof,
        stateGasLimit: 0n,
        value: 0n,
        data: proofData(secp256k1Key(p.gasKey), SIG_HASH_MSG, `0x${'00'.repeat(SECP256K1_PROOF_LENGTH)}`),
      },
      {
        mode: Mode.VERIFY,
        flags: Scope.EXECUTION_AND_PAYMENT,
        target: null,
        gasLimit: p.gas?.verify ?? GAS_KEY_GAS.verify,
        stateGasLimit: 0n,
        value: 0n,
        data: encodeVerifyGasKey(),
      },
      {
        mode: Mode.SENDER,
        flags: 0,
        target: null,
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
  if (p.maxFeePerTx !== undefined && tx.fees.maxFee > p.maxFeePerTx)
    throw new Error(`max_fee ${tx.fees.maxFee} wei is above the gas key's maxFeePerTx ${p.maxFeePerTx}: raise it with a PQ-signed setGasKey`);
  validateStatic(tx);
  checkTxGasCap(tx);
  assertPublicMempoolShape(tx);
  return tx;
}

/** Signs the sig hash (raw, no EIP-191 prefix) with the gas key and fills the PROOF frame. */
export async function signGasKeyFrameTx(
  tx: FrameTx,
  signer: Hex | ((hash: Hex) => Promise<Hex>),
): Promise<{ tx: FrameTx; sigHash: Hex; gasKey: Address }> {
  const r = await signSponsoredFrameTx(tx, signer);
  return { tx: r.tx, sigHash: r.sigHash, gasKey: r.sponsor };
}

const PROTOCOL_VERIFIERS = [SECP256K1_VERIFIER, '0x00000000000000000000000000000000000081a3'];

/**
 * Why a devnet-1 public node would refuse the SHAPE of `tx`, or undefined. Mirrors EIP-8141 @19ca3abf §Structural Rules
 * and geth's framepool ClassifyPrefix, without the optional expiry frame (which this package never builds). It does
 * not run the VERIFY frame: an account that calls another contract there is refused too.
 */
export function publicMempoolRejection(tx: FrameTx): string | undefined {
  let i = 0;
  for (; i < tx.frames.length && tx.frames[i].mode === Mode.PROOF; i++)
    if (!PROTOCOL_VERIFIERS.includes(tx.frames[i].target?.toLowerCase() ?? '')) return `frame ${i}: PROOF verifier is a contract, not a protocol verifier`;
  const v = tx.frames[i];
  if (!v || v.mode !== Mode.VERIFY || v.flags !== Scope.EXECUTION_AND_PAYMENT || (v.target ?? tx.sender).toLowerCase() !== tx.sender.toLowerCase())
    return `frame ${i}: the sender must approve execution and payment in one VERIFY frame`;
  const later = tx.frames.findIndex((f, j) => j > i && (f.mode === Mode.VERIFY || f.mode === Mode.PROOF));
  if (later >= 0) return `frame ${later}: VERIFY frame after the sender's approval`;
  const { execution } = validationPrefixGas(tx);
  if (execution > MAX_VERIFY_GAS) return `validation prefix ${execution} > MAX_VERIFY_GAS ${MAX_VERIFY_GAS}`;
  return undefined;
}

export function assertPublicMempoolShape(tx: FrameTx): void {
  const why = publicMempoolRejection(tx);
  if (why) throw new Error(`not admissible in the public mempool: ${why}`);
}

/** State gas of a first setGasKey: one new storage slot. */
export const SET_GAS_KEY_STATE = 64n * CPSB;
