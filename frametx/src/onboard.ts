/**
 * Delegated 8141 accounts (no PQAccount deployed per user): onboarding of a fresh EOA in ONE frame transaction,
 * with the EIP-8141 default code (spec @19ca3abf, §Default code, §Set-delegate operation):
 *
 *   0 PROOF  SECP256K1_VERIFIER, claim (EOA, sig hash), proof = the EOA's secp256k1 signature of the sig hash
 *   1 VERIFY target = sender (no code yet -> default code): proves the claim, APPROVE(execution + payment)
 *   2 SENDER data = SET_DELEGATE_SELECTOR || implementation -> code of the EOA = 0xef0101 || implementation
 *            (EIP-7851 ECDSA-disabled delegation: the secp256k1 key can no longer originate transactions)
 *   3 SENDER initialize(scheme, pkHash, relayVerifier, proofVerifier): already runs the delegate's code
 *            ("the write is made when the frame ends, so the next frame already runs the code of delegate")
 *
 *   4 SENDER setGasKey(gas key, maxFeePerTx), optional (`gasKey`): with PQGasGate as the delegate, the secp256k1 key
 *            that will pay for the account's transactions on the public mempool (gaskey.ts)
 *
 * The EOA pays its own gas (fund it first). The ECDSA key signs exactly once, this transaction, and is then
 * disabled. Afterwards the account is a PQ account like a deployed PQAccount: frames targeting it resolve the
 * delegation (sponsored route verifySponsored + executeRelayed, direct route verify + execute, relayed route).
 * Cost: about 0.6 M gas, most of it EIP-8037 state gas (delegation indicator + 4 storage slots), against
 * about 12.2 M to deploy a PQAccount (7.1 KB of code at 1,530 gas per byte).
 */
import { concat, type Address, type Hex } from 'viem';
import { encodeInitialize, SCHEME_ID, type Scheme } from './account.ts';
import { Mode, proofData, Scope, SECP256K1_VERIFIER, SIG_HASH_MSG, validateStatic, type FrameTx } from './frametx.ts';
import { CPSB, MAX_VERIFY_GAS, checkTxGasCap, gasBreakdown, suggestMaxFee, validationPrefixGas } from './gas.ts';
import { encodeSetGasKey, SET_GAS_KEY_STATE, type GasKey } from './gaskey.ts';
import { SECP256K1_PROOF_LENGTH, secp256k1Key, signSponsoredFrameTx } from './sponsored.ts';

/** EIP-8141 SET_DELEGATE_SELECTOR and SET_DELEGATE_DATA_LENGTH. */
export const SET_DELEGATE_SELECTOR: Hex = '0x00';
export const SET_DELEGATE_DATA_LENGTH = 21;

/** `SET_DELEGATE_SELECTOR || delegate` (21 bytes). */
export function encodeSetDelegate(delegate: Address): Hex {
  if (/^0x0{40}$/i.test(delegate)) throw new Error('set-delegate: the delegate must not be the zero address');
  return concat([SET_DELEGATE_SELECTOR, delegate]).toLowerCase() as Hex;
}

export const ONBOARD_GAS = {
  proof: 4_000n,
  /** default code: only the target access (cold 2,600 or so) */
  verify: 10_000n,
  /** access + SETSELFDELEGATE_WRITE_GAS (9,000) */
  setDelegate: 20_000n,
  /** 23-byte indicator + the account's creation if it did not exist (it does: it was funded) */
  setDelegateState: (23n + 120n) * CPSB,
  initialize: 150_000n,
  /** up to 4 new slots (scheme, pkHash, relayVerifier, proofVerifier) + one spare */
  initializeState: 5n * 64n * CPSB,
  setGasKey: 40_000n,
  setGasKeyState: SET_GAS_KEY_STATE,
} as const;

export type BuildOnboardFrameTxParams = {
  chainId: bigint | number;
  /** The fresh EOA that becomes the PQ account (tx.sender). It pays the gas: fund it first. */
  account: Address;
  /** Its protocol nonce (eth_getTransactionCount). */
  nonce: bigint | number;
  /** The delegate: PQGasGate on devnet-1 (public mempool), or a PQAccount implementation. */
  implementation: Address;
  scheme: Scheme;
  pkHash: Hex;
  relayVerifier: Address;
  /** Zero address when the scheme has no PROOF verifier (HSS, ML-DSA-65p). */
  proofVerifier: Address;
  /** Registers a gas key in a fifth frame. The delegate must be PQGasGate. */
  gasKey?: GasKey;
  fees: { maxPriorityFeePerGas: bigint; maxFee?: bigint; baseFeePerGas?: bigint };
  gas?: Partial<Record<keyof typeof ONBOARD_GAS, bigint>>;
};

/** Builds the 4-frame (5 with a gas key) onboarding tx with a 65-byte zero placeholder in the PROOF frame. */
export function buildOnboardFrameTx(p: BuildOnboardFrameTxParams): FrameTx {
  const g = { ...ONBOARD_GAS, ...p.gas };
  if (!SCHEME_ID[p.scheme]) throw new Error(`unknown scheme ${p.scheme}`);
  const tx: FrameTx = {
    chainId: BigInt(p.chainId),
    nonceKeys: [],
    nonce: BigInt(p.nonce),
    sender: p.account,
    frames: [
      {
        mode: Mode.PROOF,
        flags: 0,
        target: SECP256K1_VERIFIER,
        gasLimit: g.proof,
        stateGasLimit: 0n,
        value: 0n,
        data: proofData(secp256k1Key(p.account), SIG_HASH_MSG, `0x${'00'.repeat(SECP256K1_PROOF_LENGTH)}`),
      },
      { mode: Mode.VERIFY, flags: Scope.EXECUTION_AND_PAYMENT, target: null, gasLimit: g.verify, stateGasLimit: 0n, value: 0n, data: '0x' },
      {
        mode: Mode.SENDER,
        flags: 0,
        target: null,
        gasLimit: g.setDelegate,
        stateGasLimit: g.setDelegateState,
        value: 0n,
        data: encodeSetDelegate(p.implementation),
      },
      {
        mode: Mode.SENDER,
        flags: 0,
        target: null,
        gasLimit: g.initialize,
        stateGasLimit: g.initializeState,
        value: 0n,
        data: encodeInitialize(p.scheme, p.pkHash, p.relayVerifier, p.proofVerifier),
      },
      ...(p.gasKey
        ? [{
            mode: Mode.SENDER,
            flags: 0,
            target: null,
            gasLimit: g.setGasKey,
            stateGasLimit: g.setGasKeyState,
            value: 0n,
            data: encodeSetGasKey(p.gasKey.key, p.gasKey.maxFeePerTx),
          }]
        : []),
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
  if (prefix.endIndex !== 1) throw new Error('internal: the validation prefix must end at the VERIFY frame');
  if (prefix.execution > MAX_VERIFY_GAS) throw new Error(`validation prefix ${prefix.execution} > MAX_VERIFY_GAS ${MAX_VERIFY_GAS}`);
  return tx;
}

/**
 * The EOA's secp256k1 signature of the sig hash, in the PROOF frame (same mechanics as the sponsor's signature of
 * the sponsored route). `signer`: the EOA's private key, or a function signing a raw 32-byte hash.
 */
export async function signOnboardFrameTx(tx: FrameTx, signer: Hex | ((hash: Hex) => Promise<Hex>)): Promise<{ tx: FrameTx; sigHash: Hex }> {
  const r = await signSponsoredFrameTx(tx, signer);
  if (r.sponsor.toLowerCase() !== tx.sender.toLowerCase())
    throw new Error(`onboarding: signed by ${r.sponsor}, expected the account ${tx.sender}`);
  return { tx: r.tx, sigHash: r.sigHash };
}

/** Code of an account onboarded by buildOnboardFrameTx: 0xef0101 || implementation. */
export const ecdsaDisabledDelegation = (implementation: Address): Hex => concat(['0xef0101', implementation]).toLowerCase() as Hex;
