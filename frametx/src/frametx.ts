/**
 * EIP-8141 frame transactions (type 0x06), as hegota-devnet-1 runs them: EIP-8141 at
 * ethereum/EIPs@19ca3abf (the commit pinned by the devnet-1 spec sheet and tests-hegota-devnet@v1.0.0).
 *
 *   tx      = 0x06 || rlp([chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes])
 *   frame   = [mode, flags, target, limits, value, data]
 *   limits  = [execution, state]
 *   fees    = [max_fee, max_priority_fee_per_gas]          (both < 2^128)
 *
 * A null target is encoded as the empty string (0x80) and resolves to `sender`.
 * A PROOF frame's data is `claim || proof`, claim = k (1) || m (1) || key (k) || msg (m), 32 <= k, m <= 64.
 * An all-zero msg of 32 or 40 bytes stands for the signature hash of that length.
 *
 *   sig_hash_40 = SHAKE256(0x06 || rlp(tx with every PROOF frame elided), 40 bytes)
 *                 elided frame: flags |= 0x40, data = claim || uint32be(len(proof))
 *   sig_hash    = sig_hash_40[:32]
 *   tx_hash     = sig_hash          (proofs excluded; what eth_sendRawTransaction returns)
 *
 * This package speaks devnet-1 only. devnet-0 (keccak sig hash, 64-byte claims, witness hash) = v32 and before.
 */
import { shake256 } from '@noble/hashes/sha3';
import { bytesToHex, concat, fromRlp, hexToBytes, keccak256, numberToHex, toRlp, type Address, type Hex } from 'viem';

export const FRAME_TX_TYPE = 0x06;
const TYPE_PREFIX: Hex = '0x06';

export const Mode = { DEFAULT: 0, VERIFY: 1, SENDER: 2, PROOF: 3 } as const;
export type ModeValue = (typeof Mode)[keyof typeof Mode];

/** Approval scopes (flags bits 0-1 and the APPROVE operand). */
export const Scope = { NONE: 0, PAYMENT: 1, EXECUTION: 2, EXECUTION_AND_PAYMENT: 3 } as const;
export const APPROVE_SCOPE_MASK = 0x03;
export const ATOMIC_BATCH_FLAG = 0x04;

export const MAX_FRAMES = 64;
/** k || m, one byte each, leading every claim. */
export const CLAIM_LENGTHS_SIZE = 2;
export const MIN_CLAIM_FIELD_LENGTH = 32;
export const MAX_CLAIM_FIELD_LENGTH = 64;
/** Claim with a 32-byte key and a 32-byte msg: 0x20 || 0x20 || key || msg (every claim this project builds). */
export const PROOF_CLAIM_LENGTH = 66;
/** Flag bit set on an elided PROOF frame, in the sig hash preimage only. */
export const ELIDED_FLAG = 0x40;
export const MAX_FEE_LIMIT = 2n ** 128n;
export const ENTRY_POINT: Address = '0x00000000000000000000000000000000000000aa';
export const SECP256K1_VERIFIER: Address = '0x00000000000000000000000000000000000081a1';
export const LEANSPHINCS_VERIFIER: Address = '0x00000000000000000000000000000000000081a3';
export const EXPIRY_VERIFIER: Address = '0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf';
/** A zero 32-byte `msg` in a PROOF claim stands for compute_sig_hash(tx). */
export const SIG_HASH_MSG: Hex = `0x${'00'.repeat(32)}`;

export type Frame = {
  mode: number;
  flags: number;
  /** null = sender (encoded as the empty string). */
  target: Address | null;
  /** limits.execution */
  gasLimit: bigint;
  /** limits.state (EIP-8037 state gas) */
  stateGasLimit: bigint;
  value: bigint;
  data: Hex;
};

export type Fees = {
  /** Total wei budget for execution + state + blob gas (NOT a per-gas price). */
  maxFee: bigint;
  maxPriorityFeePerGas: bigint;
};

export type FrameTx = {
  chainId: bigint;
  /** Reserved, must be empty. */
  nonceKeys: bigint[];
  nonce: bigint;
  sender: Address;
  frames: Frame[];
  fees: Fees;
  blobVersionedHashes: Hex[];
};

// ---------------------------------------------------------------- byte helpers

export const byteLength = (h: Hex): number => (h.length - 2) / 2;

const sliceHex = (h: Hex, start: number, end?: number): Hex =>
  `0x${h.slice(2 + start * 2, end === undefined ? undefined : 2 + end * 2)}`;

/** RLP scalar: minimal big-endian bytes, zero = empty string. */
export function rlpInt(n: bigint | number): Hex {
  const v = BigInt(n);
  if (v < 0n) throw new Error(`negative integer ${v}`);
  if (v === 0n) return '0x';
  const h = v.toString(16);
  return `0x${h.length % 2 ? '0' : ''}${h}`;
}

function parseInt_(h: unknown, what: string): bigint {
  if (typeof h !== 'string') throw new Error(`${what}: expected a byte string`);
  if (h === '0x') return 0n;
  if (h.startsWith('0x00')) throw new Error(`${what}: non-canonical integer (leading zero)`);
  return BigInt(h);
}

function parseBytes(h: unknown, what: string): Hex {
  if (typeof h !== 'string') throw new Error(`${what}: expected a byte string`);
  return h.toLowerCase() as Hex;
}

function parseList(h: unknown, what: string): unknown[] {
  if (!Array.isArray(h)) throw new Error(`${what}: expected a list`);
  return h;
}

// ---------------------------------------------------------------- PROOF frame parts

export const isProof = (f: Frame): boolean => f.mode === Mode.PROOF;

/** Length of the claim leading a PROOF frame's data (EIP-8141 claim_length); throws if there is none. */
export function claimLength(data: Hex): number {
  const n = byteLength(data);
  if (n < CLAIM_LENGTHS_SIZE) throw new Error('PROOF data holds no claim');
  const k = parseInt(data.slice(2, 4), 16);
  const m = parseInt(data.slice(4, 6), 16);
  for (const x of [k, m])
    if (x < MIN_CLAIM_FIELD_LENGTH || x > MAX_CLAIM_FIELD_LENGTH) throw new Error(`claim field length ${x} not in 32..64`);
  const end = CLAIM_LENGTHS_SIZE + k + m;
  if (n < end) throw new Error(`PROOF data is ${n} bytes, its claim ${end}`);
  if (/^0*$/.test(data.slice(6, 6 + 2 * k))) throw new Error('PROOF key is zero');
  return end;
}

/** k || m || key || msg, as encoded (msg not resolved). */
export const claimOf = (f: Frame): Hex => sliceHex(f.data, 0, claimLength(f.data));
/** Everything after the claim: only the verifier reads it. */
export const proofOf = (f: Frame): Hex => sliceHex(f.data, claimLength(f.data));

export function encodeClaim(key: Hex, msg: Hex): Hex {
  const claim = concat([numberToHex(byteLength(key), { size: 1 }), numberToHex(byteLength(msg), { size: 1 }), key, msg]);
  claimLength(claim);
  return claim;
}

/** Builds a PROOF frame's data: k || m || key || msg || proof. */
export const proofData = (key: Hex, msg: Hex, proof: Hex): Hex => concat([encodeClaim(key, msg), proof]);

/** The claim with a zero msg of 32 or 40 bytes replaced by the signature hash of that length. */
export function resolveClaim(claim: Hex, sigHash40: Hex): Hex {
  const end = claimLength(claim);
  const start = CLAIM_LENGTHS_SIZE + parseInt(claim.slice(2, 4), 16);
  const m = end - start;
  const zero = /^0*$/.test(claim.slice(2 + 2 * start, 2 + 2 * end));
  return (m === 32 || m === 40) && zero ? concat([sliceHex(claim, 0, start), sliceHex(sigHash40, 0, m)]) : sliceHex(claim, 0, end);
}

/** What the verifier of PROOF frame `f` receives as calldata: resolved claim || proof. */
export const verifierInput = (tx: FrameTx, f: Frame): Hex => concat([resolveClaim(claimOf(f), computeSigHash40(tx)), proofOf(f)]);

// ---------------------------------------------------------------- encoding

/** The RLP item of one frame. With `elide`, a PROOF frame gets ELIDED_FLAG and data = claim || uint32be(len(proof)). */
export function frameItem(f: Frame, elide = false): unknown[] {
  const el = elide && isProof(f) && !(f.flags & ELIDED_FLAG); // already elided: hashed unchanged
  const data = el ? concat([claimOf(f), numberToHex(byteLength(proofOf(f)), { size: 4 })]) : f.data;
  return [
    rlpInt(f.mode),
    rlpInt(el ? f.flags | ELIDED_FLAG : f.flags),
    f.target ?? '0x',
    [rlpInt(f.gasLimit), rlpInt(f.stateGasLimit)],
    rlpInt(f.value),
    data,
  ];
}

function payload(tx: FrameTx, elide: boolean): unknown[] {
  return [
    rlpInt(tx.chainId),
    tx.nonceKeys.map(rlpInt),
    rlpInt(tx.nonce),
    tx.sender,
    tx.frames.map((f) => frameItem(f, elide)),
    [rlpInt(tx.fees.maxFee), rlpInt(tx.fees.maxPriorityFeePerGas)],
    tx.blobVersionedHashes,
  ];
}

/** The EIP-2718 bytes for eth_sendRawTransaction: 0x06 || rlp(payload). */
export function serialize(tx: FrameTx): Hex {
  return concat([TYPE_PREFIX, toRlp(payload(tx, false) as never)]);
}

/** The preimage of the signature hash (every PROOF frame elided). */
export function signingPreimage(tx: FrameTx): Hex {
  return concat([TYPE_PREFIX, toRlp(payload(tx, true) as never)]);
}

/** compute_sig_hash_40(tx): SHAKE256 read to 40 bytes. Independent of the proof bytes, but not of their length. */
export function computeSigHash40(tx: FrameTx): Hex {
  return bytesToHex(shake256(hexToBytes(signingPreimage(tx)), { dkLen: 40 }));
}

/** The canonical 32-byte signature hash, which our signers sign: the first 32 bytes of computeSigHash40. */
export const computeSigHash = (tx: FrameTx): Hex => sliceHex(computeSigHash40(tx), 0, 32);

/** The identifying hash (JSON-RPC transactionHash): the canonical signature hash, proofs excluded. */
export const computeTxHash = computeSigHash;

/** keccak of the full encoding, proofs included: what the p2p layer announces. */
export const computePayloadHash = (tx: FrameTx): Hex => keccak256(serialize(tx));

// ---------------------------------------------------------------- decoding

export function deserialize(raw: Hex): FrameTx {
  if (!raw.toLowerCase().startsWith(TYPE_PREFIX)) throw new Error('not a frame transaction (type 0x06)');
  const top = parseList(fromRlp(sliceHex(raw, 1), 'hex'), 'transaction');
  if (top.length !== 7) throw new Error(`transaction: expected 7 fields, got ${top.length}`);
  const [chainId, nonceKeys, nonce, sender, frames, fees, blobs] = top;
  const fee = parseList(fees, 'fees');
  if (fee.length !== 2) throw new Error('fees: expected [max_fee, max_priority_fee_per_gas]');
  const s = parseBytes(sender, 'sender');
  if (byteLength(s) !== 20) throw new Error('sender: expected 20 bytes');
  const tx: FrameTx = {
    chainId: parseInt_(chainId, 'chain_id'),
    nonceKeys: parseList(nonceKeys, 'nonce_keys').map((k) => parseInt_(k, 'nonce key')),
    nonce: parseInt_(nonce, 'nonce'),
    sender: s as Address,
    frames: parseList(frames, 'frames').map(decodeFrame),
    fees: { maxFee: parseInt_(fee[0], 'max_fee'), maxPriorityFeePerGas: parseInt_(fee[1], 'max_priority_fee') },
    blobVersionedHashes: parseList(blobs, 'blob_versioned_hashes').map((h) => parseBytes(h, 'blob hash')),
  };
  if (serialize(tx).toLowerCase() !== raw.toLowerCase()) throw new Error('non-canonical encoding');
  return tx;
}

function decodeFrame(raw: unknown, i: number): Frame {
  const f = parseList(raw, `frame ${i}`);
  if (f.length !== 6) throw new Error(`frame ${i}: expected 6 fields, got ${f.length}`);
  const [mode, flags, target, limits, value, data] = f;
  const lim = parseList(limits, `frame ${i} limits`);
  if (lim.length !== 2) throw new Error(`frame ${i}: expected limits [execution, state]`);
  const t = parseBytes(target, `frame ${i} target`);
  if (t !== '0x' && byteLength(t) !== 20) throw new Error(`frame ${i}: target must be 20 bytes or empty`);
  return {
    mode: Number(parseInt_(mode, `frame ${i} mode`)),
    flags: Number(parseInt_(flags, `frame ${i} flags`)),
    target: t === '0x' ? null : (t as Address),
    gasLimit: parseInt_(lim[0], `frame ${i} limits.execution`),
    stateGasLimit: parseInt_(lim[1], `frame ${i} limits.state`),
    value: parseInt_(value, `frame ${i} value`),
    data: parseBytes(data, `frame ${i} data`),
  };
}

// ---------------------------------------------------------------- static constraints (EIP-8141 §Constraints)

const eqAddr = (a: Address | null, b: Address) => a !== null && a.toLowerCase() === b.toLowerCase();

/** Throws on the first violated static constraint. Does not check the gas caps (checkTxGasCap in gas.ts). */
export function validateStatic(tx: FrameTx): void {
  const U64 = 2n ** 64n;
  const U256 = 2n ** 256n;
  if (tx.chainId >= U256) throw new Error('chain_id >= 2^256');
  if (tx.nonceKeys.length !== 0) throw new Error('nonce_keys must be empty');
  if (tx.nonce >= U64 - 1n) throw new Error('nonce >= 2^64 - 1');
  if (tx.fees.maxFee >= MAX_FEE_LIMIT || tx.fees.maxPriorityFeePerGas >= MAX_FEE_LIMIT) throw new Error('fee >= 2^128');
  if (tx.frames.length === 0 || tx.frames.length > MAX_FRAMES) throw new Error('need 1..64 frames');
  if (byteLength(tx.sender) !== 20) throw new Error('sender must be 20 bytes');
  for (const h of tx.blobVersionedHashes)
    if (byteLength(h) !== 32 || !h.toLowerCase().startsWith('0x01')) throw new Error('bad blob versioned hash');

  tx.frames.forEach((f, i) => {
    if (![0, 1, 2, 3].includes(f.mode)) throw new Error(`frame ${i}: invalid mode ${f.mode}`);
    if (f.target !== null && byteLength(f.target) !== 20) throw new Error(`frame ${i}: bad target`);
    if (f.value >= U256) throw new Error(`frame ${i}: value >= 2^256`);
    if (f.mode !== Mode.SENDER && f.value !== 0n) throw new Error(`frame ${i}: only SENDER frames carry value`);
    if (f.gasLimit >= U64 || f.stateGasLimit >= U64) throw new Error(`frame ${i}: gas limit >= 2^64`);
    if (isProof(f)) {
      if (i > 0 && tx.frames[i - 1].mode !== Mode.PROOF) throw new Error(`frame ${i}: PROOF frames must lead`);
      if (f.flags !== 0) throw new Error(`frame ${i}: PROOF flags must be 0`);
      if (f.stateGasLimit !== 0n) throw new Error(`frame ${i}: PROOF limits.state must be 0`);
      claimLength(f.data);
    } else if ((f.flags & ~(APPROVE_SCOPE_MASK | ATOMIC_BATCH_FLAG)) !== 0) {
      throw new Error(`frame ${i}: reserved flag bits set`);
    }
    if (f.flags & Scope.EXECUTION && !(f.target === null || eqAddr(f.target, tx.sender)))
      throw new Error(`frame ${i}: APPROVE_EXECUTION only with target = sender`);
    if (f.flags & ATOMIC_BATCH_FLAG) {
      if (f.mode === Mode.VERIFY) throw new Error(`frame ${i}: atomic batch on VERIFY`);
      if (i + 1 >= tx.frames.length) throw new Error(`frame ${i}: atomic batch on last frame`);
      if (tx.frames[i + 1].mode === Mode.VERIFY) throw new Error(`frame ${i}: batch with a VERIFY frame`);
    }
    const inBatch = f.flags & ATOMIC_BATCH_FLAG || (i > 0 && tx.frames[i - 1].flags & ATOMIC_BATCH_FLAG);
    if (inBatch && f.flags & APPROVE_SCOPE_MASK) throw new Error(`frame ${i}: approval scope inside a batch`);
  });
}
