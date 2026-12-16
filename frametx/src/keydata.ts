/**
 * ML-DSA-65p (scheme 5): the 38,112-byte expanded ML-DSA-65 key is deposited ON CHAIN once, in 1 to 8 key-data
 * contracts (SSTORE2 layout, runtime = 0x00 || chunk) created by KeyDataFactory with CREATE2 (salt 0: the address
 * depends on the chunk only, a deposit is never paid twice). The account's verifierPk is the list of their
 * addresses (20 bytes each, in order) and pkHash = keccak256(that list). The ERC-7913 verifier
 * ZKNOX_dilithium65_stored_7913 reads the chunks back with EXTCODECOPY.
 *
 * Trade-off against scheme 1 (key in every transaction's calldata): ~58.3M gas of EIP-8037 state gas once per key,
 * then ~1.1M instead of ~2.69M per relayed / sponsored transaction (the EIP-7976 calldata floor stops binding).
 */
import {
  concat,
  encodeFunctionData,
  getContractAddress,
  keccak256,
  parseAbi,
  size,
  sliceHex,
  toHex,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from 'viem';
import { CPSB } from './gas.ts';

export const keyDataFactoryAbi = parseAbi([
  'function deposit(bytes data) returns (address)',
  'function addressOf(bytes data) view returns (address)',
  'function initcode(bytes data) pure returns (bytes)',
  'event Deposited(address indexed at, uint256 size)',
]);

export const MLDSA65P_KEY_BYTES = 38_112;
export const MLDSA65P_MAX_CHUNKS = 8;
/** Smallest default split: 2 chunks of 19,056 B stay under the 24 KiB code limit of chains without EIP-7954. */
export const MLDSA65P_DEFAULT_MIN_CHUNKS = 2;

/** KeyDataFactory.initcode: PUSH2 size+1, DUP1, PUSH1 0x0a, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN, 0x00 || data */
export function keyDataInitcode(chunk: Hex): Hex {
  const n = size(chunk);
  if (n === 0 || n > 0xfffe) throw new Error(`key-data chunk: ${n} bytes`);
  return concat([`0x61${(n + 1).toString(16).padStart(4, '0')}80600a3d393df300` as Hex, chunk]);
}

/** CREATE2 address of a chunk deposited by `factory` (salt 0). */
export function keyDataAddress(factory: Address, chunk: Hex): Address {
  return getContractAddress({ opcode: 'CREATE2', from: factory, salt: toHex(0, { size: 32 }), bytecodeHash: keccak256(keyDataInitcode(chunk)) });
}

/** Splits the key in `n` chunks of (almost) equal size, in order. */
export function splitKeyData(data: Hex, n: number): Hex[] {
  const len = size(data);
  if (!Number.isInteger(n) || n < 1 || n > MLDSA65P_MAX_CHUNKS) throw new Error(`chunks: ${n} (1 to ${MLDSA65P_MAX_CHUNKS})`);
  const step = Math.ceil(len / n);
  const out: Hex[] = [];
  for (let a = 0; a < len; a += step) out.push(sliceHex(data, a, Math.min(len, a + step)));
  return out;
}

/** Gas of one deposit, upper bound: code deposit (EIP-8037 state gas) + new account + calldata + CREATE2 hashing. */
export function keyDataDepositGas(chunkBytes: number): bigint {
  const b = BigInt(chunkBytes);
  return (b + 1n) * CPSB + 120n * CPSB + 64n * (b + 100n) + 60_000n + 6n * ((b + 42n) / 32n + 1n);
}

/**
 * Number of chunks: the smallest n >= max(min, 1) whose deposits each fit in 45 % of the block gas limit.
 * `KEY_CHUNKS` (e2e) or the caller's choice overrides.
 */
export function keyDataChunkCount(blockGasLimit: bigint, opts: { min?: number; keyBytes?: number } = {}): number {
  const keyBytes = opts.keyBytes ?? MLDSA65P_KEY_BYTES;
  for (let n = Math.max(1, opts.min ?? MLDSA65P_DEFAULT_MIN_CHUNKS); n <= MLDSA65P_MAX_CHUNKS; n++)
    if (keyDataDepositGas(Math.ceil(keyBytes / n)) * 100n <= blockGasLimit * 45n) return n;
  return MLDSA65P_MAX_CHUNKS;
}

/** verifierPk of scheme 5: the key-data addresses, concatenated. */
export function mldsa65pVerifierPk(pointers: readonly Address[]): Hex {
  if (pointers.length < 1 || pointers.length > MLDSA65P_MAX_CHUNKS) throw new Error(`ML-DSA-65p: ${pointers.length} key-data contracts`);
  return concat(pointers.map((p) => p.toLowerCase() as Hex));
}

export type KeyDataTx = { chunk: number; bytes: number; address: Address; hash?: Hex; gasUsed?: bigint; reused: boolean };

/**
 * Deposits the key (or finds it already deposited), chunk by chunk, and checks the code of each key-data contract.
 * Returns the addresses (the verifierPk is mldsa65pVerifierPk(pointers)) and one entry per chunk.
 */
export async function depositKeyData(
  pub: PublicClient<Transport, Chain | undefined>,
  wallet: WalletClient<Transport, Chain | undefined, Account>,
  p: { factory: Address; keyData: Hex; chunks?: number; onTx?: (t: KeyDataTx) => void | Promise<void>; timeoutMs?: number },
): Promise<{ pointers: Address[]; txs: KeyDataTx[]; verifierPk: Hex }> {
  const n = p.chunks ?? keyDataChunkCount((await pub.getBlock()).gasLimit);
  const parts = splitKeyData(p.keyData, n);
  const pointers: Address[] = [];
  const txs: KeyDataTx[] = [];
  for (let i = 0; i < parts.length; i++) {
    const chunk = parts[i];
    const address = keyDataAddress(p.factory, chunk);
    const expected = concat(['0x00', chunk]).toLowerCase();
    let code = ((await pub.getCode({ address })) ?? '0x').toLowerCase();
    let t: KeyDataTx;
    if (code !== '0x') {
      if (code !== expected) throw new Error(`key-data ${address}: code différent du morceau ${i + 1}`);
      t = { chunk: i + 1, bytes: size(chunk), address, reused: true };
    } else {
      const hash = await wallet.sendTransaction({
        to: p.factory,
        data: encodeFunctionData({ abi: keyDataFactoryAbi, functionName: 'deposit', args: [chunk] }),
        chain: wallet.chain,
      } as never);
      const r = await pub.waitForTransactionReceipt({ hash, timeout: p.timeoutMs ?? 300_000 });
      if (r.status !== 'success') throw new Error(`dépôt du morceau ${i + 1} de la clé échoué (${hash})`);
      code = ((await pub.getCode({ address })) ?? '0x').toLowerCase();
      if (code !== expected) throw new Error(`key-data ${address}: pas le code attendu après le dépôt (${hash})`);
      t = { chunk: i + 1, bytes: size(chunk), address, hash, gasUsed: r.gasUsed, reused: false };
    }
    pointers.push(address);
    txs.push(t);
    await p.onTx?.(t);
  }
  return { pointers, txs, verifierPk: mldsa65pVerifierPk(pointers) };
}
