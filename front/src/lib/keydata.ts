/**
 * ML-DSA-65p (scheme 5): the expanded ML-DSA-65 key (38,112 bytes) lives on chain, in KEY_DATA_CHUNKS key-data
 * contracts (runtime 0x00 || chunk) created by KeyDataFactory with CREATE2, salt 0. Their addresses depend only on
 * the factory and the key, so the front computes the account's verifierPk (the addresses, 20 bytes each) before any
 * deposit, and deposits only the chunks that have no code yet. Same encoding as frametx/src/keydata.ts.
 */
import { concat, encodeFunctionData, getContractAddress, keccak256, parseAbi, size, sliceHex, toHex, type Address, type Hex } from "viem";

/** Fixed split for the front (2 x 19,056 B, under the 24 KiB code limit of chains without EIP-7954). */
export const KEY_DATA_CHUNKS = 2;

const factoryAbi = parseAbi(["function deposit(bytes data) returns (address)"]);

export function keyDataInitcode(chunk: Hex): Hex {
  const n = size(chunk);
  return concat([`0x61${(n + 1).toString(16).padStart(4, "0")}80600a3d393df300` as Hex, chunk]);
}

export function keyDataAddress(factory: Address, chunk: Hex): Address {
  return getContractAddress({ opcode: "CREATE2", from: factory, salt: toHex(0, { size: 32 }), bytecodeHash: keccak256(keyDataInitcode(chunk)) });
}

export function splitKeyData(data: Hex, n = KEY_DATA_CHUNKS): Hex[] {
  const len = size(data);
  const step = Math.ceil(len / n);
  const out: Hex[] = [];
  for (let a = 0; a < len; a += step) out.push(sliceHex(data, a, Math.min(len, a + step)));
  return out;
}

export interface KeyDataPlan {
  factory: Address;
  chunks: { data: Hex; address: Address }[];
  /** verifierPk of the account: the addresses, concatenated */
  verifierPk: Hex;
}

export function planKeyData(factory: Address, keyData: Hex): KeyDataPlan {
  const chunks = splitKeyData(keyData).map((data) => ({ data, address: keyDataAddress(factory, data) }));
  return { factory, chunks, verifierPk: concat(chunks.map((c) => c.address.toLowerCase() as Hex)) };
}

export const encodeDeposit = (chunk: Hex): Hex => encodeFunctionData({ abi: factoryAbi, functionName: "deposit", args: [chunk] });

/** Upper bound of one deposit's gas (EIP-8037: 1,530 gas per byte of code + new account), to show before sending. */
export const depositGasEstimate = (chunkBytes: number): bigint => BigInt(chunkBytes + 1 + 120) * 1_530n + 64n * BigInt(chunkBytes + 100) + 60_000n;
