/**
 * PQAccount ABI (SPEC §2) and the shared types of the PQ schemes (SPEC §1, §3).
 * Only types are shared with @pqh/sdk: this package does not import it.
 */
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, type Address, type Hex } from 'viem';

export type Scheme = 'mldsa65' | 'falcon1024' | 'shrincs' | 'hss' | 'mldsa65p' | 'ethshrincs';

/** Structural copy of SPEC §3 `PQSigner` (implemented by @pqh/sdk). */
export interface PQSigner {
  scheme: Scheme;
  kind: 'noble' | 'ledger' | 'software' | 'keycard';
  getPublicKey(): Promise<Uint8Array>;
  signHash(hash: Uint8Array): Promise<Uint8Array>;
}

/**
 * SPEC §1 sizes of the on-chain encodings. verifierSig 0 = variable length: SHRINCS signatures are 548 + 16 (p - 1)
 * bytes (stateful, leaf depth p) or 5,777 bytes (stateless).
 */
export const SCHEME_SIZES: Record<Scheme, { verifierPk: number; verifierSig: number }> = {
  mldsa65: { verifierPk: 38_112, verifierSig: 3_309 },
  falcon1024: { verifierPk: 2_048, verifierSig: 2_088 },
  shrincs: { verifierPk: 48, verifierSig: 0 },
  /** HSS, Keycard set (L = 2, LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2): raw RFC 8554 key and signature */
  hss: { verifierPk: 52, verifierSig: 5_212 },
  /**
   * ML-DSA-65p: verifierPk = address of the root contract of the compiled key (20 bytes, slabkey.ts), or addresses of
   * the key-data contracts of the former layout (20 bytes each, 1 to 8, keydata.ts). verifierSig = signature (3,309) || hint (600)
   */
  mldsa65p: { verifierPk: 0, verifierSig: 3_909 },
  /** ETHSHRINCS (SHRINCS with Keccak-256): same sizes as SHRINCS. schemeOfVerifierPk cannot tell them apart. */
  ethshrincs: { verifierPk: 48, verifierSig: 0 },
};

/** Whether `n` bytes is a valid verifierSig length for `scheme`. */
export function sigLengthOk(scheme: Scheme, n: number): boolean {
  const want = SCHEME_SIZES[scheme].verifierSig;
  if (want !== 0) return n === want;
  // SHRINCS: stateless, or stateful with a leaf depth of 1 .. 255
  if (n === 5_777) return true;
  for (let p = 1; p <= 255; p++) if (1 + 16 + Math.ceil(Math.min(p, 64) / 8) + 2 + 512 + 16 * p === n) return true;
  return false;
}

/**
 * `uint8 scheme` passed to PQAccount.initialize. NOT fixed by SPEC v0: these values are this package's
 * proposal (0 left for "uninitialised"); align with contracts/ before deploying.
 */
export const SCHEME_ID: Record<Scheme, number> = { mldsa65: 1, falcon1024: 2, shrincs: 3, hss: 4, mldsa65p: 5, ethshrincs: 6 };

/**
 * Wire key of ML-DSA-65 (ZKNOX_mldsa_wire4x or ZKNOX_mldsa_wire, ETHDILITHIUM main), sent instead of the 38,112-byte expanded key by the
 * accounts whose relayVerifier is `mldsaWire4x` or `mldsaWire`: first byte 0x80 / 0x81 (level 65, 13- / 10-bit t1), variable length.
 */
export function isMldsa65WireKey(verifierPk: Hex): boolean {
  const n = (verifierPk.length - 2) / 2;
  return n >= 2_100 && n <= 25_000 && /^0x8[01]/i.test(verifierPk);
}

export function schemeOfVerifierPk(verifierPk: Hex): Scheme | undefined {
  const n = (verifierPk.length - 2) / 2;
  if (isMldsa65WireKey(verifierPk)) return 'mldsa65';
  if (n > 0 && n <= 160 && n % 20 === 0) return 'mldsa65p';
  return (Object.keys(SCHEME_SIZES) as Scheme[]).find((s) => SCHEME_SIZES[s].verifierPk === n);
}

export type Call = { to: Address; value: bigint; data: Hex };

export const pqAccountAbi = parseAbi([
  'struct Call { address to; uint256 value; bytes data; }',
  'function initialize(uint8 scheme, bytes32 pkHash, address relayVerifier, address proofVerifier)',
  'function verify()',
  'function execute(Call[] calls)',
  'function executeRelayed(Call[] calls, uint256 nonce, uint256 deadline, bytes pk, bytes sig)',
  'function disableEcdsa()',
  'function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)',
  'function relayNonce() view returns (uint256)',
]);

const callTupleArray = [
  {
    type: 'tuple[]',
    components: [
      { name: 'to', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'data', type: 'bytes' },
    ],
  },
] as const;

export const encodeVerify = (): Hex => encodeFunctionData({ abi: pqAccountAbi, functionName: 'verify' });

export const encodeExecute = (calls: readonly Call[]): Hex =>
  encodeFunctionData({ abi: pqAccountAbi, functionName: 'execute', args: [calls] });

export const encodeInitialize = (scheme: Scheme, pkHash: Hex, relayVerifier: Address, proofVerifier: Address): Hex =>
  encodeFunctionData({
    abi: pqAccountAbi,
    functionName: 'initialize',
    args: [SCHEME_ID[scheme], pkHash, relayVerifier, proofVerifier],
  });

export const encodeDisableEcdsa = (): Hex => encodeFunctionData({ abi: pqAccountAbi, functionName: 'disableEcdsa' });

export const encodeExecuteRelayed = (
  calls: readonly Call[],
  nonce: bigint,
  deadline: bigint,
  verifierPk: Hex,
  verifierSig: Hex,
): Hex =>
  encodeFunctionData({
    abi: pqAccountAbi,
    functionName: 'executeRelayed',
    args: [calls, nonce, deadline, verifierPk, verifierSig],
  });

/** Solidity `keccak256(abi.encode(calls))` with `Call[] calls` (head = offset 0x20, then the array). */
export const callsHash = (calls: readonly Call[]): Hex =>
  keccak256(encodeAbiParameters(callTupleArray, [calls as { to: Address; value: bigint; data: Hex }[]]));

/** SPEC §1: pkHash = keccak256(verifierPk), the PROOF claim key. */
export const pkHashOf = (verifierPk: Hex): Hex => keccak256(verifierPk);
