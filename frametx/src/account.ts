/**
 * PQAccount ABI (SPEC §2) and the shared types of the PQ schemes (SPEC §1, §3).
 * Only types are shared with @pqh/sdk: this package does not import it.
 */
import { encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, type Address, type Hex } from 'viem';

export type Scheme = 'mldsa65' | 'falcon1024';

/** Structural copy of SPEC §3 `PQSigner` (implemented by @pqh/sdk). */
export interface PQSigner {
  scheme: Scheme;
  kind: 'noble' | 'ledger';
  getPublicKey(): Promise<Uint8Array>;
  signHash(hash: Uint8Array): Promise<Uint8Array>;
}

/** SPEC §1 fixed sizes of the on-chain encodings. */
export const SCHEME_SIZES: Record<Scheme, { verifierPk: number; verifierSig: number }> = {
  mldsa65: { verifierPk: 38_112, verifierSig: 3_309 },
  falcon1024: { verifierPk: 2_048, verifierSig: 2_088 },
};

/**
 * `uint8 scheme` passed to PQAccount.initialize. NOT fixed by SPEC v0: these values are this package's
 * proposal (0 left for "uninitialised"); align with contracts/ before deploying.
 */
export const SCHEME_ID: Record<Scheme, number> = { mldsa65: 1, falcon1024: 2 };

export function schemeOfVerifierPk(verifierPk: Hex): Scheme | undefined {
  const n = (verifierPk.length - 2) / 2;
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
