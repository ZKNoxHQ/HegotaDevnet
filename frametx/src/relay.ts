/**
 * EIP-7702 route (SPEC §2, §4): the EOA delegates to the PQAccount implementation, initialises itself, can
 * retire its ECDSA key (EIP-7851 via PQAccount.disableEcdsa), and is then driven by a relayer EOA calling
 * executeRelayed with a PQ signature over an EIP-712 digest.
 *
 * Digest (must match PQAccount bit for bit):
 *   DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
 *   domainSeparator = keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("PQAccount"), keccak256("1"),
 *                                          block.chainid, address(this)))
 *   RELAYED_TYPEHASH = keccak256("RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)")
 *   callsHash       = keccak256(abi.encode(calls))            // Call[] calls, Call = (address,uint256,bytes)
 *   structHash      = keccak256(abi.encode(RELAYED_TYPEHASH, callsHash, nonce, deadline))
 *   digest          = keccak256(0x1901 || domainSeparator || structHash)
 * With 7702, address(this) is the EOA itself.
 */
import {
  bytesToHex,
  concat,
  encodeFunctionData,
  parseAbi,
  toBytes,
  encodeAbiParameters,
  hexToBytes,
  keccak256,
  toHex,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from 'viem';
import {
  callsHash,
  encodeDisableEcdsa,
  encodeExecuteRelayed,
  encodeInitialize,
  pqAccountAbi,
  type Call,
  type PQSigner,
  type Scheme,
} from './account.ts';

export const EIP712_DOMAIN_TYPEHASH = keccak256(
  toHex('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'),
);
export const RELAYED_EXECUTION_TYPEHASH = keccak256(
  toHex('RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)'),
);
export const DOMAIN_NAME = 'PQAccount';
export const DOMAIN_VERSION = '1';

export function domainSeparator(chainId: bigint | number, account: Address): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'address' }],
      [EIP712_DOMAIN_TYPEHASH, keccak256(toHex(DOMAIN_NAME)), keccak256(toHex(DOMAIN_VERSION)), BigInt(chainId), account],
    ),
  );
}

export type RelayedExecution = {
  chainId: bigint | number;
  /** The PQ account (7702: the EOA address; also verifyingContract). */
  account: Address;
  calls: readonly Call[];
  nonce: bigint;
  /** Unix seconds; PQAccount is expected to require block.timestamp <= deadline. */
  deadline: bigint;
};

export function relayedStructHash(r: Pick<RelayedExecution, 'calls' | 'nonce' | 'deadline'>): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'uint256' }],
      [RELAYED_EXECUTION_TYPEHASH, callsHash(r.calls), r.nonce, r.deadline],
    ),
  );
}

/** The 32-byte hash the PQ key signs (ERC-7913 `hash` argument of relayVerifier.verify). */
export function relayedExecutionDigest(r: RelayedExecution): Hex {
  return keccak256(concat(['0x1901', domainSeparator(r.chainId, r.account), relayedStructHash(r)]));
}

/** ERC-1271 (audit 2026-12-16): PQAccount.isValidSignature(hash, sig) verifies sig over this digest, bound to the
 *  account and the chain, and distinct from every RelayedExecution digest. Sign THIS, never the raw hash. */
export const MESSAGE_TYPEHASH = keccak256(toBytes('PQAccountMessage(bytes32 hash)'));

export function messageDigest(chainId: bigint | number, account: Address, hash: Hex): Hex {
  const structHash = keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }], [MESSAGE_TYPEHASH, hash]));
  return keccak256(concat(['0x1901', domainSeparator(chainId, account), structHash]));
}

/** Calldata of PQAccount.rotateKey (onlySelf): put it in a call to the account itself, inside execute/executeRelayed. */
export function encodeRotateKey(scheme: number, pkHash: Hex, relayVerifier: Address, proofVerifier: Address): Hex {
  return encodeFunctionData({
    abi: parseAbi(['function rotateKey(uint8 scheme, bytes32 pkHash, address relayVerifier, address proofVerifier)']),
    functionName: 'rotateKey',
    args: [scheme, pkHash, relayVerifier, proofVerifier],
  });
}

/** viem typed-data view of the same digest (for wallets / cross-checks). */
export function relayedExecutionTypedData(r: RelayedExecution) {
  return {
    domain: { name: DOMAIN_NAME, version: DOMAIN_VERSION, chainId: BigInt(r.chainId), verifyingContract: r.account },
    types: {
      RelayedExecution: [
        { name: 'callsHash', type: 'bytes32' },
        { name: 'nonce', type: 'uint256' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    primaryType: 'RelayedExecution' as const,
    message: { callsHash: callsHash(r.calls), nonce: r.nonce, deadline: r.deadline },
  };
}

/** Signs the relayed digest with a §3 PQSigner; returns the executeRelayed calldata and the digest. */
export async function signRelayed(
  r: RelayedExecution,
  signer: PQSigner,
  verifierPk: Hex,
  toVerifierSig: (scheme: Scheme, rawSig: Uint8Array) => Uint8Array,
): Promise<{ digest: Hex; verifierSig: Hex; data: Hex }> {
  const digest = relayedExecutionDigest(r);
  const verifierSig = bytesToHex(toVerifierSig(signer.scheme, await signer.signHash(hexToBytes(digest))));
  return { digest, verifierSig, data: encodeExecuteRelayed(r.calls, r.nonce, r.deadline, verifierPk, verifierSig) };
}

type Wallet = WalletClient<Transport, Chain | undefined, Account>;

/**
 * 7702 setup in ONE type-4 tx sent by the EOA itself: authorization -> implementation (nonce + 1 since the
 * EOA is also the tx sender: executor 'self'), and to = EOA, data = initialize(...), so that
 * msg.sender == address(this) inside initialize.
 */
export async function delegateAndInitialize(
  eoa: Wallet,
  p: { implementation: Address; scheme: Scheme; pkHash: Hex; relayVerifier: Address; proofVerifier: Address },
): Promise<Hex> {
  const authorization = await eoa.signAuthorization({
    account: eoa.account,
    contractAddress: p.implementation,
    executor: 'self',
  });
  return eoa.sendTransaction({
    account: eoa.account,
    chain: eoa.chain,
    to: eoa.account.address,
    data: encodeInitialize(p.scheme, p.pkHash, p.relayVerifier, p.proofVerifier),
    authorizationList: [authorization],
  });
}

/**
 * Last ECDSA act of the EOA: self-call disableEcdsa() -> SETSELFDELEGATE (0xef0100||impl -> 0xef0101||impl).
 * After inclusion the EOA can no longer send ECDSA transactions nor sign 7702 authorizations; only
 * executeRelayed (relayer) and frame transactions remain. Irreversible. Alternative without the EOA key:
 * executeRelayed with calls = [{ to: account, value: 0, data: disableEcdsa() }].
 */
export async function disableEcdsa(eoa: Wallet): Promise<Hex> {
  return eoa.sendTransaction({ account: eoa.account, chain: eoa.chain, to: eoa.account.address, data: encodeDisableEcdsa() });
}

/** The relayer (any funded EOA) submits executeRelayed to the PQ account. */
export async function sendRelayed(
  relayer: Wallet,
  p: { account: Address; calls: readonly Call[]; nonce: bigint; deadline: bigint; verifierPk: Hex; verifierSig: Hex; gas?: bigint },
): Promise<Hex> {
  return relayer.sendTransaction({
    account: relayer.account,
    chain: relayer.chain,
    to: p.account,
    data: encodeExecuteRelayed(p.calls, p.nonce, p.deadline, p.verifierPk, p.verifierSig),
    gas: p.gas,
  });
}

/** Reads the relay nonce (assumes a `relayNonce()` getter: not in SPEC v0, see report). */
export async function readRelayNonce(client: PublicClient, account: Address): Promise<bigint> {
  return client.readContract({ address: account, abi: pqAccountAbi, functionName: 'relayNonce' });
}

/** Delegation state of an address: none, 7702 (0xef0100), or ECDSA-disabled 7851 (0xef0101). */
export async function readDelegation(
  client: PublicClient,
  account: Address,
): Promise<{ kind: 'none' | 'eip7702' | 'ecdsa-disabled' | 'code'; delegate?: Address }> {
  const code = (await client.getCode({ address: account })) ?? '0x';
  if (code === '0x') return { kind: 'none' };
  const c = code.toLowerCase();
  if (c.length === 2 + 46 && c.startsWith('0xef0100')) return { kind: 'eip7702', delegate: `0x${c.slice(8)}` };
  if (c.length === 2 + 46 && c.startsWith('0xef0101')) return { kind: 'ecdsa-disabled', delegate: `0x${c.slice(8)}` };
  return { kind: 'code' };
}
