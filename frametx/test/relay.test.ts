// Relayed digest: hard-coded vectors, checked against real Solidity (test/solidity/RelayedDigest.t.sol, forge 1.5.1,
// solc 0.8.30) and against viem's EIP-712 implementation.
import { readFileSync } from 'node:fs';
import { decodeFunctionData, hashTypedData, keccak256, toHex, type Address, type Hex } from 'viem';
import { describe, expect, test } from 'vitest';
import {
  EIP712_DOMAIN_TYPEHASH,
  RELAYED_EXECUTION_TYPEHASH,
  SCHEME_ID,
  callsHash,
  domainSeparator,
  encodeDisableEcdsa,
  encodeExecuteRelayed,
  encodeInitialize,
  pqAccountAbi,
  relayedExecutionDigest,
  relayedExecutionTypedData,
  relayedStructHash,
  signRelayed,
  type Call,
  type PQSigner,
} from '../src/index.ts';

type V = {
  chainId: string;
  account: Address;
  calls: { to: Address; value: string; data: Hex }[];
  nonce: string;
  deadline: string;
  callsHash: Hex;
  domainSeparator: Hex;
  structHash: Hex;
  digest: Hex;
};
const file = JSON.parse(readFileSync(new URL('./vectors/relayed-digest.json', import.meta.url), 'utf8')) as {
  typehash: Hex;
  domainTypehash: Hex;
  vectors: V[];
};
const parse = (v: V) => ({
  chainId: BigInt(v.chainId),
  account: v.account,
  calls: v.calls.map((c) => ({ ...c, value: BigInt(c.value) })) as Call[],
  nonce: BigInt(v.nonce),
  deadline: BigInt(v.deadline),
});

describe('RelayedExecution EIP-712 digest', () => {
  test('type hashes', () => {
    expect(RELAYED_EXECUTION_TYPEHASH).toBe(file.typehash);
    expect(EIP712_DOMAIN_TYPEHASH).toBe(file.domainTypehash);
    expect(RELAYED_EXECUTION_TYPEHASH).toBe(keccak256(toHex('RelayedExecution(bytes32 callsHash,uint256 nonce,uint256 deadline)')));
  });

  for (const [i, v] of file.vectors.entries()) {
    test(`vector ${i} (Solidity-checked)`, () => {
      const r = parse(v);
      expect(callsHash(r.calls)).toBe(v.callsHash);
      expect(domainSeparator(r.chainId, r.account)).toBe(v.domainSeparator);
      expect(relayedStructHash(r)).toBe(v.structHash);
      expect(relayedExecutionDigest(r)).toBe(v.digest);
      expect(hashTypedData(relayedExecutionTypedData(r))).toBe(v.digest);
    });
  }

  test('digest binds chain id, account, nonce, deadline and every call field', () => {
    const r = parse(file.vectors[0]);
    const d = relayedExecutionDigest(r);
    const variants = [
      { ...r, chainId: 10n },
      { ...r, account: '0x5555555555555555555555555555555555555556' as Address },
      { ...r, nonce: 1n },
      { ...r, deadline: r.deadline + 1n },
      { ...r, calls: [{ ...r.calls[0], value: 1n }, r.calls[1]] },
      { ...r, calls: [r.calls[0], { ...r.calls[1], data: '0xa9059cbc' as Hex }] },
      { ...r, calls: [r.calls[1], r.calls[0]] },
    ];
    for (const x of variants) expect(relayedExecutionDigest(x)).not.toBe(d);
  });

  test('signRelayed signs the digest and builds executeRelayed calldata', async () => {
    const r = parse(file.vectors[0]);
    let seen: Hex | undefined;
    const signer: PQSigner = {
      scheme: 'falcon1024',
      kind: 'noble',
      getPublicKey: async () => new Uint8Array(),
      signHash: async (h) => ((seen = toHex(h)), new Uint8Array([1, 2, 3])),
    };
    const pk = '0xabcd' as Hex;
    const out = await signRelayed(r, signer, pk, () => new Uint8Array([9, 9]));
    expect(seen).toBe(file.vectors[0].digest);
    expect(out.verifierSig).toBe('0x0909');
    const dec = decodeFunctionData({ abi: pqAccountAbi, data: out.data });
    expect(dec.functionName).toBe('executeRelayed');
    expect(dec.args).toEqual([r.calls, r.nonce, r.deadline, pk, '0x0909']);
    expect(out.data).toBe(encodeExecuteRelayed(r.calls, r.nonce, r.deadline, pk, '0x0909'));
  });
});

test('selectors of the PQAccount ABI', () => {
  const sel = (sig: string) => keccak256(toHex(sig)).slice(0, 10);
  expect(encodeDisableEcdsa()).toBe(sel('disableEcdsa()'));
  const init = encodeInitialize('mldsa65', `0x${'11'.repeat(32)}`, '0x1111111111111111111111111111111111111111', '0x2222222222222222222222222222222222222222');
  expect(init.slice(0, 10)).toBe(sel('initialize(uint8,bytes32,address,address)'));
  expect(BigInt(`0x${init.slice(10, 74)}`)).toBe(BigInt(SCHEME_ID.mldsa65));
  expect(encodeExecuteRelayed([], 0n, 0n, '0x', '0x').slice(0, 10)).toBe(
    sel('executeRelayed((address,uint256,bytes)[],uint256,uint256,bytes,bytes)'),
  );
});

describe("audit 2026-12-16: ERC-1271 message digest",  () => {
  test('matches PQAccount.messageDigest (contracts/test/vectors/erc1271_vectors.json)', async () => {
    const { readFileSync } = await import('node:fs');
    const v = JSON.parse(readFileSync(new URL('../../contracts/test/vectors/erc1271_vectors.json', import.meta.url), 'utf8'));
    const { messageDigest } = await import('../src/relay.ts');
    expect(messageDigest(BigInt(v.chainId), v.account, v.hash)).toBe(v.messageDigest);
    // bound to the account and the chain
    expect(messageDigest(BigInt(v.chainId) + 1n, v.account, v.hash)).not.toBe(v.messageDigest);
  });
  test('encodes rotateKey', async () => {
    const { encodeRotateKey } = await import('../src/relay.ts');
    const data = encodeRotateKey(4, `0x${'11'.repeat(32)}`, `0x${'22'.repeat(20)}`, `0x${'00'.repeat(20)}`);
    expect(data.length).toBe(2 + 8 + 4 * 64);
  });
});
