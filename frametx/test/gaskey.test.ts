// Gas-key PQ frame tx (PROOF secp256k1 | VERIFY verifyGasKey, flags 3 | SENDER executeRelayed): devnet-1 public route.
import { readFileSync } from 'node:fs';
import { encodeFunctionResult, getAddress, toEventSelector, toFunctionSelector, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { describe, expect, test } from 'vitest';
import {
  GAS_KEY_GAS,
  MAX_VERIFY_GAS,
  Mode,
  SECP256K1_VERIFIER,
  Scope,
  buildGasKeyFrameTx,
  buildOnboardFrameTx,
  buildPqFrameTx,
  buildSponsoredPqFrameTx,
  checkSecp256k1Claim,
  computeSigHash,
  computeTxHash,
  decodeGasKey,
  deserialize,
  encodeSetGasKey,
  encodeVerifyGasKey,
  gasGateAbi,
  publicMempoolRejection,
  serialize,
  signGasKeyFrameTx,
  validationPrefixGas,
} from '../src/index.ts';

const rv = JSON.parse(readFileSync(new URL('../../contracts/test/vectors/relay_vectors.json', import.meta.url), 'utf8'));
const calls = rv.calls.map((c: { to: Address; value: string; data: Hex }) => ({ to: getAddress(c.to), value: BigInt(c.value), data: c.data }));
const KEY: Hex = `0x${'0'.repeat(60)}8141`;
const gasKey = privateKeyToAccount(KEY);
const other: Address = '0x2222222222222222222222222222222222222222';

const common = {
  chainId: 31337n,
  sender: rv.account as Address,
  nonce: 1n,
  calls,
  relayNonce: 0n,
  deadline: BigInt(rv.deadline),
  verifierPk: rv.falcon1024.verifierPk as Hex,
  verifierSig: rv.falcon1024.verifierSig as Hex,
  fees: { maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 7n },
};
const build = (over: Partial<Parameters<typeof buildGasKeyFrameTx>[0]> = {}) => buildGasKeyFrameTx({ ...common, gasKey: gasKey.address, ...over });

describe('buildGasKeyFrameTx', () => {
  test('layout, and the prefix the devnet-1 public mempool admits', () => {
    for (const s of ['mldsa65', 'falcon1024']) {
      const tx = build({ verifierPk: rv[s].verifierPk, verifierSig: rv[s].verifierSig });
      expect(tx.frames.map((f) => [f.mode, f.flags, f.target])).toEqual([
        [Mode.PROOF, 0, SECP256K1_VERIFIER],
        [Mode.VERIFY, Scope.EXECUTION_AND_PAYMENT, null],
        [Mode.SENDER, 0, null],
      ]);
      expect(tx.frames[1].data).toBe(toFunctionSelector('verifyGasKey()'));
      expect(tx.frames[2].data.slice(0, 10)).toBe('0xefd821c8');
      const p = validationPrefixGas(tx);
      expect(p.endIndex).toBe(1);
      expect(p.execution).toBe(GAS_KEY_GAS.proof + GAS_KEY_GAS.verify);
      expect(p.execution < MAX_VERIFY_GAS).toBe(true);
      expect(publicMempoolRejection(tx)).toBeUndefined();
    }
    expect(() => build({ gas: { verify: 97_000n } })).toThrow(/MAX_VERIFY_GAS/);
    expect(() => build({ maxFeePerTx: 1n })).toThrow(/maxFeePerTx/);
  });

  test('signature: the sig hash, which is the tx hash; any change breaks the claim', async () => {
    const unsigned = build();
    const { tx, sigHash, gasKey: who } = await signGasKeyFrameTx(unsigned, KEY);
    expect(who).toBe(gasKey.address);
    expect(sigHash).toBe(computeSigHash(unsigned));
    expect(computeTxHash(tx)).toBe(sigHash);
    expect(await checkSecp256k1Claim(tx)).toEqual({ ok: true, signer: gasKey.address });
    expect(serialize(deserialize(serialize(tx)))).toBe(serialize(tx));
    const byHash = await signGasKeyFrameTx(unsigned, (hash) => gasKey.sign({ hash }));
    expect(byHash.tx).toEqual(tx);
    const tampered = structuredClone(tx);
    tampered.frames[2].data = `${tampered.frames[2].data.slice(0, -2)}01` as Hex;
    expect((await checkSecp256k1Claim(tampered)).ok).toBe(false);
    await expect(signGasKeyFrameTx(unsigned, `0x${'11'.repeat(32)}`)).rejects.toThrow(/does not prove the claim/);
  });

  test('the devnet-0 routes are refused by the same check, with the reason', () => {
    const direct = buildPqFrameTx({ ...common, proofVerifier: other, sigLength: 2088 });
    expect(publicMempoolRejection(direct)).toMatch(/PROOF verifier is a contract/);
    const sponsored = buildSponsoredPqFrameTx({ ...common, sponsor: gasKey.address });
    expect(publicMempoolRejection(sponsored)).toMatch(/approve execution and payment in one/);
  });
});

test('ABI: selectors of yul/PQGasGate.yul, gasKey() decoding, setGasKey guards', () => {
  expect(toFunctionSelector('setGasKey(address,uint96)')).toBe('0x42f251bd');
  expect(toFunctionSelector('gasKey()')).toBe('0x325ab0ed');
  expect(encodeVerifyGasKey()).toBe('0xfe38b24d');
  expect(toEventSelector('GasKeySet(address,uint96)')).toBe('0xc7cc21f97516efd0a993cba8364436c96d540dc9473cc7ae9630451f605cd244');
  const enc = (key: Address, cap: bigint) => encodeFunctionResult({ abi: gasGateAbi, functionName: 'gasKey', result: [key, cap] });
  expect(decodeGasKey(enc(gasKey.address, 5n))).toEqual({ key: gasKey.address, maxFeePerTx: 5n });
  expect(decodeGasKey(enc('0x0000000000000000000000000000000000000000', 0n))).toBeUndefined();
  expect(() => encodeSetGasKey(gasKey.address, 2n ** 96n)).toThrow(/96 bits/);
  expect(() => encodeSetGasKey(gasKey.address, 0n)).toThrow(/nothing/);
  expect(encodeSetGasKey('0x0000000000000000000000000000000000000000', 0n).length).toBe(2 + 8 + 128);
});

test('onboarding with a gas key: fifth SENDER frame, still public', () => {
  const base = {
    chainId: 1337,
    account: gasKey.address,
    nonce: 0,
    implementation: other,
    scheme: 'falcon1024' as const,
    pkHash: `0x${'12'.repeat(32)}` as Hex,
    relayVerifier: other,
    proofVerifier: other,
    fees: { maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 7n },
  };
  const tx = buildOnboardFrameTx({ ...base, gasKey: { key: gasKey.address, maxFeePerTx: 7n } });
  expect(tx.frames.length).toBe(5);
  expect(tx.frames[4]).toMatchObject({ mode: Mode.SENDER, target: null, data: encodeSetGasKey(gasKey.address, 7n) });
  expect(publicMempoolRejection(tx)).toBeUndefined();
  expect(buildOnboardFrameTx(base).frames.length).toBe(4);
});
