// Sponsored PQ frame tx (PROOF secp256k1 | VERIFY only_verify | VERIFY pay | SENDER executeRelayed).
// The stored vector was also replayed against go-ethereum hegota-devnet-0 (test/gen/geth_sponsored_test.go:
// same sig hash and tx hash, geth's SECP256K1_VERIFIER accepts the claim).
import { readFileSync } from 'node:fs';
import { decodeFunctionData, getAddress, keccak256, toFunctionSelector, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { describe, expect, test } from 'vitest';
import {
  MAX_VERIFY_GAS,
  Mode,
  SECP256K1_VERIFIER,
  SPONSORED_GAS,
  Scope,
  attachProof,
  buildSponsoredPqFrameTx,
  checkSecp256k1Claim,
  computeSigHash,
  computeTxHash,
  deserialize,
  encodeVerifySponsored,
  pqAccountAbi,
  secp256k1Key,
  secp256k1Proof,
  secp256k1ProofFromSerialized,
  serialize,
  signSponsoredFrameTx,
  validationPrefixGas,
} from '../src/index.ts';
import { SPONSOR_KEY, sponsoredVector } from './gen/sponsored-vector.ts';

const stored = JSON.parse(readFileSync(new URL('./vectors/sponsored-secp256k1.json', import.meta.url), 'utf8'));
const rv = JSON.parse(readFileSync(new URL('../../contracts/test/vectors/relay_vectors.json', import.meta.url), 'utf8'));
const calls = rv.calls.map((c: { to: Address; value: string; data: Hex }) => ({
  to: getAddress(c.to),
  value: BigInt(c.value),
  data: c.data,
}));
const sponsor = privateKeyToAccount(SPONSOR_KEY);

const build = (over: Partial<Parameters<typeof buildSponsoredPqFrameTx>[0]> = {}) =>
  buildSponsoredPqFrameTx({
    chainId: 31337n,
    sender: rv.account,
    nonce: 1n,
    sponsor: sponsor.address,
    fees: { maxPriorityFeePerGas: 10n ** 9n, maxFee: 10n ** 16n },
    calls,
    relayNonce: 0n,
    deadline: BigInt(rv.deadline),
    verifierPk: rv.mldsa65.verifierPk,
    verifierSig: rv.mldsa65.verifierSig,
    ...over,
  });

describe('buildSponsoredPqFrameTx', () => {
  test('layout, flags, targets, selectors', () => {
    const tx = build();
    expect(tx.frames.map((f) => [f.mode, f.flags])).toEqual([
      [Mode.PROOF, 0],
      [Mode.VERIFY, Scope.EXECUTION],
      [Mode.VERIFY, Scope.PAYMENT],
      [Mode.SENDER, 0],
    ]);
    expect(tx.frames[0].target).toBe(SECP256K1_VERIFIER);
    expect(tx.frames[1].target).toBeNull();
    expect(tx.frames[2].target).toBe(sponsor.address);
    expect(tx.frames[3].target).toBeNull();
    expect(tx.frames[0].data.slice(0, 130)).toBe(`${secp256k1Key(sponsor.address)}${'00'.repeat(32)}`);
    expect(secp256k1Key(sponsor.address)).toBe(`0x${'00'.repeat(12)}${sponsor.address.slice(2).toLowerCase()}`);
    expect(encodeVerifySponsored()).toBe(toFunctionSelector('verifySponsored()'));
    expect(encodeVerifySponsored()).toBe('0x8bb4de11');
    expect(tx.frames[1].data).toBe('0x8bb4de11');
    expect(tx.frames[2].data).toBe('0x');
    expect(tx.frames[3].data.slice(0, 10)).toBe('0xefd821c8');
    const d = decodeFunctionData({ abi: pqAccountAbi, data: tx.frames[3].data });
    expect(d.functionName).toBe('executeRelayed');
    expect(d.args[4]).toBe(rv.mldsa65.verifierSig);
  });

  test('the validation prefix is frames 0-2 and stays under MAX_VERIFY_GAS', () => {
    for (const verifierPk of [rv.mldsa65.verifierPk, rv.falcon1024.verifierPk]) {
      const sig = verifierPk === rv.mldsa65.verifierPk ? rv.mldsa65.verifierSig : rv.falcon1024.verifierSig;
      const p = validationPrefixGas(build({ verifierPk, verifierSig: sig }));
      expect(p.endIndex).toBe(2);
      expect(p.execution).toBe(SPONSORED_GAS.proof + SPONSORED_GAS.verify + SPONSORED_GAS.pay);
      expect(p.execution).toBe(50_000n);
      expect(p.execution <= MAX_VERIFY_GAS).toBe(true);
      expect(p.state).toBe(0n);
    }
    expect(() => build({ gas: { verify: 95_000n } })).toThrow(/MAX_VERIFY_GAS/);
  });

  test('rejects a sponsor equal to the account and a wrong signature length', () => {
    expect(() => build({ sponsor: rv.account })).toThrow(/sponsor/);
    expect(() => build({ verifierSig: rv.falcon1024.verifierSig })).toThrow(/verifierSig/);
  });
});

describe('sponsor signature (SECP256K1_VERIFIER claim)', () => {
  test('signs the sig hash, attaches v ‖ r ‖ s, sig hash unchanged, claim holds', async () => {
    const unsigned = build();
    const { tx, sigHash, sponsor: who } = await signSponsoredFrameTx(unsigned, SPONSOR_KEY);
    expect(sigHash).toBe(computeSigHash(unsigned));
    expect(computeSigHash(tx)).toBe(sigHash);
    expect(computeTxHash(tx)).not.toBe(computeTxHash(unsigned)); // the witness changed
    expect(who).toBe(sponsor.address);
    expect((tx.frames[0].data.length - 2) / 2).toBe(129);
    expect(await checkSecp256k1Claim(tx)).toEqual({ ok: true, signer: sponsor.address });
    expect(serialize(deserialize(serialize(tx)))).toBe(serialize(tx));
  });

  test('external signer (viem LocalAccount.sign: raw hash, r ‖ s ‖ v=27/28) gives the same proof', async () => {
    const unsigned = build();
    const a = await signSponsoredFrameTx(unsigned, SPONSOR_KEY);
    const b = await signSponsoredFrameTx(unsigned, (hash) => sponsor.sign({ hash }));
    expect(b.tx.frames[0].data).toBe(a.tx.frames[0].data);
  });

  test('the claim fails for another key, high s, v = 27, a tampered tx', async () => {
    const unsigned = build();
    const { tx } = await signSponsoredFrameTx(unsigned, SPONSOR_KEY);
    const d = tx.frames[0].data;
    const withProof = (p: Hex) => ({ ...tx, frames: tx.frames.map((f, i) => (i === 0 ? { ...f, data: `${d.slice(0, 130)}${p.slice(2)}` as Hex } : f)) });
    const proof = `0x${d.slice(130)}` as Hex;
    // another signer
    const other = await signSponsoredFrameTx(unsigned, `0x${'0'.repeat(60)}8142`).catch((e) => e);
    expect(String(other)).toMatch(/does not prove the claim/);
    // high s (s' = n - s, v flipped): same point, rejected by EIP-2
    const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    const s = BigInt(`0x${proof.slice(68)}`);
    const hi = `0x0${proof[3] === '0' ? '1' : '0'}${proof.slice(4, 68)}${(n - s).toString(16).padStart(64, '0')}` as Hex;
    expect((await checkSecp256k1Claim(withProof(hi))).reason).toBe('high s');
    expect(() => secp256k1Proof({ r: `0x${proof.slice(4, 68)}`, s: `0x${(n - s).toString(16)}`, yParity: 0 })).toThrow(/low/);
    // v = 27 (legacy encoding) is not a recovery id
    const v27 = `0x1b${proof.slice(4)}` as Hex;
    expect((await checkSecp256k1Claim(withProof(v27))).reason).toMatch(/v = 27/);
    // any change to a signed field changes the sig hash: the proof no longer matches
    const tampered = { ...tx, fees: { ...tx.fees, maxFee: tx.fees.maxFee + 1n } };
    expect((await checkSecp256k1Claim(tampered)).ok).toBe(false);
    // attachProof refuses a proof of another length (it would change the sig hash)
    expect(() => attachProof(unsigned, `0x${'11'.repeat(64)}`, 0)).toThrow(/signed length/);
    expect(secp256k1ProofFromSerialized(await sponsor.sign({ hash: keccak256('0x01') })).length).toBe(2 + 130);
  });

  test('stored vector is reproduced (and was replayed on go-ethereum hegota-devnet-0)', async () => {
    const v = await sponsoredVector();
    expect(v).toEqual(stored);
    const tx = deserialize(stored.rawTransaction);
    expect(computeSigHash(tx)).toBe(stored.sigHash);
    expect(computeTxHash(tx)).toBe(stored.txHash);
    expect((await checkSecp256k1Claim(tx)).ok).toBe(true);
  });
});
