import { bytesToHex, concat, encodeFunctionData, hexToBytes, keccak256, type Address, type Hex } from 'viem';
import { createHash } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import {
  CPSB,
  DEFAULT_GAS,
  MAX_VERIFY_GAS,
  PROOF_VERIFIER_GAS_MEASURED,
  proofGasFromMeasured,
  Mode,
  SCHEME_SIZES,
  Scope,
  attachProof,
  buildPqFrameTx,
  computeSigHash,
  computePayloadHash,
  computeTxHash,
  deserialize,
  encodeExecute,
  gasBreakdown,
  pqAccountAbi,
  proofOf,
  serialize,
  signPqFrameTx,
  validateStatic,
  validationPrefixGas,
  type Call,
  type FrameTx,
  type PQSigner,
  type Scheme,
} from '../src/index.ts';

// ---- an independent RLP encoder (no viem) to recompute the hashes from first principles
type Item = Uint8Array | Item[];
const beBytes = (n: bigint): Uint8Array => {
  if (n === 0n) return new Uint8Array();
  let h = n.toString(16);
  if (h.length % 2) h = `0${h}`;
  return Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
};
const cat = (...a: Uint8Array[]) => {
  const out = new Uint8Array(a.reduce((s, x) => s + x.length, 0));
  let o = 0;
  for (const x of a) (out.set(x, o), (o += x.length));
  return out;
};
const header = (len: number, short: number) =>
  len < 56 ? Uint8Array.of(short + len) : cat(Uint8Array.of(short + 55 + beBytes(BigInt(len)).length), beBytes(BigInt(len)));
function rlp(x: Item): Uint8Array {
  if (x instanceof Uint8Array) return x.length === 1 && x[0] < 0x80 ? x : cat(header(x.length, 0x80), x);
  const body = cat(...x.map(rlp));
  return cat(header(body.length, 0xc0), body);
}
const b = (h: Hex | null) => (h ? hexToBytes(h) : new Uint8Array());
function indepSigHash(tx: FrameTx): Hex {
  const frames: Item[] = tx.frames.map((f) => {
    const proof = f.mode === 3;
    const n = b(f.data).length - 66;
    const data: Item = proof ? cat(b(f.data).slice(0, 66), Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255)) : b(f.data);
    return [beBytes(BigInt(f.mode)), beBytes(BigInt(proof ? f.flags | 0x40 : f.flags)), b(f.target), [beBytes(f.gasLimit), beBytes(f.stateGasLimit)], beBytes(f.value), data];
  });
  const payload: Item = [
    beBytes(tx.chainId),
    [],
    beBytes(tx.nonce),
    b(tx.sender),
    frames,
    [beBytes(tx.fees.maxFee), beBytes(tx.fees.maxPriorityFeePerGas)],
    [],
  ];
  // node:crypto's SHAKE256, not the @noble one under test
  return `0x${createHash('shake256', { outputLength: 40 }).update(cat(Uint8Array.of(6), rlp(payload))).digest('hex').slice(0, 64)}`;
}

// ---- fixtures
const sender: Address = '0x1111111111111111111111111111111111111111';
const proofVerifier: Address = '0x2222222222222222222222222222222222222222';
const calls: Call[] = [
  { to: '0x3333333333333333333333333333333333333333', value: 10n ** 15n, data: '0x' },
  { to: '0x4444444444444444444444444444444444444444', value: 0n, data: '0xa9059cbb' },
];
const pkFor = (s: Scheme): Hex => bytesToHex(Uint8Array.from({ length: SCHEME_SIZES[s].verifierPk }, (_, i) => (i * 7 + 1) & 0xff));
const sigFor = (s: Scheme): Hex => bytesToHex(Uint8Array.from({ length: SCHEME_SIZES[s].verifierSig }, (_, i) => (i * 13 + 5) & 0xff));
const build = (s: Scheme) =>
  buildPqFrameTx({
    chainId: 9n,
    sender,
    nonce: 3n,
    fees: { maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 7n },
    proofVerifier,
    verifierPk: pkFor(s),
    sigLength: SCHEME_SIZES[s].verifierSig,
    calls,
  });

describe.each(['mldsa65', 'falcon1024'] as Scheme[])('buildPqFrameTx %s', (s) => {
  test('frame layout PROOF / VERIFY / SENDER', () => {
    const tx = build(s);
    const [p, v, x] = tx.frames;
    expect(tx.frames.map((f) => f.mode)).toEqual([Mode.PROOF, Mode.VERIFY, Mode.SENDER]);
    expect(p.target).toBe(proofVerifier);
    expect(p.flags).toBe(0);
    expect(p.stateGasLimit).toBe(0n);
    expect(p.data.slice(0, 6)).toBe('0x2020');
    expect(p.data.slice(6, 70)).toBe(keccak256(pkFor(s)).slice(2)); // key = pkHash
    expect(p.data.slice(70, 134)).toBe('0'.repeat(64)); // msg = 0 -> sig hash
    expect(proofOf(p).length).toBe(2 + 2 * (SCHEME_SIZES[s].verifierPk + SCHEME_SIZES[s].verifierSig));
    expect(v.flags).toBe(Scope.EXECUTION_AND_PAYMENT);
    expect(v.target).toBeNull();
    expect(v.data).toBe(encodeFunctionData({ abi: pqAccountAbi, functionName: 'verify' }));
    expect(v.data).toBe(keccak256('0x' + Buffer.from('verify()').toString('hex') as Hex).slice(0, 10));
    expect(x.flags).toBe(0);
    expect(x.value).toBe(0n);
    expect(x.data).toBe(encodeExecute(calls));
    expect(x.data.slice(0, 10)).toBe(
      keccak256(('0x' + Buffer.from('execute((address,uint256,bytes)[])').toString('hex')) as Hex).slice(0, 10),
    );
    expect(x.stateGasLimit).toBe((2n * 64n + 120n) * CPSB);
    validateStatic(tx);
  });

  test('sig hash: independent RLP and SHAKE256, invariant under attachProof; tx hash = sig hash', () => {
    const tx = build(s);
    const h = computeSigHash(tx);
    expect(indepSigHash(tx)).toBe(h);
    const signed = attachProof(tx, concat([pkFor(s), sigFor(s)]));
    expect(computeSigHash(signed)).toBe(h);
    expect(indepSigHash(signed)).toBe(h);
    expect(computeTxHash(signed)).toBe(h);
    expect(computePayloadHash(signed)).not.toBe(computePayloadHash(tx));
    expect(deserialize(serialize(signed))).toEqual({ ...signed, sender: signed.sender.toLowerCase() });
    expect(() => attachProof(tx, concat([pkFor(s), sigFor(s), '0x00']))).toThrow(/signed length/);
  });

  test('max_fee and gas formulas recomputed by hand', () => {
    const tx = build(s);
    const g = gasBreakdown(tx);
    const tokens = (h: Hex) => [...hexToBytes(h)].reduce((t, x) => t + (x === 0 ? 1n : 4n), 0n);
    const [p, v, x] = tx.frames;
    const proofLen = BigInt(SCHEME_SIZES[s].verifierPk + SCHEME_SIZES[s].verifierSig);
    const intrinsic = 12_000n + 3n * 475n + 4n * (tokens(p.data.slice(0, 134) as Hex) + 4n * proofLen + tokens(v.data) + tokens(x.data));
    expect(g.intrinsic).toBe(intrinsic);
    // len(rlp(frame)) by the independent encoder
    const enc = (f: (typeof tx.frames)[0]) =>
      rlp([beBytes(BigInt(f.mode)), beBytes(BigInt(f.flags)), b(f.target), [beBytes(f.gasLimit), beBytes(f.stateGasLimit)], beBytes(f.value), b(f.data)]).length;
    const content = BigInt(tx.frames.map(enc).reduce((a, c) => a + c, 0));
    expect(g.contentBytes).toBe(content);
    expect(g.calldataFloor).toBe(12_000n + 64n * content);
    const sumE = p.gasLimit + v.gasLimit + x.gasLimit;
    const sumS = x.stateGasLimit;
    const standard = intrinsic + sumE + sumS;
    const mg = standard > g.calldataFloor + sumS ? standard : g.calldataFloor + sumS;
    expect(g.maxGas).toBe(mg);
    expect(tx.fees.maxFee).toBe(mg * (2n * 7n + 10n ** 9n));
    // ML-DSA-65: the 41 KB proof makes the EIP-7976 floor set max_gas
    expect(g.floorBinds).toBe(s === 'mldsa65');
  });

  test('default PROOF limit = proofGasFromMeasured(forge measurement of the PROOF verifier)', () => {
    const tx = build(s);
    expect(tx.frames[0].gasLimit).toBe(DEFAULT_GAS.proof[s]);
    expect(DEFAULT_GAS.proof[s]).toBe(proofGasFromMeasured(PROOF_VERIFIER_GAS_MEASURED[s]));
    expect(DEFAULT_GAS.proof).toMatchObject({ mldsa65: 1_230_517n, falcon1024: 1_099_409n });
    // the limit covers the measured execution, the cold access to the verifier (2,600) and a margin
    expect(DEFAULT_GAS.proof[s] - PROOF_VERIFIER_GAS_MEASURED[s] > 2_600n + 90_000n).toBe(true);
  });

  test('the PQ proof frame alone exceeds the public-mempool MAX_VERIFY_GAS', () => {
    const tx = build(s);
    expect(validationPrefixGas(tx).endIndex).toBe(1);
    expect(validationPrefixGas(tx).execution > MAX_VERIFY_GAS).toBe(true);
  });

  test('signPqFrameTx with a mock §3 signer', async () => {
    const tx = build(s);
    let seen: Uint8Array | undefined;
    const signer: PQSigner = {
      scheme: s,
      kind: 'noble',
      getPublicKey: async () => new Uint8Array(),
      signHash: async (hh) => ((seen = hh), new Uint8Array(10)),
    };
    const { tx: signed, sigHash } = await signPqFrameTx(tx, signer, pkFor(s), () => hexToBytes(sigFor(s)));
    expect(bytesToHex(seen!)).toBe(computeSigHash(tx));
    expect(sigHash).toBe(computeSigHash(signed));
    expect(proofOf(signed.frames[0])).toBe(concat([pkFor(s), sigFor(s)]));
  });
});

test('wrong sigLength for a known scheme is rejected', () => {
  expect(() =>
    buildPqFrameTx({
      chainId: 9,
      sender,
      nonce: 0,
      fees: { maxPriorityFeePerGas: 1n, maxFee: 10n ** 18n },
      proofVerifier,
      verifierPk: pkFor('falcon1024'),
      sigLength: 2000,
      calls,
    }),
  ).toThrow(/sigLength/);
});

test('static constraints', () => {
  const tx = build('falcon1024');
  const bad1 = structuredClone(tx);
  bad1.frames = [bad1.frames[1], bad1.frames[0], bad1.frames[2]];
  expect(() => validateStatic(bad1)).toThrow(/PROOF frames must lead/);
  const bad2 = structuredClone(tx);
  bad2.frames[0].data = `0x2020${'00'.repeat(64)}`;
  expect(() => validateStatic(bad2)).toThrow(/key is zero/);
  const bad3 = structuredClone(tx);
  bad3.frames[1].value = 1n;
  expect(() => validateStatic(bad3)).toThrow(/only SENDER/);
  const bad4 = structuredClone(tx);
  bad4.frames[1].target = proofVerifier;
  expect(() => validateStatic(bad4)).toThrow(/APPROVE_EXECUTION/);
});
