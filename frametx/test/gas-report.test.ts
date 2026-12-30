// Gas decomposition (src/gas-report.ts) against values computed by hand from the EIPs, and replays of real receipts.
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import { toRlp, type Address, type Hex } from 'viem';
import {
  classicFloor,
  classicIntrinsic,
  decodeMeterResult,
  frameIntrinsicDetail,
  frameItem,
  gasBreakdown,
  meterInitcode,
  Mode,
  reconcileClassic,
  reconcileFrame,
  rpc,
  SECP256K1_VERIFIER,
  settleFrameGas,
  stateGasFromPrestateDiff,
  toJson,
  type FrameTx,
} from '../src/index.ts';

const SENDER: Address = '0x1111111111111111111111111111111111111111';
const OTHER: Address = '0x2222222222222222222222222222222222222222';
const SPONSOR: Address = '0x9ea03b64a747b2021ece29695038ee914f1106df';

describe('classic intrinsic (EIP-2780 / EIP-2028 / EIP-3860 / EIP-2930 / EIP-7981)', () => {
  test('ETH transfer to an existing account: 12,000 + 3,000 + 6,000 = 21,000, floor 21,000', () => {
    const tx = { type: 2, from: SENDER, to: OTHER, value: 1n, input: '0x' as Hex };
    expect(classicIntrinsic(tx).total).toBe(21_000n);
    expect(classicFloor(tx).total).toBe(21_000n);
  });
  test('call 0x00ff without value: 12,000 + 3,000 + 4 + 16 = 15,020 ; floor 15,000 + 64 × 2 = 15,128', () => {
    const tx = { type: 2, from: SENDER, to: OTHER, value: 0n, input: '0x00ff' as Hex };
    const i = classicIntrinsic(tx);
    expect([i.base, i.recipient, i.value, i.calldata, i.total]).toEqual([12_000n, 3_000n, 0n, 20n, 15_020n]);
    expect(classicFloor(tx).total).toBe(15_128n);
  });
  test('creation, 64 non-zero bytes of initcode: 12,000 + 12,000 + 64 × 16 + 2 × 2 = 25,028 ; floor 24,000 + 64 × 64 = 28,096', () => {
    const tx = { type: 2, from: SENDER, to: null, value: 0n, input: `0x${'ab'.repeat(64)}` as Hex };
    const i = classicIntrinsic(tx);
    expect([i.recipient, i.calldata, i.initcodeWords, i.total]).toEqual([12_000n, 1_024n, 4n, 25_028n]);
    expect(classicFloor(tx).total).toBe(28_096n);
  });
  test('type 4 to self, 1 authorization, 4 non-zero bytes: 12,000 + 64 + 7,816 = 19,880 ; floor 12,000 + 256', () => {
    const tx = { type: 4, from: SENDER, to: SENDER, value: 0n, input: '0x8bb4de11' as Hex, authorizationCount: 1 };
    expect(classicIntrinsic(tx).total).toBe(19_880n);
    expect(classicFloor(tx).total).toBe(12_256n);
  });
  test('access list 1 address + 1 key: + 2,400 + 1,900 + 64 × 52 ; floor + 64 × 52', () => {
    const tx = {
      type: 2,
      from: SENDER,
      to: OTHER,
      value: 0n,
      input: '0x' as Hex,
      accessList: [{ address: OTHER, storageKeys: [`0x${'00'.repeat(32)}` as Hex] }],
    };
    expect(classicIntrinsic(tx).total).toBe(15_000n + 2_400n + 1_900n + 3_328n);
    expect(classicFloor(tx).total).toBe(15_000n + 3_328n);
  });
});

describe('classic reconciliation', () => {
  const tx = { type: 2, from: SENDER, to: OTHER, value: 0n, input: '0x00ff' as Hex };
  test('independent call measure: exact when Σ = receipt', () => {
    // intrinsic 15,020 + call 50,000 (of which 1 new slot = 97,920? no: 48,000 exec + 0 state)
    const b = reconcileClassic({ tx, gasUsed: 65_020n, state: { value: 0n, method: 'test' }, callGas: { value: 50_000n, method: 'test' } });
    expect(b.reconciliation).toMatchObject({ status: 'exacte', gap: 0n });
    expect(b.execution.value).toBe(50_000n);
  });
  test('state gas inside the measured call is split out; floor compared with the total', () => {
    const state = 64n * 1530n; // one new slot
    const b = reconcileClassic({ tx, gasUsed: 15_020n + 30_000n + state, state: { value: state, method: 'diff' }, callGas: { value: 30_000n + state, method: 'meter' } });
    expect(b.execution.value).toBe(30_000n);
    expect(b.reconciliation.status).toBe('exacte');
  });
  test('floor binds (EIP-8037: max(total, floor)) and the top-up is shown', () => {
    const big = { ...tx, input: `0x${'ff'.repeat(1000)}` as Hex }; // intrinsic 15,000 + 16,000 ; floor 15,000 + 64,000
    const b = reconcileClassic({ tx: big, gasUsed: 79_000n, state: { value: 0n, method: 'diff' }, callGas: { value: 10_000n, method: 'meter' } });
    expect(b.floorBinds).toBe(true);
    expect(b.floorTopUp).toBe(79_000n - 41_000n);
    expect(b.reconciliation.status).toBe('exacte');
  });
  test('a mismatch is reported, never absorbed', () => {
    const b = reconcileClassic({ tx, gasUsed: 65_021n, state: { value: 0n, method: 't' }, callGas: { value: 50_000n, method: 't' } });
    expect(b.reconciliation).toMatchObject({ status: 'écart', gap: 1n });
  });
  test('refund is capped at gas/5', () => {
    const b = reconcileClassic({ tx, gasUsed: 52_016n, state: { value: 0n, method: 't' }, callGas: { value: 50_000n, method: 't' }, refund: { value: 1_000_000n, method: 't' } });
    expect(b.refund.value).toBe(65_020n / 5n);
    expect(b.reconciliation.status).toBe('exacte');
  });
  test('without a call measure, execution is deduced (status says so)', () => {
    const b = reconcileClassic({ tx, gasUsed: 20_020n, state: { value: 0n, method: 't' } });
    expect(b.execution.value).toBe(5_000n);
    expect(b.reconciliation.status).toBe('déduite');
  });
});

describe('state gas from a prestate diff (EIP-8037, CPSB 1,530)', () => {
  test('new slot, cleared slot, new account with code, new delegation, fee recipient ignored', () => {
    const d = stateGasFromPrestateDiff(
      {
        pre: {
          [OTHER]: { balance: '0x1', nonce: 1, code: '0x6000', storage: { '0x01': '0x05' } },
          '0x0000000000000000000000000000000000000000': { balance: '0x10' },
          [SENDER]: { balance: '0x10', nonce: 3 },
        },
        post: {
          [OTHER]: { storage: { '0x02': '0x07' } }, // 0x01 cleared (omitted), 0x02 new
          '0x3333333333333333333333333333333333333333': { balance: '0x0', nonce: 1, code: `0x${'60'.repeat(100)}` },
          [SENDER]: { nonce: 4, code: `0xef0100${'44'.repeat(20)}` },
          '0x0000000000000000000000000000000000000000': { balance: '0x20' },
        },
      },
      ['0x0000000000000000000000000000000000000000'],
    );
    expect(d.newSlots.length).toBe(1);
    expect(d.clearedSlots).toBe(1);
    expect(d.newAccounts).toEqual(['0x3333333333333333333333333333333333333333']);
    expect(d.codeDeposits).toEqual([{ address: '0x3333333333333333333333333333333333333333', bytes: 100 }]);
    expect(d.newDelegations).toEqual([SENDER.toLowerCase()]);
    expect(d.stateBytes).toBe(64n + 120n + 100n + 23n);
    expect(d.gas).toBe(307n * 1530n);
  });
});

// A small frame tx whose numbers are computed by hand below.
const verifyData: Hex = '0x8bb4de11';
const proofFrameData: Hex = `0x2020${'00'.repeat(12)}${SPONSOR.slice(2)}${'00'.repeat(32)}${'ab'.repeat(65)}`;
const smallTx = (senderLimit = 20_000n, verifyLimit = 5_000n): FrameTx => ({
  chainId: 31337n,
  nonceKeys: [],
  nonce: 1n,
  sender: SENDER,
  frames: [
    { mode: Mode.PROOF, flags: 0, target: SECP256K1_VERIFIER, gasLimit: 4_000n, stateGasLimit: 0n, value: 0n, data: proofFrameData },
    { mode: Mode.VERIFY, flags: 2, target: null, gasLimit: verifyLimit, stateGasLimit: 0n, value: 0n, data: verifyData },
    { mode: Mode.SENDER, flags: 0, target: null, gasLimit: senderLimit, stateGasLimit: 100_000n, value: 0n, data: '0x' },
  ],
  fees: { maxFee: 10n ** 15n, maxPriorityFeePerGas: 1n },
  blobVersionedHashes: [],
});

describe('EIP-8141 intrinsic and floor, by hand', () => {
  test('intrinsic = 12,000 + 3 × 475 + claim 4 × (2 × 4 + 12 + 20 × 4 + 32) + proof 4 × 4 × 65 + VERIFY 4 × 16 = 15,057', () => {
    const i = frameIntrinsicDetail(smallTx());
    expect(i.base).toBe(12_000n);
    expect(i.perFrame).toBe(1_425n);
    expect(i.dataWeighted).toBe(4n * (8n + 12n + 80n + 32n) + 64n); // 528 + 64
    expect(i.proofUniform).toBe(1_040n);
    expect(i.total).toBe(15_057n);
  });
  test('floor = 12,000 + 64 × (164 + 15 + 15 − 65) + 48 × 65 = 23,376 (RLP lengths by hand)', () => {
    const tx = smallTx(100_000n, 40_000n);
    // PROOF: [0x03, 0x80, 21 B target, [0x820fa0, 0x80] (5), 0x80, 0xb883 + 131 B (133)] = 162 B payload -> 0xf8a2 -> 164
    // VERIFY: [0x01, 0x02, 0x80, [0x829c40, 0x80] (5), 0x80, 0x84 + 4 B (5)] = 14 -> 15
    // SENDER: [0x02, 0x80, 0x80, [0x830186a0, 0x83 0186a0] (9), 0x80, 0x80] = 14 -> 15
    const lens = tx.frames.map((f) => (toRlp(frameItem(f) as never).length - 2) / 2);
    expect(lens).toEqual([164, 15, 15]);
    expect(gasBreakdown(tx).calldataFloor).toBe(23_376n);
  });
});

describe('EIP-8141 settlement and reconciliation', () => {
  test('exact: max(15,057 + 4,000 + 4,318 + 20,000, floor) + 97,920', () => {
    const tx = smallTx();
    const state = 97_920n;
    const expected = 15_057n + 4_000n + 4_318n + 18_000n + state;
    const b = reconcileFrame(tx, {
      gasUsed: expected,
      frames: [
        { status: 1, execution: 4_000n, state: 0n },
        { status: 1, execution: 4_318n, state: 0n },
        { status: 1, execution: 18_000n, state },
      ],
    });
    expect(b.reconciliation).toMatchObject({ status: 'exacte', gap: 0n });
    expect(b.floorBinds).toBe(false);
    expect(b.frames[0].executionConsumed?.value).toBe(3_100n); // warm 100 + secp256k1 3,000
    expect(b.unused).toBe(0n + 682n + 2_000n + 2_080n);
  });
  test('floor binds: the execution side is lifted to the floor, state stays on top', () => {
    const tx = smallTx(2_000n, 200n);
    const floor = gasBreakdown(tx).calldataFloor;
    const execSide = 15_057n + 4_000n + 100n + 1_000n;
    expect(floor > execSide).toBe(true);
    const b = reconcileFrame(tx, {
      gasUsed: floor + 64n * 1530n,
      frames: [
        { status: 1, execution: 4_000n, state: 0n },
        { status: 1, execution: 100n, state: 0n },
        { status: 1, execution: 1_000n, state: 64n * 1530n },
      ],
    });
    expect(b.floorBinds).toBe(true);
    expect(b.floorTopUp).toBe(floor - execSide);
    expect(b.reconciliation.status).toBe('exacte');
  });
  test('a PROOF frame not billed at its limit and a gap are both reported', () => {
    const b = reconcileFrame(smallTx(), {
      gasUsed: 50_000n,
      frames: [
        { status: 1, execution: 3_100n, state: 0n },
        { status: 1, execution: 4_318n, state: 0n },
        { status: 1, execution: 18_000n, state: 0n },
      ],
    });
    expect(b.warnings.join()).toMatch(/PROOF/);
    expect(b.reconciliation.status).toBe('écart');
    expect(b.reconciliation.gap).toBe(50_000n - (15_057n + 3_100n + 4_318n + 18_000n));
  });
});

describe("replay: reth receipt of a sponsored Falcon-1024 frame tx (Renaud, hegota-devnet-0)", () => {
  // frameReceipts as returned by the devnet RPC; intrinsic, floor and max_gas as printed by e2e:8141
  const frames = [
    { limitExecution: 4_000n, limitState: 0n, execution: 0xfa0n, state: 0n },
    { limitExecution: 40_000n, limitState: 0n, execution: 0x10den, state: 0n },
    { limitExecution: 6_000n, limitState: 0n, execution: 0xbb8n, state: 0n },
    { limitExecution: 1_150_000n, limitState: 379_440n, execution: 0xa8af9n, state: 0n },
  ];
  const s = settleFrameGas({ intrinsic: 78_232n, calldataFloor: 319_648n, frames });
  test('the announced max_gas 1,657,672 is intrinsic + Σ limits (the limits are the sponsored defaults)', () => {
    expect(s.maxGas).toBe(1_657_672n);
  });
  test('frames: PROOF 4,000 (= limit), VERIFY 4,318, pay 3,000, SENDER 690,937 ; state 0', () => {
    expect(frames.map((f) => f.execution)).toEqual([4_000n, 4_318n, 3_000n, 690_937n]);
    expect(s.sumExecution).toBe(702_255n);
    expect(s.sumState).toBe(0n);
  });
  test('expected gasUsed = 78,232 + 702,255 = 780,487 (floor 319,648 does not bind, no refund)', () => {
    expect(s.floorBinds).toBe(false);
    expect(s.expected).toBe(780_487n);
  });
});

// Real receipts captured on a local ethrex node by the e2e scripts (frames: devnet-1, classic: devnet-0), replayed here.
const fixture = new URL('./vectors/gas-receipts-ethrex.json', import.meta.url);
describe.skipIf(!existsSync(fixture))('replay: ethrex receipts captured by the e2e scripts', () => {
  type Fx = { label: string; kind: 'frame' | 'classic'; tx: any; receipt: any; state?: string; callGas?: string; refund?: string };
  const all: Fx[] = existsSync(fixture) ? JSON.parse(readFileSync(fixture, 'utf8')).transactions : [];
  for (const f of all) {
    test(`${f.label}: Σ components = receipt gasUsed`, () => {
      if (f.kind === 'frame') {
        const tx: FrameTx = {
          ...f.tx,
          chainId: BigInt(f.tx.chainId),
          nonce: BigInt(f.tx.nonce),
          nonceKeys: [],
          fees: { maxFee: BigInt(f.tx.fees.maxFee), maxPriorityFeePerGas: BigInt(f.tx.fees.maxPriorityFeePerGas) },
          frames: f.tx.frames.map((x: any) => ({ ...x, gasLimit: BigInt(x.gasLimit), stateGasLimit: BigInt(x.stateGasLimit), value: BigInt(x.value) })),
        };
        const b = reconcileFrame(tx, {
          gasUsed: BigInt(f.receipt.gasUsed),
          frames: f.receipt.frameReceipts.map((r: any) => ({ status: Number(r.status), execution: BigInt(r.executionGasUsed), state: BigInt(r.stateGasUsed) })),
        });
        expect(b.reconciliation.gap).toBe(0n);
      } else {
        const tx = { ...f.tx, value: BigInt(f.tx.value), gas: undefined };
        const b = reconcileClassic({
          tx,
          gasUsed: BigInt(f.receipt.gasUsed),
          state: { value: BigInt(f.state ?? '0'), method: 'fixture' },
          callGas: f.callGas ? { value: BigInt(f.callGas), method: 'fixture' } : undefined,
          refund: f.refund ? { value: BigInt(f.refund), method: 'fixture' } : undefined,
        });
        expect(b.reconciliation.gap).toBe(0n);
        if (f.callGas) expect(b.reconciliation.status).toBe('exacte');
      }
    });
  }
});

test('JSON: bigint as decimal strings', () => {
  expect(toJson({ a: 2n ** 70n }, 0)).toBe('{"a":"1180591620717411303424"}');
});

// ------------------------------------------------------------------ the eth_call meter on a local anvil

const anvilBin = [`${homedir()}/.foundry/bin/anvil`, 'anvil'].find((b) => existsSync(b) || spawnSync(b, ['--version']).status === 0);
const port = 19545 + Math.floor(Math.random() * 1000);
const url = `http://127.0.0.1:${port}`;
let anvil: ChildProcess | undefined;
beforeAll(async () => {
  if (!anvilBin) return;
  anvil = spawn(anvilBin, ['--port', String(port), '--hardfork', 'prague', '--silent']);
  for (let i = 0; i < 100; i++) {
    try {
      await rpc(url, 'eth_chainId');
      return;
    } catch {
      await new Promise((ok) => setTimeout(ok, 100));
    }
  }
  throw new Error('anvil did not start');
}, 20_000);
afterAll(() => {
  anvil?.kill();
});

test.skipIf(!anvilBin)('meter: identity precompile on 64 bytes costs exactly 15 + 3 × 2 = 21', async () => {
  const ret = await rpc<Hex>(url, 'eth_call', [{ data: meterInitcode('0x0000000000000000000000000000000000000004', `0x${'11'.repeat(64)}`), gas: '0x989680' }, 'latest']);
  const r = decodeMeterResult(ret);
  expect(r.success).toBe(true);
  expect(r.callGas).toBe(21n);
});

test.skipIf(!anvilBin)('meter: sha256 precompile on 100 bytes costs 60 + 12 × 4 = 108, and returns its output word', async () => {
  const ret = await rpc<Hex>(url, 'eth_call', [{ data: meterInitcode('0x0000000000000000000000000000000000000002', `0x${'00'.repeat(100)}`), gas: '0x989680' }, 'latest']);
  const r = decodeMeterResult(ret);
  expect(r.callGas).toBe(108n);
  expect(r.returnWord).toBe('0xcd00e292c5970d3c5e2f0ffa5171e555bc46bfc4faddfb4a418b6840b86e79a3');
});
