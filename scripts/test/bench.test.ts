import { describe, expect, it } from 'vitest';
import {
  breakEven,
  perSchemeCosts,
  sharedDeploymentsFrom,
  MLDSA65P_GAS,
  deployCommands,
  requiredDeployments,
  GAS_V10,
  buildMatrix,
  buildSummary,
  collectSecrets,
  costOf,
  estimateCase,
  figuresFromGasReport,
  fmtEth,
  parseRoute,
  parseScheme,
  pickPrices,
  redact,
  renderSummaryMd,
  scanSecrets,
  SECRET_FILE,
  sumCosts,
  type BenchMeta,
  type CaseResult,
} from '../lib/bench.ts';
import { gasReportDir } from '../lib/gas-report.ts';

const GWEI = 10n ** 9n;
const ETH = 10n ** 18n;

describe('matrice', () => {
  it('tous les schémas par e2e, rejects en option', () => {
    const ids = buildMatrix().map((c) => c.id);
    expect(ids).toEqual([
      'mldsa-mldsa65',
      '7702-mldsa65',
      '7702-mldsa65p',
      '7702-falcon1024',
      '7702-shrincs',
      '7702-ethshrincs',
      '7702-hss',
      '8141-mldsa65',
      '8141-mldsa65p',
      '8141-falcon1024',
      '8141-shrincs',
      '8141-ethshrincs',
      '8141-hss',
    ]);
    // la route directe n'est lancée que sur demande (refusée par les mempools publics de devnet-1)
    expect(buildMatrix({ routes: ['8141-direct'] }).map((c) => c.id)).toEqual(['8141-direct-shrincs', '8141-direct-ethshrincs']);
    expect(buildMatrix({ withRejects: true }).filter((c) => c.route === 'rejects')).toHaveLength(4);
    expect(requiredDeployments('7702', 'mldsa65p')).toEqual(['pqAccountImplementationV7', 'mldsa65pHinted_7913', 'mldsa65pKeyFactory', 'pqGasGate']);
    expect(requiredDeployments('8141', 'mldsa65')).toEqual(['frameOpsV2', 'pqAccountImplementationV7', 'mldsaWire4x', 'mldsa65Proof', 'pqGasGate']);
    // rejects après les 8141
    const all = buildMatrix({ withRejects: true }).map((c) => c.id);
    expect(all.indexOf('rejects-mldsa65')).toBeGreaterThan(all.indexOf('8141-hss'));
  });
  it('filtres', () => {
    expect(buildMatrix({ schemes: ['shrincs'] }).map((c) => c.id)).toEqual(['7702-shrincs', '8141-shrincs']);
    expect(buildMatrix({ routes: ['8141'], schemes: ['hss', 'falcon1024'] }).map((c) => c.id)).toEqual(['8141-falcon1024', '8141-hss']);
    expect(buildMatrix({ routes: ['rejects'], schemes: ['mldsa65'] }).map((c) => c.id)).toEqual(['rejects-mldsa65']);
    expect(parseRoute('e2e:8141:direct')).toBe('8141-direct');
    expect(parseRoute('e2e:8141:rejects')).toBe('rejects');
    expect(parseScheme('shrincs')).toBe('shrincs');
    expect(parseScheme('2')).toBe('falcon1024');
    expect(() => parseScheme('rsa')).toThrow();
  });
});

describe('estimation du coût', () => {
  const prices = { classicWei: 2n * GWEI, frameWei: 2n * GWEI, source: 'test' };
  it('8141 clé de gas ML-DSA-65 : deux EOA financées puis activées (comptes délégués), 0x06, relayed', () => {
    const [c] = buildMatrix({ routes: ['8141'], schemes: ['mldsa65'] });
    const e = estimateCase(c);
    const gas = GAS_V10.fundNewAccount * 2 + GAS_V10.gasKeyCompare.mldsa65;
    expect(costOf(e, prices, 0).gasAccount).toBe(2 * GAS_V10.onboardDelegated + GAS_V10.gasKey.mldsa65); // activation et envoi payés par le compte
    const l = costOf(e, prices, 0);
    expect(l.gasSponsor).toBe(gas);
    expect(l.sponsorWei).toBe(BigInt(gas) * 2n * GWEI);
    expect(l.immobilizedWei).toBe(2n * ETH);
    expect(l.totalSponsorWei).toBe(l.sponsorWei + 2n * ETH);
    // marge 25 %
    expect(costOf(e, prices, 0.25).sponsorWei).toBe((BigInt(gas) * 2n * GWEI * 125n) / 100n);
  });
  it('comptes réutilisés : pas de déploiement ; 7702 : la tx type 4 et disableEcdsa sont payées par l’EOA', () => {
    const [c] = buildMatrix({ routes: ['8141'], schemes: ['falcon1024'] });
    expect(estimateCase(c, { existing: { accountsDeployed: 2 } }).txs.some((t) => t.label.startsWith('activation'))).toBe(false);
    expect(estimateCase(c, { existing: { accountsDeployed: 1 } }).txs.filter((t) => /^(activation|financement EOA)/.test(t.label)).map((t) => t.label)).toEqual(['financement EOA B', 'activation 8141 déléguée B']);
    expect(estimateCase(c).txs.some((t) => t.label.startsWith('déploiement PQAccount'))).toBe(false);
    const [d] = buildMatrix({ routes: ['7702'], schemes: ['hss'] });
    const l = costOf(estimateCase(d), prices, 0);
    expect(l.gasAccount).toBe(GAS_V10.type4Init.hss + GAS_V10.disableEcdsa);
    expect(l.immobilizedWei).toBe((2n * ETH) / 10n);
    const [x] = buildMatrix({ routes: ['8141-direct'] });
    expect(costOf(estimateCase(x, { existing: { accountsDeployed: 1, directFunded: true } }), prices, 0)).toMatchObject({ gasSponsor: GAS_V10.directCompare, gasAccount: GAS_V10.direct, immobilizedWei: 0n });
  });
  it('matrice complète à 2 gwei : ordre de grandeur', () => {
    const t = sumCosts(buildMatrix().map((c) => costOf(estimateCase(c), prices, 0)));
    // 13 cas (ETHSHRINCS compris) : comptes 8141 délégués (0,63 M payés par le compte) au lieu de 11 PQAccount à 11,07 M ; restent 2 PQAccount
    // (e2e:mldsa) + 3 dépôts de clé ML-DSA-65p à ≈ 136,9 M : ≈ 0,9 ETH à 2 gwei sans marge
    expect(t.gasSponsor).toBeGreaterThan(2 * GAS_V10.deployPQAccount + 3 * MLDSA65P_GAS.keyDeposit);
    expect(t.gasAccount).toBeGreaterThan(12 * GAS_V10.onboardDelegated);
    expect(Number(t.sponsorWei) / 1e18).toBeGreaterThan(0.85);
    expect(Number(t.sponsorWei) / 1e18).toBeLessThan(0.95);
    expect(t.immobilizedWei).toBe(2n * ETH + 6n * (2n * ETH) / 10n + 12n * ETH);
  });
  it('prix : tx 0x06 au baseFee + tip, override pour tout', () => {
    const p = pickPrices({ gasPrice: 1330n, baseFee: 1330n, maxPriorityFee: 1n });
    expect(p.classicWei).toBe(1331n);
    expect(p.frameWei).toBe(1330n + GWEI);
    expect(pickPrices({ gasPrice: 1n, baseFee: 1n, override: 2n * GWEI })).toMatchObject({ classicWei: 2n * GWEI, frameWei: 2n * GWEI });
  });
  it('fmtEth', () => {
    expect(fmtEth(1_234_567_890_000_000_000n)).toBe('1.234568');
    expect(fmtEth(2n * ETH)).toBe('2');
    expect(fmtEth(-ETH / 2n)).toBe('−0.5');
    expect(fmtEth(5n, 6)).toBe('< 0.000001');
  });
});

// faux GasReport, même forme que scripts/lib/gas-report.ts (bigint en chaîne décimale)
const fakeReport = (scheme: string, frameGas: number, relayedGas: number) => ({
  e2e: '8141',
  scheme,
  chainId: '31337',
  clientVersion: 'ethrex/test',
  debugNamespace: { available: true },
  transactions: [
    {
      label: 'financement A',
      role: 'financement',
      hash: '0x01',
      type: 2,
      status: 'success',
      gasUsed: '21067',
      effectiveGasPrice: '10',
      feeWei: '210670',
      breakdown: { kind: 'classic', intrinsic: { total: '21000' }, floor: { total: '21000' }, floorBinds: false, execution: { value: '67' }, state: { value: '0', method: 'prestateTracer' }, refund: { value: '0' }, reconciliation: { status: 'déduite', gap: '0' } },
      verification: [],
    },
    {
      label: '8141 clé de gas A → B',
      role: '8141 clé de gas',
      hash: '0x02',
      type: 6,
      status: '0x1',
      gasUsed: String(frameGas),
      effectiveGasPrice: '1000000007',
      feeWei: String(BigInt(frameGas) * 1000000007n),
      breakdown: { kind: 'frame', intrinsic: { total: '101372' }, floor: { total: '391328' }, floorBinds: true, sumExecution: '263444', sumState: '97920', refund: { value: '0' }, reconciliation: { status: 'exacte', gap: '0' } },
      verification: [{ label: 'sig', kind: 'ERC-7913', retained: { value: '211514' } }],
    },
    {
      label: 'relayed B → A (type 2)',
      role: 'relayed',
      hash: '0x03',
      type: 2,
      status: 'success',
      gasUsed: String(relayedGas),
      effectiveGasPrice: '8',
      feeWei: String(BigInt(relayedGas) * 8n),
      breakdown: { kind: 'classic', intrinsic: { total: '100728' }, floor: { total: '379800' }, floorBinds: false, execution: { value: '249147' }, state: { value: '97920', method: 'prestateTracer diffMode' }, refund: { value: '0' }, reconciliation: { status: 'exacte', gap: '0' } },
      verification: [{ label: 'sig', kind: 'ERC-7913', retained: { value: '208679' } }],
    },
  ],
  comparisons: [{ label: 'surcoût', frame: '8141 clé de gas A → B', classic: 'relayed B → A (type 2)', deltaGas: String(frameGas - relayedGas), deltaGasSameVerification: '38618' }],
  notes: [],
});

const meta = (): BenchMeta => ({
  startedAt: '2026-12-16T00:00:00Z',
  finishedAt: '2026-12-16T00:10:00Z',
  durationMs: 600_000,
  rpcUrl: 'http://127.0.0.1:8545',
  chainId: '31337',
  clientVersion: 'ethrex/test',
  blockStart: 10n,
  blockEnd: 99n,
  sponsor: '0xabc',
  sponsorBalanceBefore: 10n * ETH,
  sponsorBalanceAfter: 7n * ETH,
  repo: { version: '11.0.0', sourceDigest: 'ff'.repeat(32) },
  options: {},
  prices: { classicWei: 1n, frameWei: GWEI, source: 'test' },
  refGwei: 2,
  estimate: { sponsorWei: ETH, immobilizedWei: 2n * ETH, totalSponsorWei: 3n * ETH },
});

describe('summary', () => {
  it('chiffres clés tirés d’un GasReport', () => {
    const f = figuresFromGasReport(fakeReport('hss', 489248, 447795), 'gas/8141-hss/gas.json');
    expect(f.txs).toHaveLength(3);
    const t = f.txs[1];
    expect(t).toMatchObject({ type: 6, gasUsed: 489248n, intrinsic: 101372n, floor: 391328n, floorBinds: true, execution: 263444n, state: 97920n, verification: 211514n, reconciliation: 'exacte' });
    expect(f.comparisons[0]).toMatchObject({ deltaGas: 41453n, deltaGasSameVerification: 38618n });
    expect(f.totals.gasUsed).toBe(21067n + 489248n + 447795n);
    expect(f.totals.feeWei).toBe(210670n + 489248n * 1000000007n + 447795n * 8n);
    // state non mesuré (pas de debug) : signalé
    const nd = fakeReport('hss', 1, 1);
    nd.transactions[2].breakdown.state = { value: '0', method: 'NON MESURÉ (namespace debug indisponible)' };
    expect(figuresFromGasReport(nd).txs[2].stateMeasured).toBe(false);
  });
  it('agrégation, tableau consolidé et échecs', () => {
    const ok: CaseResult = {
      id: '8141-hss',
      route: '8141',
      scheme: 'hss',
      npm: 'e2e:8141',
      status: 'ok',
      exitCode: 0,
      durationMs: 42_000,
      log: 'logs/8141-hss.log',
      env: {},
      estimate: { gasSponsor: 1, gasAccount: 0, sponsorWei: 1n, immobilizedWei: 2n * ETH },
      reports: [figuresFromGasReport(fakeReport('hss', 489248, 447795), 'gas/8141-hss/gas.json')],
    };
    const ko: CaseResult = { ...ok, id: '7702-falcon1024', route: '7702', scheme: 'falcon1024', npm: 'e2e:7702', status: 'échec', exitCode: 1, error: 'hss_7913 absent de deployments.json : lance DeployHss.s.sol', reports: [] };
    const s = buildSummary(meta(), [ok, ko]);
    expect(s.meta.counts).toEqual({ total: 2, ok: 1, failed: 1 });
    expect(s.meta.spentWei).toBe(3n * ETH);
    expect(s.meta.feesMeasuredWei).toBe(ok.reports[0].totals.feeWei);
    const md = renderSummaryMd(s);
    expect(md).toContain('1/2 cas OK');
    expect(md).toMatch(/\| HSS \| e2e:8141 · 8141 clé de gas A → B \| 0x06 \| 489 248 \| 101 372 \| 391 328 \*\*oui\*\* \| 263 444 \| 97 920 \| 211 514 \| \+41 453 \(\+38 618\) \|/);
    // ligne relayed présente, financement absent du tableau consolidé
    expect(md).toContain('e2e:8141 · relayed B → A (type 2)');
    expect(md).not.toContain('· financement A');
    // à 2 gwei : 489 248 × 2 gwei = 0.000978 ETH
    expect(md).toContain('0.000978');
    expect(md).toContain('## Échecs (1)');
    expect(md).toContain('**7702-falcon1024** (échec, code 1');
    expect(md).toContain('hss_7913 absent');
    expect(md).toContain('aucun écart');
  });
});

describe('secrets', () => {
  const pk = 'b664f13eff2cc4771111111111111111111111111111111111111111111111ab';
  const seed48 = 'aa'.repeat(48);
  it('collecte les graines et clés des fichiers de clés', () => {
    const s = collectSecrets({ chainId: '1', A: { seed: `0x${seed48}`, account: '0x' + '12'.repeat(20) }, eoaKey: `0x${pk}`, pkHash: '0x' + 'cd'.repeat(32), format: 'pqh-hss-keystore/1', publicKey: '0x' + 'ef'.repeat(52) });
    expect([...s].sort()).toEqual([seed48, pk].sort());
  });
  it('expurge les valeurs connues et les clés marquées, puis le contrôle ne trouve plus rien', () => {
    const other = 'cafe'.repeat(16);
    const txt = [
      `PRIVATE_KEY=0x${pk}`,
      `{"seed": "0x${seed48}"}`,
      `log: signer 0x${pk.toUpperCase()}`,
      `private key: ${other}`,
      `tx 0x${'99'.repeat(32)} ; pkHash 0x${'cd'.repeat(32)}`,
    ].join('\n');
    expect(scanSecrets(txt, [pk, seed48]).length).toBeGreaterThanOrEqual(3);
    const r = redact(txt, [pk, seed48]);
    expect(r.count).toBeGreaterThanOrEqual(4);
    expect(r.text).not.toContain(pk);
    expect(r.text.toLowerCase()).not.toContain(pk);
    expect(r.text).not.toContain(seed48);
    expect(r.text).not.toContain(other);
    // hash de tx et pkHash (publics) intacts
    expect(r.text).toContain('99'.repeat(32));
    expect(r.text).toContain('cd'.repeat(32));
    expect(scanSecrets(r.text, [pk, seed48])).toEqual([]);
  });
  it('fichiers de clés exclus de l’archive', () => {
    for (const f of ['mldsa-keys.json', '8141-hss-soft-keys.json', '7702-hss-0xabc.json', '8141-direct-shrincs-keys-state.json', 'hss/8141-a.json', '.env'])
      expect(SECRET_FILE.test(f), f).toBe(true);
    for (const f of ['summary.json', 'gas/7702-hss/gas-7702-hss-2026.json', 'logs/7702-hss.log', 'deployments.json', 'plan.json', 'gas/8141-hss/gas-8141-hss-x.json'])
      expect(SECRET_FILE.test(f), f).toBe(false);
  });
});

describe('GasReport', () => {
  it('GAS_REPORT_DIR', () => {
    expect(gasReportDir('/r', {})).toBe('/r/e2e-out');
    expect(gasReportDir('/r', { GAS_REPORT_DIR: 'e2e-out/bench-x/gas/a' })).toBe('/r/e2e-out/bench-x/gas/a');
    expect(gasReportDir('/r', { GAS_REPORT_DIR: '/tmp/g' })).toBe('/tmp/g');
  });
});

describe('requiredDeployments', () => {
  it('7702 SHRINCS lit shrincs_7913, shrincsProof et l’implémentation V3', () => {
    expect(requiredDeployments('7702', 'shrincs')).toEqual(['pqAccountImplementationV3', 'shrincs_7913', 'shrincsProof', 'pqGasGate']);
    expect(requiredDeployments('7702', 'hss')).toEqual(['pqAccountImplementationV3', 'hss_7913', 'pqGasGate']);
    expect(requiredDeployments('8141', 'hss')).toEqual(['frameOpsV2', 'pqAccountImplementationV5', 'hss_7913', 'pqGasGate']);
    expect(requiredDeployments('8141-direct', 'shrincs')).toEqual(['frameOpsV2', 'pqAccountImplementationV5', 'shrincs_7913', 'shrincsProof', 'pqGasGate']);
  });
  it('deployCommands : un forge script par fichier, dans l’ordre', () => {
    const c = deployCommands(['shrincsProof', 'shrincs_7913', 'frameOpsV2']);
    expect(c).toHaveLength(2);
    expect(c[0]).toContain('DeploySponsored.s.sol');
    expect(c[1]).toContain('DeployShrincs.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation');
  });
});

describe('coûts de déploiement', () => {
  it('breakEven', () => {
    expect(breakEven(59_284_182n, 1_675_425n)).toBe(36);
    expect(breakEven(10n, 0n)).toBeUndefined();
  });
  it('sharedDeploymentsFrom : clés de deployments.json, gas des reçus', () => {
    const a = '0x' + 'ab'.repeat(20);
    const r = sharedDeploymentsFrom(
      [{ script: 'DeployMldsa65p.s.sol', json: { transactions: [{ hash: '0x01', contractAddress: a, contractName: 'KeyDataFactory', transactionType: 'CREATE' }], receipts: [{ transactionHash: '0x01', gasUsed: '0x221c7b' }] } }],
      { keyDataFactory: a, other: '0x' + 'cd'.repeat(20) },
    );
    expect(r[0]).toMatchObject({ keys: ['keyDataFactory'], contract: 'KeyDataFactory', gasUsed: 2235515n });
    expect(r[1]).toMatchObject({ keys: ['other'] });
    expect(r[1].gasUsed).toBeUndefined();
  });
  it('perSchemeCosts : dépôt de clé par clé, relayed n°2, sponsorisée hors state', () => {
    const tx = (label: string, role: string, gasUsed: bigint, state = 0n) => ({ label, role, type: 2, gasUsed, state, stateMeasured: true });
    const c = (route: any, txs: any[]) => ({ id: route, route, scheme: 'mldsa65p', npm: '', status: 'ok', durationMs: 0, log: '', env: {}, estimate: {} as any, reports: [{ file: '', e2e: '', scheme: 'mldsa65p', txs, comparisons: [], notes: [], totals: {} as any }] });
    const per = perSchemeCosts([
      c('7702', [tx('dépôt clé on-chain EOA (morceau 1, 19056 o)', 'clé on-chain', 29_641_953n), tx('dépôt clé on-chain EOA (morceau 2, 19056 o)', 'clé on-chain', 29_642_193n), tx('relayed envoi n°1 (type 2)', 'relayed', 1_298_671n), tx('relayed envoi n°2 (type 2)', 'relayed', 1_017_324n)]),
      c('8141', [tx('8141 clé de gas A → B', '8141 clé de gas', 1_125_343n, 97_920n)]),
    ] as any);
    expect(per.mldsa65p).toMatchObject({ keyDeposit: 59_284_146n, keyChunks: 2, relayed: 1_017_324n, sponsored: 1_027_423n });
  });
});

describe('ETHSHRINCS (scheme 6)', () => {
  it('alias, déploiements V6, matrice', () => {
    expect(parseScheme('keccak')).toBe('ethshrincs');
    expect(parseScheme('6')).toBe('ethshrincs');
    expect(requiredDeployments('7702', 'ethshrincs')).toEqual(['pqAccountImplementationV6', 'ethshrincs_7913', 'ethshrincsProof', 'pqGasGate']);
    expect(requiredDeployments('8141-direct', 'ethshrincs')).toEqual(['frameOpsV2', 'pqAccountImplementationV6', 'ethshrincs_7913', 'ethshrincsProof', 'pqGasGate']);
    expect(buildMatrix({ schemes: ['ethshrincs'] }).map((c) => c.id)).toEqual(['7702-ethshrincs', '8141-ethshrincs']);
    expect(deployCommands(['ethshrincs_7913']).join('\n')).toContain('DeployEthShrincs.s.sol');
  });
});
