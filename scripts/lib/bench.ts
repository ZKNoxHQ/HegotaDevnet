/**
 * Logique pure de `npm run bench:all` (scripts/bench-all.ts) : matrice des cas, estimation du coût, agrégation des
 * GasReport en summary.json / summary.md, expurgation des secrets. Aucun accès réseau ni processus ici (testé dans
 * scripts/test/bench.test.ts).
 */
import { formatEther } from 'viem';

export const SCHEMES = ['mldsa65', 'falcon1024', 'ethshrincs', 'hss'] as const;
export type Scheme = (typeof SCHEMES)[number];
export const ROUTES = ['mldsa', '7702', '8141', '8141-direct', 'rejects'] as const;
export type Route = (typeof ROUTES)[number];

export const SCHEME_LABEL: Record<Scheme, string> = {
  mldsa65: 'ML-DSA-65',
  falcon1024: 'Falcon-1024',
  ethshrincs: 'SHRINCS',
  hss: 'HSS',
};

/** e2e script of each route, and the schemes it accepts (signers logiciels uniquement). */
export const ROUTE_DEF: Record<Route, { npm: string; script: string; schemes: readonly Scheme[]; optional?: boolean }> = {
  mldsa: { npm: 'e2e:mldsa', script: 'scripts/e2e-mldsa.ts', schemes: ['mldsa65'] },
  '7702': { npm: 'e2e:7702', script: 'scripts/e2e-7702.ts', schemes: SCHEMES },
  '8141': { npm: 'e2e:8141', script: 'scripts/e2e-8141.ts', schemes: SCHEMES },
  '8141-direct': { npm: 'e2e:8141:direct', script: 'scripts/e2e-8141-direct.ts', schemes: ['ethshrincs'] },
  rejects: { npm: 'e2e:8141:rejects', script: 'scripts/e2e-8141-rejects.ts', schemes: SCHEMES, optional: true },
};

/** Normalise a --routes item: "e2e:8141:direct", "8141:direct", "8141-direct" -> "8141-direct". */
export function parseRoute(s: string): Route {
  const r = s.trim().replace(/^e2e:/, '').replace(/:/g, '-').replace(/^8141-rejects$/, 'rejects');
  if (!(ROUTES as readonly string[]).includes(r)) throw new Error(`route inconnue : ${s} (${ROUTES.join(', ')})`);
  return r as Route;
}
export function parseScheme(s: string): Scheme {
  const x = s.trim().toLowerCase();
  const alias: Record<string, Scheme> = { 'ml-dsa': 'mldsa65', mldsa: 'mldsa65', falcon: 'falcon1024', shrincs: 'ethshrincs', '1': 'mldsa65', '2': 'falcon1024', '3': 'ethshrincs', '4': 'hss' };
  const r = (alias[x] ?? x) as Scheme;
  if (!SCHEMES.includes(r)) throw new Error(`schéma inconnu : ${s} (${SCHEMES.join(', ')})`);
  return r;
}

export type BenchCase = { id: string; route: Route; scheme: Scheme; npm: string; script: string };

/**
 * Matrice : e2e:mldsa, e2e:7702 × 4, e2e:8141 × 4, e2e:8141:direct (SHRINCS), puis e2e:8141:rejects × 4 si demandé
 * (après les 8141 : il réutilise le compte A créé par e2e:8141 du même schéma). Filtres facultatifs.
 */
export function buildMatrix(o: { schemes?: Scheme[]; routes?: Route[]; withRejects?: boolean } = {}): BenchCase[] {
  const out: BenchCase[] = [];
  for (const route of ROUTES) {
    const def = ROUTE_DEF[route];
    if (o.routes ? !o.routes.includes(route) : def.optional && !o.withRejects) continue;
    for (const scheme of def.schemes) {
      if (o.schemes && !o.schemes.includes(scheme)) continue;
      out.push({ id: route === 'mldsa' ? 'mldsa-mldsa65' : `${route}-${scheme}`, route, scheme, npm: def.npm, script: def.script });
    }
  }
  return out;
}

// ------------------------------------------------------------------------------------------- estimation du coût

/**
 * gasUsed mesurés en v10 (ethrex hegota-devnet-0 local, 16 déc. 2026 ; README racine « Mesure du gas » et
 * e2e-out/gas-*.json de cette campagne). Premier envoi (slot de nonce de relais neuf : +97 920 de state gas),
 * donc des majorants pour les relances. Les EIP-8037 / 7976 rendent ces valeurs indépendantes du client.
 */
export const GAS_V10 = {
  /** déploiement d'un PQAccount (constructeur ; 98 % de state gas : 7 111 o × 1 530) */
  deployPQAccount: 11_068_440,
  /** transfert vers un compte existant (financement de A / B) */
  fundExisting: 21_067,
  /** transfert vers une adresse neuve (EOA 7702 : +120 × 1 530 de state gas) */
  fundNewAccount: 204_600,
  /** e2e:7702 : tx type 4 délégation + initialize (HSS 394 382) */
  type4Init: { mldsa65: 502_554, falcon1024: 502_554, ethshrincs: 502_542, hss: 394_382 } as Record<Scheme, number>,
  /** e2e:7702 : disableEcdsa (EIP-7851) */
  disableEcdsa: 28_999,
  /** relayed n°1 (e2e:7702, e2e:mldsa) : nonce de relais neuf ; ML-DSA-65 au plancher EIP-7976 */
  relayedFirst: { mldsa65: 2_694_040, falcon1024: 1_050_380, ethshrincs: 417_329, hss: 637_247 } as Record<Scheme, number>,
  /** relayed n°2 (e2e:7702) ; Falcon : 744 424 à 771 380 selon la signature */
  relayedSecond: { mldsa65: 2_694_040, falcon1024: 771_380, ethshrincs: 136_361, hss: 379_800 } as Record<Scheme, number>,
  /** e2e:8141 : tx 0x06 sponsorisée (1er envoi) */
  sponsored: { mldsa65: 2_803_488, falcon1024: 875_961, ethshrincs: 242_758, hss: 489_248 } as Record<Scheme, number>,
  /** e2e:8141 : relayed de comparaison B -> A (1er envoi de B) */
  sponsoredCompare: { mldsa65: 2_694_040, falcon1024: 839_523, ethshrincs: 230_820, hss: 447_795 } as Record<Scheme, number>,
  /** e2e:8141:direct : tx 0x06 auto-vérifiée SHRINCS vers une adresse neuve, payée par le compte PQ */
  direct: 301_305,
  /** e2e:8141:direct : relayed de comparaison vers une adresse neuve */
  directCompare: 414_881,
  /** e2e:8141:rejects : seule la dernière tx (forme correcte, fausse signature ML-DSA-65) est incluse */
  rejectsIncluded: 2_705_568,
} as const;

/** Marge par défaut sur le gas estimé (variations de signature, plancher, relances). */
export const DEFAULT_MARGIN = 0.25;
const ETH = 10n ** 18n;
const GWEI = 10n ** 9n;

export type TxEstimate = { label: string; gas: number; payer: 'sponsor' | 'compte'; kind: 'classic' | 'frame' };
export type CaseEstimate = {
  txs: TxEstimate[];
  /** ETH envoyés par le sponsor et laissés sur les comptes de test (financements, montants envoyés à des tiers) */
  immobilizedWei: bigint;
  notes: string[];
};

/** Accounts that already exist on chain (reused by the e2e: no deployment, sometimes no funding). */
export type Existing = { accountsDeployed?: number; directFunded?: boolean };

/**
 * Transactions of a case, with the amounts each e2e sends by default (FUND_WEI / SEND_WEI override them).
 * `existing` comes from bench-all's probe of the key files (accounts already deployed on this chain).
 */
export function estimateCase(c: BenchCase, o: { fundWei?: bigint; existing?: Existing } = {}): CaseEstimate {
  const s = c.scheme;
  const tx = (label: string, gas: number, payer: TxEstimate['payer'] = 'sponsor', kind: TxEstimate['kind'] = 'classic'): TxEstimate => ({ label, gas, payer, kind });
  const deployed = o.existing?.accountsDeployed ?? 0;
  const deploys = (n: number) => Array.from({ length: Math.max(0, n - deployed) }, (_, i) => tx(`déploiement PQAccount ${'AB'[n - Math.max(0, n - deployed) + i]}`, GAS_V10.deployPQAccount));
  const notes: string[] = [];
  if (deployed) notes.push(`${deployed} compte(s) déjà déployé(s) réutilisé(s)`);
  switch (c.route) {
    case 'mldsa': {
      const fund = o.fundWei ?? ETH;
      return {
        txs: [...deploys(2), tx('financement A', GAS_V10.fundExisting), tx('financement B', GAS_V10.fundExisting), tx('relayed A → B (repli après refus 8141)', GAS_V10.relayedFirst.mldsa65)],
        immobilizedWei: 2n * fund,
        notes: [...notes, 'la tx 8141 PQ est refusée par le mempool (MAX_VERIFY_GAS) : 0 gas'],
      };
    }
    case '7702': {
      const fund = o.fundWei ?? (2n * ETH) / 10n;
      return {
        txs: [
          tx('financement EOA neuve', GAS_V10.fundNewAccount),
          tx('type 4 délégation + initialize', GAS_V10.type4Init[s], 'compte'),
          tx('relayed n°1', GAS_V10.relayedFirst[s]),
          tx('disableEcdsa (7851)', GAS_V10.disableEcdsa, 'compte'),
          tx('relayed n°2', GAS_V10.relayedSecond[s]),
        ],
        immobilizedWei: fund,
        notes: [...notes, 'nouvelle EOA à chaque lancement (ses clés restent dans e2e-out/, hors archive)'],
      };
    }
    case '8141': {
      const fund = o.fundWei ?? ETH;
      return {
        txs: [...deploys(2), tx('financement A', GAS_V10.fundExisting), tx('financement B', GAS_V10.fundExisting), tx('0x06 sponsorisée A → B', GAS_V10.sponsored[s], 'sponsor', 'frame'), tx('relayed B → A (comparaison)', GAS_V10.sponsoredCompare[s])],
        immobilizedWei: 2n * fund,
        notes,
      };
    }
    case '8141-direct': {
      const fund = o.fundWei ?? ETH;
      const funded = o.existing?.directFunded ?? false;
      return {
        txs: [...deploys(1), ...(funded ? [] : [tx('financement A', GAS_V10.fundExisting)]), tx('0x06 directe A → B', GAS_V10.direct, 'compte', 'frame'), tx('relayed A → B2 (comparaison)', GAS_V10.directCompare)],
        immobilizedWei: funded ? 0n : fund,
        notes: [...notes, ...(funded ? ['A a déjà assez d’ETH : pas de financement'] : []), 'consomme une signature SHRINCS avec état (33 par clé)'],
      };
    }
    case 'rejects':
      return {
        txs: [tx('0x06 fausse signature (incluse, SENDER revert)', GAS_V10.rejectsIncluded, 'sponsor', 'frame')],
        immobilizedWei: 0n,
        notes: ['5 formes refusées par le mempool (0 gas) ; demande le compte A de e2e:8141 du même schéma'],
      };
  }
}

export type Prices = { classicWei: bigint; frameWei: bigint; source: string };

/**
 * Prix par gas : `override` (--gas-price) pour tout ; sinon tx classiques à max(eth_gasPrice, baseFee + tip
 * suggéré), tx 0x06 à baseFee + PRIORITY_FEE (les e2e signent avec 1 gwei de tip par défaut).
 */
export function pickPrices(o: { gasPrice: bigint; baseFee: bigint; maxPriorityFee?: bigint; frameTip?: bigint; override?: bigint }): Prices {
  if (o.override !== undefined) return { classicWei: o.override, frameWei: o.override, source: `--gas-price ${formatGwei(o.override)} gwei` };
  const classic = o.gasPrice > o.baseFee + (o.maxPriorityFee ?? 0n) ? o.gasPrice : o.baseFee + (o.maxPriorityFee ?? 0n);
  const frame = o.baseFee + (o.frameTip ?? GWEI);
  return { classicWei: classic, frameWei: frame, source: `eth_gasPrice ${o.gasPrice} wei, baseFee ${o.baseFee} wei ; tx 0x06 : baseFee + tip ${formatGwei(o.frameTip ?? GWEI)} gwei` };
}

export type CostLine = { gasSponsor: number; gasAccount: number; sponsorWei: bigint; accountWei: bigint; immobilizedWei: bigint; totalSponsorWei: bigint };

/** Cost of a case at `prices`, gas raised by `margin` (0.25 = +25 %). */
export function costOf(e: CaseEstimate, prices: Prices, margin = DEFAULT_MARGIN): CostLine {
  const m = BigInt(Math.round((1 + margin) * 10_000));
  let gasSponsor = 0;
  let gasAccount = 0;
  let sponsorWei = 0n;
  let accountWei = 0n;
  for (const t of e.txs) {
    const wei = (BigInt(t.gas) * (t.kind === 'frame' ? prices.frameWei : prices.classicWei) * m) / 10_000n;
    if (t.payer === 'sponsor') {
      gasSponsor += t.gas;
      sponsorWei += wei;
    } else {
      gasAccount += t.gas;
      accountWei += wei;
    }
  }
  return { gasSponsor, gasAccount, sponsorWei, accountWei, immobilizedWei: e.immobilizedWei, totalSponsorWei: sponsorWei + e.immobilizedWei };
}

export function sumCosts(lines: CostLine[]): CostLine {
  return lines.reduce(
    (a, l) => ({
      gasSponsor: a.gasSponsor + l.gasSponsor,
      gasAccount: a.gasAccount + l.gasAccount,
      sponsorWei: a.sponsorWei + l.sponsorWei,
      accountWei: a.accountWei + l.accountWei,
      immobilizedWei: a.immobilizedWei + l.immobilizedWei,
      totalSponsorWei: a.totalSponsorWei + l.totalSponsorWei,
    }),
    { gasSponsor: 0, gasAccount: 0, sponsorWei: 0n, accountWei: 0n, immobilizedWei: 0n, totalSponsorWei: 0n },
  );
}

// ------------------------------------------------------------------------------------------- formatage

export const fmtInt = (x: bigint | number | undefined | null): string => {
  if (x === undefined || x === null) return '—';
  const s = BigInt(x).toString();
  const neg = s.startsWith('-');
  const d = neg ? s.slice(1) : s;
  return (neg ? '−' : '') + d.replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
};
/** Price in gwei (6 significant digits), or in wei below 0.001 gwei (local dev nodes). */
export const formatGwei = (wei: bigint) => (wei < 1_000_000n ? `${wei} wei = ${Number(wei) / 1e9}` : String(Number((Number(wei) / 1e9).toPrecision(6))));
/** ETH with at most `digits` decimals (rounded), never in scientific notation. */
export const fmtEth = (wei: bigint | undefined, digits = 6): string => {
  if (wei === undefined) return '—';
  const neg = wei < 0n;
  const a = neg ? -wei : wei;
  const q = 10n ** BigInt(18 - digits);
  const r = (a + q / 2n) / q;
  const ip = r / 10n ** BigInt(digits);
  const fp = (r % 10n ** BigInt(digits)).toString().padStart(digits, '0').replace(/0+$/, '');
  const s = fp ? `${ip}.${fp}` : `${ip}`;
  if (s === '0' && a > 0n) return `${neg ? '−' : ''}< ${formatEther(q)}`;
  return (neg ? '−' : '') + s;
};

export function mdTable(headers: string[], rows: string[][], right: boolean[] = []): string {
  const esc = (c: string) => (c ?? '').replace(/\|/g, '\\|');
  return [
    `| ${headers.map(esc).join(' | ')} |`,
    `|${headers.map((_, i) => (right[i] ? '---:' : ':---')).join('|')}|`,
    ...rows.map((r) => `| ${r.map(esc).join(' | ')} |`),
  ].join('\n');
}

// ------------------------------------------------------------------------------------------- GasReport -> chiffres clés

const big = (x: unknown): bigint | undefined => {
  if (x === undefined || x === null || x === '') return undefined;
  try {
    return BigInt(x as string);
  } catch {
    return undefined;
  }
};

export type TxFigures = {
  label: string;
  role?: string;
  hash?: string;
  type: number;
  status?: string;
  gasUsed?: bigint;
  intrinsic?: bigint;
  floor?: bigint;
  floorBinds?: boolean;
  execution?: bigint;
  state?: bigint;
  /** state gas non mesuré (pas de namespace debug) */
  stateMeasured: boolean;
  refund?: bigint;
  verification?: bigint;
  effectiveGasPrice?: bigint;
  feeWei?: bigint;
  reconciliation?: string;
  gap?: bigint;
};
export type CompareFigures = { label: string; frame: string; classic: string; deltaGas?: bigint; deltaGasSameVerification?: bigint };
export type ReportFigures = {
  file: string;
  e2e: string;
  scheme: string;
  chainId?: string;
  clientVersion?: string;
  debug?: boolean;
  txs: TxFigures[];
  comparisons: CompareFigures[];
  notes: string[];
  totals: { gasUsed: bigint; feeWei: bigint; txCount: number };
};

/** Key figures of one GasReport JSON (as written by scripts/lib/gas-report.ts, bigint as decimal strings). */
export function figuresFromGasReport(j: any, file = ''): ReportFigures {
  const txs: TxFigures[] = (j.transactions ?? []).map((t: any) => {
    const b = t.breakdown ?? {};
    const frame = b.kind === 'frame';
    const verif = (t.verification ?? []).map((v: any) => big(v.retained?.value)).filter((x: bigint | undefined): x is bigint => x !== undefined);
    const stateMethod: string = frame ? '' : (b.state?.method ?? '');
    return {
      label: t.label,
      role: t.role,
      hash: t.hash,
      type: Number(t.type),
      status: t.status,
      gasUsed: big(t.gasUsed),
      intrinsic: big(b.intrinsic?.total),
      floor: big(b.floor?.total),
      floorBinds: b.floorBinds,
      execution: frame ? big(b.sumExecution) : big(b.execution?.value),
      state: frame ? big(b.sumState) : big(b.state?.value),
      stateMeasured: frame || !stateMethod.startsWith('NON MESURÉ'),
      refund: big(b.refund?.value),
      verification: verif.length ? verif.reduce((a: bigint, x: bigint) => a + x, 0n) : undefined,
      effectiveGasPrice: big(t.effectiveGasPrice),
      feeWei: big(t.feeWei),
      reconciliation: b.reconciliation?.status,
      gap: big(b.reconciliation?.gap),
    };
  });
  return {
    file,
    e2e: j.e2e,
    scheme: j.scheme,
    chainId: j.chainId === undefined ? undefined : String(j.chainId),
    clientVersion: j.clientVersion,
    debug: j.debugNamespace?.available,
    txs,
    comparisons: (j.comparisons ?? []).map((c: any) => ({ label: c.label, frame: c.frame, classic: c.classic, deltaGas: big(c.deltaGas), deltaGasSameVerification: big(c.deltaGasSameVerification) })),
    notes: j.notes ?? [],
    totals: {
      gasUsed: txs.reduce((a, t) => a + (t.gasUsed ?? 0n), 0n),
      feeWei: txs.reduce((a, t) => a + (t.feeWei ?? 0n), 0n),
      txCount: txs.length,
    },
  };
}

// ------------------------------------------------------------------------------------------- summary

export type CaseStatus = 'ok' | 'échec' | 'timeout' | 'non lancé';
export type CaseResult = {
  id: string;
  route: Route;
  scheme: Scheme;
  npm: string;
  status: CaseStatus;
  exitCode?: number | null;
  durationMs: number;
  error?: string;
  log: string;
  env: Record<string, string>;
  estimate: { gasSponsor: number; gasAccount: number; sponsorWei: bigint; immobilizedWei: bigint };
  reports: ReportFigures[];
};

export type BenchMeta = {
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  rpcUrl: string;
  chainId: string;
  clientVersion: string;
  blockStart?: bigint;
  blockEnd?: bigint;
  sponsor: string;
  sponsorBalanceBefore?: bigint;
  sponsorBalanceAfter?: bigint;
  repo: { version?: string; gitCommit?: string; sourceDigest?: string };
  options: Record<string, unknown>;
  prices: { classicWei: bigint; frameWei: bigint; source: string };
  refGwei: number;
  estimate: { sponsorWei: bigint; immobilizedWei: bigint; totalSponsorWei: bigint };
};

export type Summary = {
  format: 'pq-hegota-bench/1';
  meta: BenchMeta & { spentWei?: bigint; feesMeasuredWei: bigint; counts: { total: number; ok: number; failed: number } };
  cases: CaseResult[];
};

export function buildSummary(meta: BenchMeta, cases: CaseResult[]): Summary {
  const ok = cases.filter((c) => c.status === 'ok').length;
  const spentWei = meta.sponsorBalanceBefore !== undefined && meta.sponsorBalanceAfter !== undefined ? meta.sponsorBalanceBefore - meta.sponsorBalanceAfter : undefined;
  const feesMeasuredWei = cases.reduce((a, c) => a + c.reports.reduce((b, r) => b + r.totals.feeWei, 0n), 0n);
  return { format: 'pq-hegota-bench/1', meta: { ...meta, spentWei, feesMeasuredWei, counts: { total: cases.length, ok, failed: cases.length - ok } }, cases };
}

/** JSON with bigint as decimal strings (same convention as the GasReport files). */
export const benchJson = (x: unknown) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? v.toString() : v), 2);

/** Roles of the transactions that make the consolidated table (deployments and fundings are summed per case). */
const MAIN_ROLES = new Set(['8141 sponsorisée', '8141 directe', 'relayed', 'délégation 7702', '7851', '8141 sponsorisée rejouée']);

const ROUTE_LABEL: Record<Route, string> = {
  mldsa: 'e2e:mldsa',
  '7702': 'e2e:7702',
  '8141': 'e2e:8141',
  '8141-direct': 'e2e:8141:direct',
  rejects: 'e2e:8141:rejects',
};

/** Short excerpt of an error (first line(s), at most `max` characters). */
export function excerpt(s: string | undefined, max = 300): string {
  if (!s) return '';
  const one = s.replace(/\s+/g, ' ').trim();
  return one.length > max ? `${one.slice(0, max - 1)}…` : one;
}

export function renderSummaryMd(s: Summary): string {
  const m = s.meta;
  const ref = BigInt(Math.round(m.refGwei * 1e9));
  const L: string[] = [];
  L.push(`# Bench complet pq-hegota : ${m.counts.ok}/${m.counts.total} cas OK`);
  L.push('');
  L.push(`- chaîne ${m.chainId}, client \`${m.clientVersion}\`, RPC \`${m.rpcUrl}\``);
  L.push(`- blocs ${m.blockStart ?? '?'} → ${m.blockEnd ?? '?'} ; début ${m.startedAt}, fin ${m.finishedAt}, durée ${(m.durationMs / 60_000).toFixed(1)} min`);
  L.push(`- sponsor \`${m.sponsor}\` : solde ${fmtEth(m.sponsorBalanceBefore)} → ${fmtEth(m.sponsorBalanceAfter)} ETH, soit **${fmtEth(m.spentWei)} ETH** sortis (frais + financements laissés sur les comptes de test)`);
  L.push(`- frais mesurés (Σ gasUsed × prix effectif de toutes les tx des GasReport, tous payeurs) : ${fmtEth(m.feesMeasuredWei, 9)} ETH ; estimation avant lancement : ${fmtEth(m.estimate.sponsorWei)} ETH de frais sponsor + ${fmtEth(m.estimate.immobilizedWei)} ETH immobilisés (${m.prices.source})`);
  L.push(`- version ${m.repo.version ?? '?'}${m.repo.gitCommit ? `, commit ${m.repo.gitCommit}` : ', pas de dépôt git'}, empreinte des sources ${m.repo.sourceDigest?.slice(0, 16) ?? '?'}`);
  L.push('');
  L.push('## Tableau consolidé (une ligne par schéma × route)');
  L.push('');
  L.push(
    `Chiffres des GasReport (\`gas/<cas>/gas-*.json\`), en gas. Plancher : EIP-7976 (**oui** = contraignant). Exécution : EVM (0x06 : Σ des frames). State : EIP-8037. Vérif. PQ : sous-appel au vérifieur. Surcoût : gasUsed 0x06 − relayed équivalent (entre parenthèses : à vérification PQ égale). Coût : frais réellement payés sur ce nœud ; « à ${m.refGwei} gwei » : gasUsed × ${m.refGwei} gwei (ordre de grandeur devnet).`,
  );
  L.push('');
  const rows: string[][] = [];
  const order = (sc: Scheme) => SCHEMES.indexOf(sc);
  const sorted = [...s.cases].sort((a, b) => order(a.scheme) - order(b.scheme) || ROUTES.indexOf(a.route) - ROUTES.indexOf(b.route));
  for (const c of sorted) {
    for (const r of c.reports)
      for (const t of r.txs) {
        if (!MAIN_ROLES.has(t.role ?? '')) continue;
        const cmp = r.comparisons.find((x) => x.frame === t.label);
        const over = cmp ? `${cmp.deltaGas !== undefined && cmp.deltaGas >= 0n ? '+' : ''}${fmtInt(cmp.deltaGas)}${cmp.deltaGasSameVerification !== undefined ? ` (${cmp.deltaGasSameVerification >= 0n ? '+' : ''}${fmtInt(cmp.deltaGasSameVerification)})` : ''}` : '';
        rows.push([
          SCHEME_LABEL[c.scheme],
          `${ROUTE_LABEL[c.route]} · ${t.label}`,
          t.type === 6 ? '0x06' : String(t.type),
          fmtInt(t.gasUsed),
          fmtInt(t.intrinsic),
          `${fmtInt(t.floor)} ${t.floorBinds ? '**oui**' : 'non'}`,
          fmtInt(t.execution),
          t.stateMeasured ? fmtInt(t.state) : 'n. m.',
          fmtInt(t.verification),
          over,
          fmtEth(t.feeWei, 9),
          t.gasUsed !== undefined ? fmtEth(t.gasUsed * ref, 6) : '—',
          t.reconciliation ?? '',
        ]);
      }
    if (c.status !== 'ok' && !c.reports.some((r) => r.txs.some((t) => MAIN_ROLES.has(t.role ?? ''))))
      rows.push([SCHEME_LABEL[c.scheme], `${ROUTE_LABEL[c.route]} · **${c.status}**`, '', '', '', '', '', '', '', '', '', '', '']);
  }
  L.push(
    mdTable(
      ['schéma', 'route · tx', 'type', 'gasUsed', 'intrinsèque', 'plancher', 'exécution', 'state', 'vérif. PQ', 'surcoût 8141 vs relayed', 'coût ETH (payé)', `ETH à ${m.refGwei} gwei`, 'réconciliation'],
      rows,
      [false, false, false, true, true, true, true, true, true, true, true, true, false],
    ),
  );
  L.push('');
  L.push('## Par cas');
  L.push('');
  L.push(
    mdTable(
      ['cas', 'commande', 'statut', 'durée', 'tx', 'gas total', 'frais payés ETH', 'estimé (sponsor) ETH', 'GasReport'],
      s.cases.map((c) => {
        const gas = c.reports.reduce((a, r) => a + r.totals.gasUsed, 0n);
        const fee = c.reports.reduce((a, r) => a + r.totals.feeWei, 0n);
        const n = c.reports.reduce((a, r) => a + r.totals.txCount, 0);
        return [c.id, `SCHEME=${c.scheme} npm run ${c.npm}`, c.status === 'ok' ? 'OK' : `**${c.status}**`, `${(c.durationMs / 1000).toFixed(0)} s`, String(n), fmtInt(gas), fmtEth(fee, 9), fmtEth(c.estimate.sponsorWei, 6), c.reports.length ? c.reports.map((r) => r.file).join(', ') : '—'];
      }),
      [false, false, false, true, true, true, true, true, false],
    ),
  );
  const failed = s.cases.filter((c) => c.status !== 'ok');
  L.push('');
  L.push(`## Échecs (${failed.length})`);
  L.push('');
  if (!failed.length) L.push('Aucun.');
  for (const c of failed) L.push(`- **${c.id}** (${c.status}${c.exitCode !== undefined && c.exitCode !== null ? `, code ${c.exitCode}` : ''}, ${(c.durationMs / 1000).toFixed(0)} s) : ${excerpt(c.error) || 'pas de message'} — journal \`${c.log}\``);
  const gaps = s.cases.flatMap((c) => c.reports.flatMap((r) => r.txs.filter((t) => t.reconciliation === 'écart').map((t) => `${c.id} · ${t.label} : écart ${fmtInt(t.gap)}`)));
  L.push('');
  L.push(`## Réconciliation`);
  L.push('');
  const nTx = s.cases.reduce((a, c) => a + c.reports.reduce((b, r) => b + r.totals.txCount, 0), 0);
  L.push(gaps.length ? gaps.map((g) => `- ${g}`).join('\n') : `${nTx} tx mesurées, aucun écart entre les composantes et le gasUsed des reçus.`);
  L.push('');
  return L.join('\n');
}

// ------------------------------------------------------------------------------------------- secrets

/** JSON fields whose values are secrets in the e2e key files (seeds, EOA keys, HSS / SHRINCS keystores). */
export const SECRET_FIELD = /^(seed|pqSeed|eoaKey|privateKey|private_key|secret|sk|mnemonic|PRIVATE_KEY)$/i;

/** Collect the secret values (hex ≥ 16 bytes) found in a parsed JSON value, under SECRET_FIELD keys. */
export function collectSecrets(x: unknown, out: Set<string> = new Set()): Set<string> {
  if (Array.isArray(x)) for (const v of x) collectSecrets(v, out);
  else if (x && typeof x === 'object')
    for (const [k, v] of Object.entries(x)) {
      if (SECRET_FIELD.test(k) && typeof v === 'string' && /^(0x)?[0-9a-fA-F]{32,}$/.test(v)) out.add(v.replace(/^0x/i, '').toLowerCase());
      else collectSecrets(v, out);
    }
  return out;
}

const KEY_WORDS = '(?:PRIVATE_KEY|private[ _-]?key|privkey|eoaKey|pqSeed|seed|graine|secret|mnemonic|clé privée)';
/** `PRIVATE_KEY=0x…`, `"seed": "0x…"`, `private key: 0x…` with ≥ 32 bytes of hex. */
const LABELLED_SECRET = new RegExp(`(["']?${KEY_WORDS}["']?\\s*[:=]\\s*["']?)(0x)?[0-9a-fA-F]{64,}`, 'gi');

/** Replace known secret values and labelled 32-byte hex secrets by a marker. */
export function redact(text: string, secrets: Iterable<string>): { text: string; count: number } {
  let count = 0;
  let out = text;
  for (const s of secrets) {
    if (s.length < 32) continue;
    const re = new RegExp(`(0x)?${s}`, 'gi');
    out = out.replace(re, () => {
      count++;
      return '<expurgé>';
    });
  }
  out = out.replace(LABELLED_SECRET, (_m, pre: string) => {
    count++;
    return `${pre}<expurgé>`;
  });
  return { text: out, count };
}

/** Findings of the final check: known secrets, or labelled 32-byte hex keys, still present. */
export function scanSecrets(text: string, secrets: Iterable<string>): string[] {
  const found: string[] = [];
  const low = text.toLowerCase();
  for (const s of secrets) if (s.length >= 32 && low.includes(s)) found.push(`secret connu ${s.slice(0, 6)}…`);
  for (const m of text.matchAll(new RegExp(LABELLED_SECRET.source, 'gi'))) found.push(`clé marquée : ${m[0].slice(0, 24)}…`);
  return found;
}

/** File names that never go in the archive (key files of the e2e). */
export const SECRET_FILE = /(^|\/)(\.env.*|.*keys?[^/]*\.json|7702-[^/]*\.json|[^/]*-state\.json|hss\/.*|mldsa-keys[^/]*\.json)$/i;
