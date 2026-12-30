/**
 * Logique pure de `npm run bench:all` (scripts/bench-all.ts) : matrice des cas, estimation du coût, agrégation des
 * GasReport en summary.json / summary.md, expurgation des secrets. Aucun accès réseau ni processus ici (testé dans
 * scripts/test/bench.test.ts).
 */
import { formatEther } from 'viem';

export const SCHEMES = ['mldsa65', 'mldsa65p', 'falcon1024', 'shrincs', 'ethshrincs', 'hss'] as const;
export type Scheme = (typeof SCHEMES)[number];
export const ROUTES = ['mldsa', '7702', '8141', '8141-direct', 'rejects'] as const;
export type Route = (typeof ROUTES)[number];

export const SCHEME_LABEL: Record<Scheme, string> = {
  mldsa65: 'ML-DSA-65',
  mldsa65p: 'ML-DSA-65p (clé on-chain)',
  falcon1024: 'Falcon-1024',
  shrincs: 'SHRINCS',
  ethshrincs: 'ETHSHRINCS (Keccak)',
  hss: 'HSS',
};

/** e2e script of each route, and the schemes it accepts (signers logiciels uniquement). */
export const ROUTE_DEF: Record<Route, { npm: string; script: string; schemes: readonly Scheme[]; optional?: boolean }> = {
  mldsa: { npm: 'e2e:mldsa', script: 'scripts/e2e-mldsa.ts', schemes: ['mldsa65'] },
  '7702': { npm: 'e2e:7702', script: 'scripts/e2e-7702.ts', schemes: SCHEMES },
  '8141': { npm: 'e2e:8141', script: 'scripts/e2e-8141.ts', schemes: SCHEMES },
  '8141-direct': { npm: 'e2e:8141:direct', script: 'scripts/e2e-8141-direct.ts', schemes: ['shrincs', 'ethshrincs'], optional: true },
  rejects: { npm: 'e2e:8141:rejects', script: 'scripts/e2e-8141-rejects.ts', schemes: ['mldsa65', 'falcon1024', 'shrincs', 'hss'], optional: true },
};

/** Normalise a --routes item: "e2e:8141:direct", "8141:direct", "8141-direct" -> "8141-direct". */
export function parseRoute(s: string): Route {
  const r = s.trim().replace(/^e2e:/, '').replace(/:/g, '-').replace(/^8141-rejects$/, 'rejects');
  if (!(ROUTES as readonly string[]).includes(r)) throw new Error(`route inconnue : ${s} (${ROUTES.join(', ')})`);
  return r as Route;
}
export function parseScheme(s: string): Scheme {
  const x = s.trim().toLowerCase();
  const alias: Record<string, Scheme> = { 'ml-dsa': 'mldsa65', mldsa: 'mldsa65', falcon: 'falcon1024', shrincs: 'shrincs', ethshrincs: 'ethshrincs', keccak: 'ethshrincs', eth: 'ethshrincs', mldsap65: 'mldsa65p', mldsap: 'mldsa65p', p65: 'mldsa65p', '1': 'mldsa65', '2': 'falcon1024', '3': 'shrincs', '4': 'hss', '5': 'mldsa65p', '6': 'ethshrincs' };
  const r = (alias[x] ?? x) as Scheme;
  if (!SCHEMES.includes(r)) throw new Error(`schéma inconnu : ${s} (${SCHEMES.join(', ')})`);
  return r;
}

export type BenchCase = { id: string; route: Route; scheme: Scheme; npm: string; script: string };

/**
 * Matrice : e2e:mldsa, e2e:7702 et e2e:8141 (tous les schémas), e2e:8141:direct (SHRINCS, ETHSHRINCS) seulement si
 * --routes le demande (refusée par les mempools publics de devnet-1), puis e2e:8141:rejects × 4 si demandé
 * (après les 8141 : il réutilise le compte A créé par e2e:8141 du même schéma). Filtres facultatifs.
 */
export function buildMatrix(o: { schemes?: Scheme[]; routes?: Route[]; withRejects?: boolean } = {}): BenchCase[] {
  const out: BenchCase[] = [];
  for (const route of ROUTES) {
    const def = ROUTE_DEF[route];
    if (o.routes ? !o.routes.includes(route) : def.optional && !(route === 'rejects' && o.withRejects)) continue;
    for (const scheme of def.schemes) {
      if (o.schemes && !o.schemes.includes(scheme)) continue;
      out.push({ id: route === 'mldsa' ? 'mldsa-mldsa65' : `${route}-${scheme}`, route, scheme, npm: def.npm, script: def.script });
    }
  }
  return out;
}

/** Deployment script that writes each key of contracts/deployments/<chainid>.json. */
export const DEPLOY_SCRIPT: Record<string, string> = {
  frameOps: 'Deploy.s.sol',
  pqAccountImplementation: 'Deploy.s.sol',
  mldsa65: 'Deploy.s.sol',
  mldsa65Proof: 'Deploy.s.sol',
  falcon1024_7913: 'Deploy.s.sol',
  falcon1024Proof: 'Deploy.s.sol',
  frameOpsV2: 'DeploySponsored.s.sol',
  pqAccountImplementationV2: 'DeploySponsored.s.sol',
  shrincs_7913: 'DeployShrincs.s.sol',
  shrincsProof: 'DeployShrincs.s.sol',
  hss_7913: 'DeployHss.s.sol',
  pqAccountImplementationV3: 'DeployShrincs.s.sol ou DeployHss.s.sol',
  mldsa65p_7913: 'DeployMldsa65p.s.sol',
  keyDataFactory: 'DeployMldsa65p.s.sol',
  pqAccountImplementationV4: 'DeployMldsa65p.s.sol',
  pqAccountImplementationV5: 'DeployAccountV5.s.sol',
  ethshrincs_7913: 'DeployEthShrincs.s.sol',
  ethshrincsProof: 'DeployEthShrincs.s.sol',
  pqAccountImplementationV6: 'DeployEthShrincs.s.sol',
  mldsaWire4x: 'DeployMldsaMain.s.sol',
  mldsa65pHinted_7913: 'DeployMldsaMain.s.sol',
  mldsa65pKeyFactory: 'DeployMldsaMain.s.sol',
  pqAccountImplementationV7: 'DeployMldsaMain.s.sol',
  pqGasGate: 'DeployGasGate.s.sol',
};

/**
 * Deployment keys each e2e reads (same lists as the step 0 checks of the e2e scripts): the bench checks them, and
 * the code at each address, before launching anything.
 */
export function requiredDeployments(route: Route, scheme: Scheme): string[] {
  // devnet-1 : les comptes 8141 et 7702 délèguent à PQGasGate (clé de gas), devant PQAccount
  return route === 'mldsa' ? pqDeployments(route, scheme) : [...pqDeployments(route, scheme), 'pqGasGate'];
}
function pqDeployments(route: Route, scheme: Scheme): string[] {
  const relay: Record<Scheme, string> = { mldsa65: 'mldsaWire4x', falcon1024: 'falcon1024_7913', shrincs: 'shrincs_7913', hss: 'hss_7913', mldsa65p: 'mldsa65pHinted_7913', ethshrincs: 'ethshrincs_7913' };
  if (scheme === 'ethshrincs')
    return route === '7702' ? ['pqAccountImplementationV6', 'ethshrincs_7913', 'ethshrincsProof'] : ['frameOpsV2', 'pqAccountImplementationV6', 'ethshrincs_7913', 'ethshrincsProof'];
  if (scheme === 'mldsa65p') return [...(route === '7702' ? [] : ['frameOpsV2']), 'pqAccountImplementationV7', 'mldsa65pHinted_7913', 'mldsa65pKeyFactory'];
  if (scheme === 'mldsa65' && route !== 'mldsa') return [...(route === '7702' ? [] : ['frameOpsV2']), 'pqAccountImplementationV7', 'mldsaWire4x', 'mldsa65Proof'];
  const proof: Partial<Record<Scheme, string>> = { mldsa65: 'mldsa65Proof', falcon1024: 'falcon1024Proof', shrincs: 'shrincsProof' };
  switch (route) {
    case 'mldsa':
      return ['frameOps', 'mldsaWire4x', 'mldsa65Proof'];
    case '7702': {
      const impl = scheme === 'shrincs' || scheme === 'hss' ? 'pqAccountImplementationV3' : 'pqAccountImplementation';
      return [impl, relay[scheme], ...(proof[scheme] && scheme !== 'hss' ? [proof[scheme]!] : [])];
    }
    case '8141':
    case 'rejects':
      return scheme === 'hss' ? ['frameOpsV2', 'pqAccountImplementationV5', 'hss_7913'] : ['frameOpsV2', 'pqAccountImplementationV5', relay[scheme], proof[scheme]!];
    case '8141-direct':
      return ['frameOpsV2', 'pqAccountImplementationV5', 'shrincs_7913', 'shrincsProof'];
  }
}

/** forge commands that write the given keys, in dependency order (fresh chain: `npm run deploy:all` runs them all). */
export function deployCommands(missingKeys: Iterable<string>): string[] {
  const order = ['Deploy.s.sol', 'DeploySponsored.s.sol', 'DeployShrincs.s.sol', 'DeployHss.s.sol', 'DeployMldsa65p.s.sol', 'DeployAccountV5.s.sol', 'DeployEthShrincs.s.sol', 'DeployMldsaMain.s.sol', 'DeployGasGate.s.sol'];
  const need = new Set<string>();
  for (const k of missingKeys) need.add((DEPLOY_SCRIPT[k] ?? 'Deploy.s.sol').split(' ')[0]);
  return order
    .filter((x) => need.has(x))
    .map((x) => `(cd contracts && forge script script/${x} --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast --slow --skip-simulation${x === 'DeployMldsaMain.s.sol' ? ' --disable-code-size-limit' : ''})`);
}

// ------------------------------------------------------------------------------------------- estimation du coût

/** ML-DSA-65p (scheme 5), clé compilée G3, vérifieur DFQ65G3H (hint), mesures v31 (ethrex hegota-devnet-0 local, 29 déc.). X2 : clé 137 793 412, relayed 555 463. */
export const MLDSA65P_GAS = {
  /** clé compilée : contrats de 44 026 et 44 122 o (68,17 M + 68,32 M, dont 135,2 M de state gas EIP-8037) et enregistrement (0,40 M) */
  keyDeposit: 136_894_702,
  /** e2e:7702 relayed n°1 : slot de nonce neuf + destinataire neuf (281 520 de state gas) */
  relayedFirst: 815_080,
  /** e2e:7702 relayed n°2 (ML-DSA-65 : 1 603 577) */
  relayedSecond: 533_483,
  /** e2e:8141 0x06 avec clé de gas, slot de nonce neuf (ML-DSA-65 : 1 716 880) */
  gasKey: 638_256,
  gasKeyCompare: 631_439,
};

/**
 * gasUsed mesurés en v10 (ethrex hegota-devnet-0 local, 16 déc. 2026 ; README racine « Mesure du gas » et
 * e2e-out/gas-*.json de cette campagne). Premier envoi (slot de nonce de relais neuf : +97 920 de state gas),
 * donc des majorants pour les relances. Les EIP-8037 / 7976 rendent ces valeurs indépendantes du client.
 * Valeurs remesurées sur ethrex hegota-devnet-1 local le 30 déc. 2026 (e2e:7702, e2e:8141 avec clé de gas), sauf direct et mldsa.
 * ML-DSA-65 : mesures v32 (ETHDILITHIUM main eb194b8, ZKNOX_mldsa_wire4x, transport 7x3+3) ; 65p : mesures v31 (voir MLDSA65P_GAS).
 */
export const GAS_V10 = {
  /** déploiement d'un PQAccount (constructeur ; 98 % de state gas : 7 111 o × 1 530) */
  deployPQAccount: 11_068_440,
  /** compte 8141 délégué (ACCOUNT=delegated, défaut) : tx 0x06 d'activation set-delegate + initialize, payée par le compte, avec setGasKey (ethrex devnet-1, 30 déc.) */
  onboardDelegated: 628_244,
  /** transfert vers un compte existant (financement de A / B) */
  fundExisting: 21_067,
  /** transfert vers une adresse neuve (EOA 7702 : +120 × 1 530 de state gas) */
  fundNewAccount: 204_600,
  /** e2e:7702 : tx type 4 délégation + initialize (HSS 394 382) */
  type4Init: { mldsa65: 506_003, falcon1024: 505_967, shrincs: 506_003, ethshrincs: 506_003, hss: 397_843, mldsa65p: 397_843 } as Record<Scheme, number>,
  /** e2e:7702 : disableEcdsa (EIP-7851) */
  disableEcdsa: 25_354,
  /** relayed n°1 (e2e:7702, e2e:mldsa) : nonce de relais neuf  */
  relayedFirst: { mldsa65: 1_894_851, falcon1024: 1_050_380, shrincs: 420_834, ethshrincs: 380_057, hss: 644_430, mldsa65p: MLDSA65P_GAS.relayedFirst } as Record<Scheme, number>,
  /** relayed n°2 (e2e:7702) ; Falcon : 744 424 à 771 380 selon la signature */
  relayedSecond: { mldsa65: 1_612_690, falcon1024: 771_380, shrincs: 139_854, ethshrincs: 98_976, hss: 379_800, mldsa65p: MLDSA65P_GAS.relayedSecond } as Record<Scheme, number>,
  /** e2e:8141 : tx 0x06 avec clé de gas (1er envoi), payée par le compte */
  gasKey: { mldsa65: 1_716_880, falcon1024: 875_961, shrincs: 244_244, ethshrincs: 203_521, hss: 486_352, mldsa65p: MLDSA65P_GAS.gasKey } as Record<Scheme, number>,
  /** e2e:8141 : relayed de comparaison B -> A (1er envoi de B) */
  gasKeyCompare: { mldsa65: 1_710_950, falcon1024: 871_119, shrincs: 237_341, ethshrincs: 196_582, hss: 464_861, mldsa65p: MLDSA65P_GAS.gasKeyCompare } as Record<Scheme, number>,
  /** e2e:8141:direct : tx 0x06 auto-vérifiée SHRINCS vers une adresse neuve, payée par le compte PQ */
  direct: 301_305,
  /** e2e:8141:direct : relayed de comparaison vers une adresse neuve */
  directCompare: 414_881,
  /** e2e:8141:rejects : seule la dernière tx (forme correcte, fausse signature ML-DSA-65) est incluse */
  rejectsIncluded: 2_702_672,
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
  // comptes 8141 délégués (EOA neuve, financée puis activée en une tx 0x06) ; le financement est compté ici
  const deploys = (n: number) =>
    Array.from({ length: Math.max(0, n - deployed) }, (_, i) => 'AB'[n - Math.max(0, n - deployed) + i]).flatMap((name) => [
      tx(`financement EOA ${name}`, GAS_V10.fundNewAccount),
      tx(`activation 8141 déléguée ${name}`, GAS_V10.onboardDelegated, 'compte', 'frame'),
    ]);
  const notes: string[] = [];
  if (deployed) notes.push(`${deployed} compte(s) déjà déployé(s) réutilisé(s)`);
  switch (c.route) {
    case 'mldsa': {
      const fund = o.fundWei ?? ETH;
      return {
        txs: [
          ...Array.from({ length: Math.max(0, 2 - deployed) }, (_, i) => tx(`déploiement PQAccount ${'AB'[i]}`, GAS_V10.deployPQAccount)),
          tx('financement A', GAS_V10.fundExisting),
          tx('financement B', GAS_V10.fundExisting),
          tx('relayed A → B (repli après refus 8141)', GAS_V10.relayedFirst.mldsa65),
        ],
        immobilizedWei: 2n * fund,
        notes: [...notes, 'la tx 8141 PQ est refusée par le mempool (MAX_VERIFY_GAS) : 0 gas'],
      };
    }
    case '7702': {
      const fund = o.fundWei ?? (2n * ETH) / 10n;
      return {
        txs: [
          ...(s === 'mldsa65p' ? [tx('dépôt de la clé on-chain', MLDSA65P_GAS.keyDeposit)] : []),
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
        txs: [
          ...(s === 'mldsa65p' ? Array.from({ length: Math.max(0, 2 - deployed) }, () => tx('dépôt de la clé on-chain', MLDSA65P_GAS.keyDeposit)) : []),
          ...deploys(2),
          tx('0x06 clé de gas A → B', GAS_V10.gasKey[s], 'compte', 'frame'),
          tx('relayed B → A (comparaison)', GAS_V10.gasKeyCompare[s]),
        ],
        immobilizedWei: 2n * fund,
        notes,
      };
    }
    case '8141-direct': {
      const fund = o.fundWei ?? ETH;
      const funded = o.existing?.directFunded ?? false;
      return {
        txs: [...deploys(1), tx('0x06 directe A → B', GAS_V10.direct, 'compte', 'frame'), tx('relayed A → B2 (comparaison)', GAS_V10.directCompare)],
        immobilizedWei: funded || deployed >= 1 ? 0n : fund,
        notes: [...notes, ...(funded ? ['A a déjà assez d’ETH : pas de financement'] : []), 'consomme une signature SHRINCS avec état (33 par clé)'],
      };
    }
    case 'rejects':
      return {
        txs: [tx('0x06 fausse signature (incluse, SENDER revert)', GAS_V10.rejectsIncluded, 'compte', 'frame')],
        immobilizedWei: 0n,
        notes: ['10 formes refusées par le mempool (0 gas) ; demande le compte A de e2e:8141 du même schéma'],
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
  /** contrats partagés déployés par les scripts forge (contracts/broadcast/<script>/<chainid>/run-latest.json) */
  sharedDeployments?: SharedDeployment[];
};

export type SharedDeployment = { keys: string[]; contract: string; script: string; address: string; gasUsed?: bigint; hash?: string };

/**
 * Contract creations of the forge broadcasts (`run-latest.json` of each script for this chain), named by their key
 * in deployments/<chainid>.json. Only the last run of each script is known: a contract deployed by an older run of
 * the same script is reported without gas.
 */
export function sharedDeploymentsFrom(broadcasts: { script: string; json: any }[], dep: Record<string, string> | undefined): SharedDeployment[] {
  const keysOf = new Map<string, string[]>();
  for (const [k, v] of Object.entries(dep ?? {})) if (typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v)) keysOf.set(v.toLowerCase(), [...(keysOf.get(v.toLowerCase()) ?? []), k]);
  const out = new Map<string, SharedDeployment>();
  for (const b of broadcasts) {
    const txs: any[] = b.json?.transactions ?? [];
    const receipts: any[] = b.json?.receipts ?? [];
    txs.forEach((t, i) => {
      const r = receipts.find((x) => x.transactionHash === t.hash) ?? receipts[i];
      if (!/CREATE/.test(t.transactionType ?? 'CREATE')) {
        // création passée par BigCreate (Tagged.sol) : un CALL ; son contrat est celui que deployments.json nomme
        const made = (t.additionalContracts ?? []).map((x: any) => String(x.address).toLowerCase()).find((x: string) => keysOf.has(x));
        if (made) out.set(made, { keys: keysOf.get(made)!, contract: keysOf.get(made)![0], script: b.script, address: made, gasUsed: big(r?.gasUsed), hash: t.hash });
        return;
      }
      if (!t.contractAddress) return;
      const a = String(t.contractAddress).toLowerCase();
      out.set(a, { keys: keysOf.get(a) ?? [], contract: t.contractName ?? '(code brut)', script: b.script, address: a, gasUsed: big(r?.gasUsed), hash: t.hash });
    });
  }
  // keys of deployments.json without a broadcast on this machine
  for (const [a, keys] of keysOf) if (!out.has(a)) out.set(a, { keys, contract: '?', script: '?', address: a });
  return [...out.values()];
}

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
const MAIN_ROLES = new Set(['8141 clé de gas', '8141 clé de gas rejouée', '8141 sponsorisée', '8141 directe', 'relayed', 'délégation 7702', '7851', '8141 sponsorisée rejouée']);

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
  L.push(...renderDeploymentCosts(s, ref));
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

// ------------------------------------------------------------------------------------------- coûts de déploiement

const median = (xs: bigint[]): bigint | undefined => {
  if (!xs.length) return undefined;
  const v = [...xs].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return v[Math.floor((v.length - 1) / 2)];
};

/** Per scheme, measured in this bench: cost of one account and of one transaction (undefined = not measured). */
export function perSchemeCosts(cases: CaseResult[]): Record<Scheme, { account8141?: bigint; type4?: bigint; keyDeposit?: bigint; keyChunks?: number; relayed?: bigint; sponsored?: bigint }> {
  const out = Object.fromEntries(SCHEMES.map((x) => [x, {}])) as Record<Scheme, { account8141?: bigint; type4?: bigint; keyDeposit?: bigint; keyChunks?: number; relayed?: bigint; sponsored?: bigint }>;
  for (const sc of SCHEMES) {
    const txs = cases.filter((c) => c.scheme === sc).flatMap((c) => c.reports.flatMap((r) => r.txs.map((t) => ({ ...t, route: c.route }))));
    const o = out[sc];
    // compte 8141 : activation déléguée (défaut) ; sinon déploiement d'un PQAccount (ACCOUNT=deployed)
    const act = txs.filter((t) => t.role === 'déploiement' && t.label.startsWith('activation 8141 déléguée') && t.gasUsed !== undefined).map((t) => t.gasUsed!);
    o.account8141 = median(act.length ? act : txs.filter((t) => t.role === 'déploiement' && t.label.startsWith('déploiement PQAccount') && t.gasUsed !== undefined).map((t) => t.gasUsed!));
    o.type4 = median(txs.filter((t) => t.role === 'délégation 7702' && t.gasUsed !== undefined).map((t) => t.gasUsed!));
    // dépôt de clé : somme des morceaux d'une même clé (« dépôt clé on-chain <nom> (morceau i, …) »)
    const byKey = new Map<string, { gas: bigint; n: number }>();
    for (const t of txs.filter((x) => x.role === 'clé on-chain' && x.gasUsed !== undefined)) {
      const k = `${t.route}:${t.label.replace(/\s*\(morceau.*$/, '')}`;
      const e = byKey.get(k) ?? { gas: 0n, n: 0 };
      byKey.set(k, { gas: e.gas + t.gasUsed!, n: e.n + 1 });
    }
    const keys = [...byKey.values()];
    o.keyDeposit = median(keys.map((k) => k.gas));
    o.keyChunks = keys[0]?.n;
    // tx courante : relayed sans slot de nonce neuf ni destinataire neuf (e2e:7702 envoi n°2), sinon la plus petite relayed
    const rel = txs.filter((t) => t.role === 'relayed' && t.gasUsed !== undefined);
    o.relayed = rel.find((t) => /n°2/.test(t.label))?.gasUsed ?? (rel.length ? rel.map((t) => t.gasUsed!).reduce((a, b) => (a < b ? a : b)) : undefined);
    // 0x06 : le state gas s'ajoute hors plancher ; on le retire (slot de nonce neuf ou non selon les comptes réutilisés)
    o.sponsored = median(txs.filter((t) => (t.role === '8141 clé de gas' || t.role === '8141 sponsorisée') && t.gasUsed !== undefined).map((t) => t.gasUsed! - (t.state ?? 0n)));
  }
  return out;
}

/** Number of transactions after which a one-time cost `once` is paid back by a saving of `perTx` per transaction. */
export const breakEven = (once: bigint | undefined, perTx: bigint | undefined): number | undefined =>
  once === undefined || perTx === undefined || perTx <= 0n ? undefined : Number((once + perTx - 1n) / perTx);

function renderDeploymentCosts(s: Summary, ref: bigint): string[] {
  const m = s.meta;
  const L: string[] = ['## Coûts de déploiement', ''];
  const eth = (g: bigint | undefined) => (g === undefined ? '—' : fmtEth(g * ref, 6));
  // 1. contrats partagés
  const shared = (m.sharedDeployments ?? []).filter((d) => d.keys.length || d.gasUsed !== undefined);
  L.push(`### Contrats partagés (une fois par chaîne)`);
  L.push('');
  if (!shared.length) L.push('Aucun broadcast forge pour cette chaîne sur cette machine (`contracts/broadcast/*/<chainid>/run-latest.json`).');
  else {
    const known = shared.filter((d) => d.gasUsed !== undefined);
    const total = known.reduce((a, d) => a + d.gasUsed!, 0n);
    L.push(
      `gasUsed des reçus des scripts forge (\`contracts/broadcast/<script>/${m.chainId}/run-latest.json\`, dernier lancement de chaque script). EIP-8037 : ≈ 1 530 gas par octet de code déposé, d'où ≈ 34 à 37 M par vérifieur de ≈ 22 Ko, ≈ 77 M pour ML-DSA-65 V22 (trois contrats) et ≈ 99 M pour DFQ65G3 (64 Ko).`,
    );
    L.push('');
    L.push(
      mdTable(
        ['clé deployments.json', 'contrat', 'script', 'adresse', 'gas', `ETH à ${m.refGwei} gwei`],
        [...shared.map((d) => [d.keys.join(', ') || '(hors deployments.json)', d.contract, d.script, `\`${d.address}\``, d.gasUsed === undefined ? 'non mesuré (lancement antérieur)' : fmtInt(d.gasUsed), eth(d.gasUsed)]), ['**total mesuré**', '', '', '', `**${fmtInt(total)}**`, `**${eth(total)}**`]],
        [false, false, false, false, true, true],
      ),
    );
  }
  L.push('');
  // 2. par compte et par tx
  const per = perSchemeCosts(s.cases);
  L.push('### Par compte et par transaction (mesuré dans ce bench)');
  L.push('');
  L.push(
    'Compte 8141 : EOA activée en une tx 0x06 (set-delegate 0xef0101 vers PQAccount + `initialize`, ≈ 0,5 M), ou déploiement d’un PQAccount (≈ 12,2 M, ACCOUNT=deployed). Compte 7702 : tx type 4 (délégation + `initialize`). Clé on-chain : contrats de la clé ML-DSA-65 compilée (DFQ65) et leur enregistrement, ML-DSA-65p seulement, une fois par clé. Tx courante : relayed sans slot neuf (e2e:7702 envoi n°2) et 0x06 sponsorisée. « — » : pas mesuré dans ce bench (cas non lancé, ou comptes réutilisés).',
  );
  L.push('');
  L.push(
    mdTable(
      ['schéma', 'compte 8141', 'compte 7702', 'clé on-chain', 'relayed', '0x06 (hors state gas)', `compte 7702 + clé, ETH à ${m.refGwei} gwei`],
      SCHEMES.filter((sc) => s.cases.some((c) => c.scheme === sc)).map((sc) => {
        const x = per[sc];
        return [
          SCHEME_LABEL[sc],
          x.account8141 !== undefined ? fmtInt(x.account8141) : s.cases.some((c) => c.scheme === sc && c.route === '8141') ? `réutilisé (≈ ${fmtInt(GAS_V10.deployPQAccount)})` : '—',
          fmtInt(x.type4),
          sc === 'mldsa65p' ? `${fmtInt(x.keyDeposit)}${x.keyChunks ? ` (${x.keyChunks} morceaux)` : ''}` : '0',
          fmtInt(x.relayed),
          fmtInt(x.sponsored),
          eth(x.type4 === undefined ? undefined : x.type4 + (sc === 'mldsa65p' ? (x.keyDeposit ?? 0n) : 0n)),
        ];
      }),
      [false, true, true, true, true, true, true],
    ),
  );
  // 3. rentabilité
  const a = per.mldsa65;
  const b = per.mldsa65p;
  if (s.cases.some((c) => c.scheme === 'mldsa65p')) {
    const deposit = b.keyDeposit ?? BigInt(MLDSA65P_GAS.keyDeposit);
    const src = b.keyDeposit === undefined ? ' (valeur v28 ethrex local : clé déjà déposée dans ce bench)' : '';
    const rel = a.relayed ?? BigInt(GAS_V10.relayedSecond.mldsa65);
    const spo = a.sponsored ?? BigInt(GAS_V10.gasKey.mldsa65 - 97_920);
    const dRel = b.relayed === undefined ? undefined : rel - b.relayed;
    const dSpo = b.sponsored === undefined ? undefined : spo - b.sponsored;
    L.push('');
    L.push('### Rentabilité ML-DSA-65p (clé on-chain) contre ML-DSA-65 (clé en calldata)');
    L.push('');
    L.push(
      mdTable(
        ['route', 'ML-DSA-65', 'ML-DSA-65p', 'gain par tx', 'dépôt de la clé', 'rentable après'],
        [
          ['relayed', fmtInt(rel), fmtInt(b.relayed), fmtInt(dRel), `${fmtInt(deposit)}${src}`, breakEven(deposit, dRel) === undefined ? '—' : `**${breakEven(deposit, dRel)} tx**`],
          ['0x06 (hors state gas)', fmtInt(spo), fmtInt(b.sponsored), fmtInt(dSpo), fmtInt(deposit), breakEven(deposit, dSpo) === undefined ? '—' : `**${breakEven(deposit, dSpo)} tx**`],
        ],
        [false, true, true, true, true, false],
      ),
    );
    L.push('');
    L.push(
      'ML-DSA-65 paie à chaque tx la clé wire (calldata au plancher EIP-7976, 64 gas/octet, ou expansion on-chain) ; ML-DSA-65p paie une fois le dépôt de la clé compilée (EIP-8037, 1 530 gas/octet), puis seulement l’accès froid à ses contrats. Les comptes ML-DSA-65p n’ont pas de vérifieur PROOF (appels et stockage interdits en contexte pur) : routes relayed et 0x06 sponsorisée seulement.',
    );
  }
  return L;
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
