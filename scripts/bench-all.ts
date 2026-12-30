/**
 * Bench complet : lance tous les e2e (tous les schémas, signers logiciels) sur la chaîne de RPC_URL, garde les
 * journaux et les mesures de gas, et produit une archive à renvoyer.
 *
 *   npm run bench:all -- --dry-run                  # plan + coût estimé, aucune tx
 *   npm run bench:all                               # plan, confirmation, puis tous les cas
 *   npm run bench:all -- --yes --schemes hss,falcon1024 --routes 7702,8141
 *
 * Options :
 *   --dry-run             affiche le plan, le coût estimé et le solde du sponsor, puis s'arrête (aucune tx)
 *   --yes, -y             pas de confirmation
 *   --schemes a,b         mldsa65, mldsa65p, falcon1024, shrincs, ethshrincs, hss (alias : mldsa, falcon, keccak, 1..6)
 *   --routes x,y          mldsa, 7702, 8141, 8141-direct, rejects (ou e2e:8141:direct, …)
 *   --with-rejects        ajoute e2e:8141:rejects (un cas par schéma, après les e2e:8141)
 *   --only id,id          seulement ces cas, par identifiant (ex. 7702-shrincs,8141-shrincs,8141-direct-shrincs ;
 *                         les identifiants sont ceux du plan et de summary.md)
 *   --skip-missing        lance quand même les cas dont tous les déploiements sont présents, et saute les autres
 *                         (par défaut, un déploiement manquant ou sans code arrête tout avant la première tx)
 *   --timeout <min>       timeout par cas (défaut 20)
 *   --gas-price <gwei>    prix pour l'estimation (défaut : prix courant du nœud)
 *   --ref-gwei <gwei>     prix de référence de la colonne « ETH à N gwei » du summary.md (défaut 2)
 *   --margin <x>          marge sur le gas estimé (défaut 0.25 = +25 %)
 *   --fresh               nouveaux comptes PQ (fichiers de clés dans e2e-out/bench-keys-<date>/) au lieu de réutiliser
 *                         ceux de e2e-out/ ; plus cher (déploiements à ≈ 11,07 M gas)
 *   --fund <eth>          FUND_WEI des e2e (défaut : celui de chaque e2e, 1 ETH ou 0,2 ETH)
 *   --send <eth>          SEND_WEI des e2e (défaut : celui de chaque e2e ; avec --fund, un dixième de --fund).
 *                         Ex. --fund 0.1 : ≈ 1,2 ETH immobilisés au lieu de ≈ 11,8 pour la matrice complète
 *   --env [cas:]K=V       variable ajoutée à l'environnement de tous les cas, ou d'un cas (ex. 7702-hss:DEPLOYMENTS=…)
 *   --verbose             recopie la sortie des e2e sur la console
 *
 * Sortie : e2e-out/bench-<date>/ (plan.json, logs/<cas>.log, gas/<cas>/gas-*.json, summary.json, summary.md,
 * deployments.json) et l'archive e2e-out/bench-<date>.tar.gz, sans clé privée ni graine (expurgées puis vérifiées).
 * Code de sortie : 0 si tous les cas passent, 1 sinon (après l'archive), 2 si rien n'a été lancé.
 */
import { spawn, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, createWriteStream, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { formatEther, parseEther, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { rpc } from '../frametx/src/index.ts';
import {
  DEFAULT_MARGIN,
  benchJson,
  buildMatrix,
  ROUTES,
  deployCommands,
  requiredDeployments,
  sharedDeploymentsFrom,
  buildSummary,
  collectSecrets,
  costOf,
  estimateCase,
  excerpt,
  figuresFromGasReport,
  fmtEth,
  fmtInt,
  formatGwei,
  parseRoute,
  parseScheme,
  pickPrices,
  redact,
  renderSummaryMd,
  scanSecrets,
  SECRET_FILE,
  sumCosts,
  type BenchCase,
  type CaseResult,
  type Existing,
  type ReportFigures,
  type Route,
  type Scheme,
} from './lib/bench.ts';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
if (existsSync(resolve(root, '.env'))) process.loadEnvFile(resolve(root, '.env'));
const env = process.env;

// ------------------------------------------------------------------------------------------- arguments

type Opts = {
  dryRun: boolean;
  yes: boolean;
  schemes?: Scheme[];
  routes?: Route[];
  withRejects: boolean;
  only?: string[];
  skipMissing: boolean;
  timeoutMin: number;
  gasPriceGwei?: number;
  refGwei: number;
  margin: number;
  fresh: boolean;
  fundWei?: bigint;
  sendWei?: bigint;
  extraEnv: { target?: string; key: string; value: string }[];
  verbose: boolean;
};

function usage(): never {
  const src = readFileSync(fileURLToPath(import.meta.url), 'utf8');
  console.log(src.slice(0, src.indexOf('*/')).replace(/^\/\*\*\n?/, '').replace(/^ \* ?/gm, ''));
  process.exit(0);
}

function parseArgs(argv: string[]): Opts {
  const o: Opts = { dryRun: false, yes: false, withRejects: false, skipMissing: false, timeoutMin: 20, refGwei: 2, margin: DEFAULT_MARGIN, fresh: false, extraEnv: [], verbose: false };
  const val = (i: number, name: string) => {
    const v = argv[i + 1];
    if (v === undefined || v.startsWith('--')) throw new Error(`${name} attend une valeur`);
    return v;
  };
  const num = (s: string, name: string) => {
    const n = Number(s);
    if (!Number.isFinite(n) || n < 0) throw new Error(`${name} : nombre attendu, reçu ${s}`);
    return n;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const [flag, inline] = a.includes('=') && a.startsWith('--') && !a.startsWith('--env') ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a, undefined];
    const take = () => inline ?? val(i++, flag);
    switch (flag) {
      case '--help':
      case '-h':
        usage();
      case '--dry-run':
        o.dryRun = true;
        break;
      case '--yes':
      case '-y':
        o.yes = true;
        break;
      case '--schemes':
        o.schemes = take().split(',').filter(Boolean).map(parseScheme);
        break;
      case '--routes':
        o.routes = take().split(',').filter(Boolean).map(parseRoute);
        break;
      case '--with-rejects':
        o.withRejects = true;
        break;
      case '--only':
        o.only = take().split(',').map((x) => x.trim()).filter(Boolean);
        break;
      case '--skip-missing':
        o.skipMissing = true;
        break;
      case '--timeout':
        o.timeoutMin = num(take(), flag);
        break;
      case '--gas-price':
        o.gasPriceGwei = num(take(), flag);
        break;
      case '--ref-gwei':
        o.refGwei = num(take(), flag);
        break;
      case '--margin':
        o.margin = num(take(), flag);
        break;
      case '--fresh':
        o.fresh = true;
        break;
      case '--fund':
        o.fundWei = parseEther(take());
        break;
      case '--send':
        o.sendWei = parseEther(take());
        break;
      case '--verbose':
        o.verbose = true;
        break;
      case '--env': {
        const s = a.startsWith('--env=') ? a.slice(6) : val(i++, '--env');
        const m = /^(?:([\w.-]+):)?([A-Z_][A-Z0-9_]*)=(.*)$/.exec(s);
        if (!m) throw new Error(`--env ${s} : forme attendue [cas:]CLE=valeur`);
        if (/^(PRIVATE_KEY|RPC_URL|ADDRESS)$/.test(m[2])) throw new Error(`--env ${m[2]} : à régler dans .env, pas par cas`);
        o.extraEnv.push({ target: m[1], key: m[2], value: m[3] });
        break;
      }
      default:
        throw new Error(`option inconnue : ${a} (--help)`);
    }
  }
  // --fund sans --send : un dixième du financement (les e2e envoient 0,5 ETH par défaut, trop pour un petit --fund)
  if (o.fundWei !== undefined && o.sendWei === undefined) o.sendWei = o.fundWei / 10n;
  return o;
}

// ------------------------------------------------------------------------------------------- helpers

const stamp = () => new Date().toISOString().replace(/\.\d+Z$/, 'Z').replace(/[:]/g, '-');
const readJson = (p: string): any => {
  try {
    return JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    return undefined;
  }
};
const walk = (dir: string): string[] =>
  existsSync(dir) ? readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? walk(join(dir, d.name)) : [join(dir, d.name)])) : [];

function repoInfo(): { version?: string; gitCommit?: string; sourceDigest: string } {
  const version = readJson(resolve(root, 'package.json'))?.version;
  let gitCommit: string | undefined;
  try {
    gitCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim() || undefined;
    const dirty = execFileSync('git', ['status', '--porcelain'], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
    if (gitCommit && dirty) gitCommit += ' (modifié)';
  } catch {
    gitCommit = undefined;
  }
  // empreinte des sources (tout ce qui change une mesure) : stable sans git
  const h = createHash('sha256');
  for (const d of ['scripts', 'frametx/src', 'sdk/src', 'contracts/src', 'contracts/script'])
    for (const f of walk(resolve(root, d)).sort()) {
      h.update(relative(root, f));
      h.update(readFileSync(f));
    }
  return { version, gitCommit, sourceDigest: h.digest('hex') };
}

async function code(rpcUrl: string, a: string | undefined): Promise<boolean> {
  if (!a) return false;
  return (await rpc<Hex>(rpcUrl, 'eth_getCode', [a, 'latest']).catch(() => '0x')) !== '0x';
}

/** forge broadcasts of every deployment script for this chain (receipts of the last run of each script). */
function readBroadcasts(chainId: bigint): { script: string; json: any }[] {
  const dir = resolve(root, 'contracts/broadcast');
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((d) => /^Deploy.*\.s\.sol$/.test(d))
    .sort()
    .map((script) => ({ script, json: readJson(join(dir, script, chainId.toString(), 'run-latest.json')) }))
    .filter((b) => b.json);
}

// ------------------------------------------------------------------------------------------- plan

type Planned = BenchCase & { env: Record<string, string>; existing: Existing; warnings: string[]; missing: string[] };

/** Per-case environment and the accounts each e2e will reuse (probe of the key files on this chain). */
async function plan(cases: BenchCase[], o: Opts, ctx: { rpcUrl: string; chainId: bigint; dep: Record<string, string> | undefined; outDir: string; keysDir?: string }): Promise<Planned[]> {
  const out: Planned[] = [];
  const frameOps = ctx.dep?.frameOpsV2?.toLowerCase();
  const codeCache = new Map<string, Promise<boolean>>();
  const hasCode = (a: string) => {
    const key = a.toLowerCase();
    if (!codeCache.has(key)) codeCache.set(key, code(ctx.rpcUrl, a));
    return codeCache.get(key)!;
  };
  for (const c of cases) {
    // déploiements lus par l'e2e : clé présente et code à l'adresse
    const missing: string[] = [];
    for (const key of requiredDeployments(c.route, c.scheme)) {
      const a = ctx.dep?.[key];
      if (!a) missing.push(`${key} (absent)`);
      else if (!(await hasCode(a))) missing.push(`${key} (${a} sans code)`);
    }
    const e: Record<string, string> = {
      SCHEME: c.scheme,
      GAS_REPORT_DIR: join(ctx.outDir, 'gas', c.id),
      // signers logiciels uniquement (un .env réglé pour un Ledger ou une Keycard est ignoré ici)
      SIGNER: 'software',
      HSS_SIGNER: 'soft',
    };
    if (c.route === 'mldsa') e.ROUTE = 'auto';
    if (o.fundWei !== undefined) e.FUND_WEI = o.fundWei.toString();
    if (o.sendWei !== undefined) e.SEND_WEI = o.sendWei.toString();
    const warnings: string[] = [];
    const existing: Existing = {};
    // fichier de clés de chaque e2e (défaut de l'e2e, ou un fichier propre au bench avec --fresh)
    const defaultKeys: Partial<Record<Route, string>> = {
      mldsa: 'e2e-out/mldsa-keys.json',
      '8141': c.scheme === 'hss' ? 'e2e-out/8141-hss-soft-keys.json' : `e2e-out/8141-${c.scheme}-keys.json`,
      '8141-direct': `e2e-out/8141-direct-${c.scheme}-keys.json`,
      rejects: c.scheme === 'hss' ? 'e2e-out/8141-hss-soft-keys.json' : `e2e-out/8141-${c.scheme}-keys.json`,
    };
    let keysFile = defaultKeys[c.route] ? resolve(root, defaultKeys[c.route]!) : undefined;
    if (ctx.keysDir && keysFile) keysFile = join(ctx.keysDir, c.route === 'rejects' ? `8141-${c.scheme}.json` : `${c.route}-${c.scheme}.json`);
    const keys = keysFile ? readJson(keysFile) : undefined;
    if (c.route === 'mldsa' && keys && keys.chainId !== ctx.chainId.toString()) {
      // e2e:mldsa s'arrête si son fichier de clés vise une autre chaîne : un fichier par chaîne
      keysFile = resolve(root, `e2e-out/mldsa-keys-${ctx.chainId}.json`);
      warnings.push(`e2e-out/mldsa-keys.json concerne la chaîne ${keys.chainId} : KEYS_FILE=${relative(root, keysFile)}`);
    }
    if (keysFile && (ctx.keysDir || keysFile !== resolve(root, defaultKeys[c.route]!))) e.KEYS_FILE = keysFile;
    const k = keysFile ? readJson(keysFile) : undefined;
    const sameChain = k && k.chainId === ctx.chainId.toString() && (c.route === 'mldsa' || !k.frameOps || k.frameOps.toLowerCase() === frameOps);
    if (sameChain) {
      if (c.route === 'mldsa' || c.route === '8141') {
        const n = (await code(ctx.rpcUrl, k.A?.account) ? 1 : 0) + (await code(ctx.rpcUrl, k.B?.account) ? 1 : 0);
        // e2e:8141 et e2e:mldsa redéploient A et B séparément : seuls les comptes sans code coûtent
        existing.accountsDeployed = n;
      } else if (c.route === '8141-direct' && (await code(ctx.rpcUrl, k.account))) {
        existing.accountsDeployed = 1;
        const bal = BigInt(await rpc<Hex>(ctx.rpcUrl, 'eth_getBalance', [k.account, 'latest']));
        existing.directFunded = bal >= (o.fundWei ?? 10n ** 18n) / 2n;
      }
    }
    if (c.route === 'rejects' && !cases.some((x) => x.route === '8141' && x.scheme === c.scheme) && !(sameChain && (await code(ctx.rpcUrl, k?.A?.account))))
      warnings.push(`pas de compte A de e2e:8141 ${c.scheme} sur cette chaîne : ce cas échouera (ajoute --routes 8141,rejects)`);
    for (const x of o.extraEnv) if (!x.target || x.target === c.id) e[x.key] = x.value;
    out.push({ ...c, env: e, existing, warnings, missing });
  }
  return out;
}

// ------------------------------------------------------------------------------------------- exécution d'un cas

async function runCase(c: Planned, o: Opts, logFile: string): Promise<{ status: CaseResult['status']; exitCode: number | null; durationMs: number; error?: string }> {
  mkdirSync(dirname(logFile), { recursive: true });
  mkdirSync(c.env.GAS_REPORT_DIR, { recursive: true });
  const log = createWriteStream(logFile);
  const t0 = Date.now();
  const shownEnv = Object.entries(c.env)
    .map(([k, v]) => `${k}=${v.startsWith(root) ? relative(root, v) : v}`)
    .join(' ');
  log.write(`# ${c.id} : ${shownEnv} npm run ${c.npm}\n# début ${new Date(t0).toISOString()}\n\n`);
  const tsx = resolve(root, 'node_modules/.bin/tsx');
  const child = spawn(tsx, [c.script], { cwd: root, env: { ...process.env, ...c.env }, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  const tail: string[] = [];
  const keep = (chunk: Buffer, err: boolean) => {
    const s = chunk.toString();
    log.write(s);
    if (o.verbose) (err ? process.stderr : process.stdout).write(s);
    for (const line of s.split('\n')) if (line.trim()) tail.push(line);
    if (tail.length > 400) tail.splice(0, tail.length - 400);
  };
  child.stdout.on('data', (d) => keep(d, false));
  child.stderr.on('data', (d) => keep(d, true));
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    log.write(`\n# TIMEOUT après ${o.timeoutMin} min : arrêt du processus\n`);
    try {
      process.kill(-child.pid!, 'SIGTERM');
    } catch {}
    setTimeout(() => {
      try {
        process.kill(-child.pid!, 'SIGKILL');
      } catch {}
    }, 10_000).unref();
  }, o.timeoutMin * 60_000);
  const exitCode = await new Promise<number | null>((res) => {
    child.on('error', (e) => {
      log.write(`\n# lancement impossible : ${e.message}\n`);
      res(-1);
    });
    child.on('close', (code) => res(code));
  });
  clearTimeout(timer);
  const durationMs = Date.now() - t0;
  log.write(`\n# fin ${new Date().toISOString()}, code ${exitCode}, ${(durationMs / 1000).toFixed(1)} s\n`);
  await new Promise((r) => log.end(r));
  if (timedOut) return { status: 'timeout', exitCode, durationMs, error: `timeout après ${o.timeoutMin} min ; dernières lignes : ${tail.slice(-3).join(' / ')}` };
  if (exitCode === 0) return { status: 'ok', exitCode, durationMs };
  const fail = [...tail].reverse().find((l) => /ÉCHEC/.test(l));
  const err = fail?.replace(/^.*?ÉCHEC\s*:\s*/, '') ?? [...tail].reverse().find((l) => /Error|error|erreur/.test(l)) ?? tail.slice(-3).join(' / ');
  return { status: 'échec', exitCode, durationMs, error: err };
}

// ------------------------------------------------------------------------------------------- archive

/** Secret values to strip: PRIVATE_KEY, and every seed / EOA key of the e2e key files and keystores. */
function knownSecrets(): Set<string> {
  const s = new Set<string>();
  if (env.PRIVATE_KEY && /^(0x)?[0-9a-fA-F]{64}$/.test(env.PRIVATE_KEY)) s.add(env.PRIVATE_KEY.replace(/^0x/i, '').toLowerCase());
  for (const f of walk(resolve(root, 'e2e-out'))) {
    if (!f.endsWith('.json') || /\/bench-[^/]*\/(gas|logs)\//.test(f) || statSync(f).size > 2_000_000) continue;
    collectSecrets(readJson(f), s);
  }
  return s;
}

function makeArchive(outDir: string, secrets: Set<string>): { archive: string; redactions: number; excluded: string[] } {
  // 1. aucun fichier de clés dans le dossier du bench ; expurgation de tous les fichiers texte
  let redactions = 0;
  const excluded: string[] = [];
  for (const f of walk(outDir)) {
    const rel = relative(outDir, f);
    if (SECRET_FILE.test(rel)) {
      rmSync(f);
      excluded.push(rel);
      continue;
    }
    const txt = readFileSync(f, 'utf8');
    const r = redact(txt, secrets);
    if (r.count) {
      writeFileSync(f, r.text);
      redactions += r.count;
    }
  }
  // 2. vérification avant l'archive
  const findings = walk(outDir).flatMap((f) => scanSecrets(readFileSync(f, 'utf8'), secrets).map((x) => `${relative(outDir, f)} : ${x}`));
  if (findings.length) throw new Error(`secrets encore présents, archive non créée :\n  ${findings.join('\n  ')}`);
  // 3. archive, puis grep sur son contenu décompressé
  const archive = `${outDir}.tar.gz`;
  execFileSync('tar', ['-czf', archive, '--no-wildcards-match-slash', '--exclude=*keys*.json', '--exclude=7702-*.json', '--exclude=*-state.json', '--exclude=.env*', '-C', dirname(outDir), relative(dirname(outDir), outDir)]);
  const listing = execFileSync('tar', ['-tzf', archive]).toString();
  const content = execFileSync('tar', ['-xzOf', archive], { maxBuffer: 1 << 30 }).toString();
  const after = [...scanSecrets(content, secrets), ...listing.split('\n').filter((l) => l && SECRET_FILE.test(l)).map((l) => `fichier ${l}`)];
  if (env.PRIVATE_KEY && content.toLowerCase().includes(env.PRIVATE_KEY.replace(/^0x/i, '').toLowerCase())) after.push('PRIVATE_KEY');
  try {
    // grep indépendant du code ci-dessus : PRIVATE_KEY=<hex>, "seed": "<hex>"
    const g = execFileSync('sh', ['-c', `tar -xzOf "$1" | grep -aEic '(PRIVATE_KEY|private.?key|seed|eoaKey)["'"'"' ]*[:=][ "'"'"']*(0x)?[0-9a-f]{64}' || true`, 'sh', archive]).toString().trim();
    if (g !== '0') after.push(`grep : ${g} ligne(s) avec une clé marquée`);
  } catch (e) {
    after.push(`grep impossible : ${(e as Error).message}`);
  }
  if (after.length) {
    rmSync(archive, { force: true });
    throw new Error(`vérification de l'archive : ${after.join(' ; ')} ; archive supprimée`);
  }
  return { archive, redactions, excluded };
}

// ------------------------------------------------------------------------------------------- main

async function main(): Promise<number> {
  const o = parseArgs(process.argv.slice(2));
  const rpcUrl = env.RPC_URL;
  if (!rpcUrl) throw new Error('RPC_URL manquante (.env à la racine)');
  if (!env.PRIVATE_KEY) throw new Error('PRIVATE_KEY manquante (.env à la racine) : le sponsor des e2e');
  const sponsor = privateKeyToAccount(env.PRIVATE_KEY as Hex).address as Address;

  const [chainIdHex, clientVersion, blockHex, gasPriceHex, block, tipHex, balHex] = await Promise.all([
    rpc<Hex>(rpcUrl, 'eth_chainId'),
    rpc<string>(rpcUrl, 'web3_clientVersion').catch(() => '?'),
    rpc<Hex>(rpcUrl, 'eth_blockNumber'),
    rpc<Hex>(rpcUrl, 'eth_gasPrice'),
    rpc<{ baseFeePerGas?: Hex }>(rpcUrl, 'eth_getBlockByNumber', ['latest', false]),
    rpc<Hex>(rpcUrl, 'eth_maxPriorityFeePerGas').catch(() => '0x0' as Hex),
    rpc<Hex>(rpcUrl, 'eth_getBalance', [sponsor, 'latest']),
  ]);
  const chainId = BigInt(chainIdHex);
  const balanceBefore = BigInt(balHex);
  const prices = pickPrices({
    gasPrice: BigInt(gasPriceHex),
    baseFee: BigInt(block.baseFeePerGas ?? '0x0'),
    maxPriorityFee: BigInt(tipHex),
    frameTip: env.PRIORITY_FEE ? BigInt(env.PRIORITY_FEE) : undefined,
    override: o.gasPriceGwei !== undefined ? BigInt(Math.round(o.gasPriceGwei * 1e9)) : undefined,
  });
  const depFile = env.DEPLOYMENTS ?? resolve(root, `contracts/deployments/${chainId}.json`);
  const dep = readJson(depFile) as Record<string, string> | undefined;

  const id = `bench-${stamp()}`;
  const outDir = resolve(root, 'e2e-out', id);
  const keysDir = o.fresh ? resolve(root, 'e2e-out', `bench-keys-${id.slice(6)}`) : undefined;
  // --only : identifiants exacts ; les routes optionnelles (rejects, 8141-direct) sont incluses si nommées
  let matrix = buildMatrix({ schemes: o.schemes, routes: o.routes ?? (o.only ? [...ROUTES] : undefined), withRejects: o.withRejects });
  if (o.only) {
    const ids = new Set(matrix.map((c) => c.id));
    const unknown = o.only.filter((x) => !ids.has(x));
    if (unknown.length) throw new Error(`--only : cas inconnu(s) ${unknown.join(', ')} (cas possibles : ${[...ids].join(', ')})`);
    matrix = matrix.filter((c) => o.only!.includes(c.id));
  }
  const planned = await plan(matrix, o, { rpcUrl, chainId, dep, outDir, keysDir });
  if (!planned.length) throw new Error('aucun cas après filtrage (--schemes / --routes / --only)');
  const blocked = planned.filter((c) => c.missing.length);
  const cases = o.skipMissing ? planned.filter((c) => !c.missing.length) : planned;

  // ---- plan et coût
  const est = cases.map((c) => ({ c, e: estimateCase(c, { fundWei: o.fundWei, existing: c.existing }) }));
  const costs = est.map(({ e }) => costOf(e, prices, o.margin));
  const total = sumCosts(costs);
  const ref = BigInt(Math.round(o.refGwei * 1e9));
  const refTotal = sumCosts(est.map(({ e }) => costOf(e, { classicWei: ref, frameWei: ref, source: '' }, o.margin)));
  console.log(`\n=== Bench complet pq-hegota : ${cases.length} cas`);
  console.log(`chaîne ${chainId} (${clientVersion}), bloc ${BigInt(blockHex)}, RPC ${rpcUrl}`);
  console.log(`sponsor ${sponsor} : ${formatEther(balanceBefore)} ETH ; déploiements ${existsSync(depFile) ? relative(root, depFile) : `${depFile} INTROUVABLE`}`);
  console.log(`prix : tx classiques ${formatGwei(prices.classicWei)} gwei, tx 0x06 ${formatGwei(prices.frameWei)} gwei (${prices.source}) ; marge gas +${Math.round(o.margin * 100)} %`);
  console.log(`comptes PQ : ${o.fresh ? `nouveaux (--fresh, clés dans ${relative(root, keysDir!)})` : 'réutilisés s’ils existent sur cette chaîne (fichiers de clés de e2e-out/)'}\n`);
  const w = Math.max(...planned.map((c) => c.id.length));
  console.log(`${'cas'.padEnd(w)}  ${'commande'.padEnd(46)} ${'gas sponsor'.padStart(12)} ${'gas compte'.padStart(11)} ${'frais ETH'.padStart(12)} ${'immobilisés'.padStart(12)}`);
  est.forEach(({ c, e }, i) => {
    const l = costs[i];
    console.log(`${c.id.padEnd(w)}  ${`SCHEME=${c.scheme} npm run ${c.npm}`.padEnd(46)} ${fmtInt(l.gasSponsor).padStart(12)} ${fmtInt(l.gasAccount).padStart(11)} ${fmtEth(l.sponsorWei + l.accountWei).padStart(12)} ${fmtEth(l.immobilizedWei).padStart(12)}`);
    for (const n of [...e.notes, ...c.warnings]) console.log(`${''.padEnd(w)}    · ${n}`);
  });
  console.log(`${'TOTAL'.padEnd(w)}  ${''.padEnd(46)} ${fmtInt(total.gasSponsor).padStart(12)} ${fmtInt(total.gasAccount).padStart(11)} ${fmtEth(total.sponsorWei + total.accountWei).padStart(12)} ${fmtEth(total.immobilizedWei).padStart(12)}`);
  const need = total.totalSponsorWei;
  console.log(
    `\nsponsor : ${fmtEth(total.sponsorWei)} ETH de frais (gas mesurés en v10 + ${Math.round(o.margin * 100)} %) + ${fmtEth(total.immobilizedWei)} ETH envoyés aux comptes de test = ${fmtEth(need)} ETH requis ; solde ${fmtEth(balanceBefore)} ETH : ${balanceBefore >= need ? 'suffisant' : 'INSUFFISANT'}`,
  );
  console.log(`(au prix de référence ${o.refGwei} gwei : ${fmtEth(refTotal.sponsorWei)} ETH de frais sponsor + ${fmtEth(refTotal.accountWei)} payés par les comptes, ${fmtEth(refTotal.totalSponsorWei)} ETH requis sur le sponsor)`);
  if (!dep) console.log(`\n! ${depFile} introuvable : tous les cas échoueront (lance Deploy.s.sol puis DeployShrincs.s.sol)`);
  if (blocked.length) {
    console.log(`\n! Déploiements manquants dans ${relative(root, depFile)} (contrôle clé + code de chaque e2e) :`);
    for (const c of blocked) console.log(`  ${c.id.padEnd(w)}  ${c.missing.join(', ')}${o.skipMissing ? '  -> sauté (--skip-missing)' : ''}`);
    const missingKeys = blocked.flatMap((c) => c.missing.map((m) => m.split(' ')[0]));
    console.log(`  à lancer d'abord :\n    ${deployCommands(missingKeys).join('\n    ')}`);
    if (blocked.some((c) => c.missing.some((m) => m.endsWith('sans code)'))))
      console.log('  (adresse présente mais sans code : ajoute FORCE=1 devant DeployShrincs / DeployHss pour redéployer)');
    console.log(`  puis : npm run bench:all -- --only ${blocked.map((c) => c.id).join(',')}`);
  } else console.log(`\ndéploiements : les ${planned.length} cas ont toutes leurs adresses, avec du code (${relative(root, depFile)})`);
  if (o.dryRun) {
    console.log('\n--dry-run : aucune transaction envoyée.');
    return balanceBefore >= need && (!blocked.length || o.skipMissing) ? 0 : 2;
  }
  if (blocked.length && !o.skipMissing) {
    console.error(`\n${blocked.length} cas sans leurs déploiements : rien n'est lancé (déploie d'abord, ou --skip-missing pour lancer les autres)`);
    return 2;
  }
  if (!cases.length) {
    console.error('\naucun cas lançable après --skip-missing');
    return 2;
  }
  if (balanceBefore < need) {
    console.error(`\nsolde du sponsor insuffisant (${fmtEth(balanceBefore)} < ${fmtEth(need)} ETH) : rien n'est lancé (--schemes / --routes, --fund pour réduire)`);
    return 2;
  }
  if (!o.yes) {
    if (!process.stdin.isTTY) {
      console.error('\npas de terminal pour confirmer : relance avec --yes');
      return 2;
    }
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    const a = (await rl.question(`\nLancer ${cases.length} cas sur la chaîne ${chainId} ? [o/N] `)).trim().toLowerCase();
    rl.close();
    if (!['o', 'oui', 'y', 'yes'].includes(a)) {
      console.log('annulé.');
      return 2;
    }
  }

  // ---- exécution
  mkdirSync(outDir, { recursive: true });
  if (keysDir) mkdirSync(keysDir, { recursive: true });
  const t0 = Date.now();
  const startedAt = new Date().toISOString();
  const blockStart = BigInt(await rpc<Hex>(rpcUrl, 'eth_blockNumber'));
  const repo = repoInfo();
  writeFileSync(
    join(outDir, 'plan.json'),
    benchJson({
      chainId,
      clientVersion,
      sponsor,
      prices,
      margin: o.margin,
      cases: est.map(({ c, e }, i) => ({ id: c.id, npm: c.npm, scheme: c.scheme, env: Object.fromEntries(Object.entries(c.env).map(([k, v]) => [k, v.startsWith(root) ? relative(root, v) : v])), txs: e.txs, notes: [...e.notes, ...c.warnings], cost: costs[i] })),
    }),
  );
  if (dep) writeFileSync(join(outDir, 'deployments.json'), `${JSON.stringify(dep, null, 2)}\n`);

  const results: CaseResult[] = [];
  let k = 0;
  for (const c of cases) {
    k++;
    const logRel = `logs/${c.id}.log`;
    process.stdout.write(`\n[${k}/${cases.length}] ${c.id} (SCHEME=${c.scheme} npm run ${c.npm}) … `);
    const r = await runCase(c, o, join(outDir, logRel));
    const reports: ReportFigures[] = walk(c.env.GAS_REPORT_DIR)
      .filter((f) => /\/gas-[^/]*\.json$/.test(f))
      .sort()
      .map((f) => figuresFromGasReport(readJson(f) ?? {}, relative(outDir, f)));
    const gasSum = reports.reduce((a, x) => a + x.totals.gasUsed, 0n);
    console.log(`${r.status === 'ok' ? 'OK' : r.status.toUpperCase()} en ${(r.durationMs / 1000).toFixed(0)} s, ${reports.reduce((a, x) => a + x.totals.txCount, 0)} tx, ${fmtInt(gasSum)} gas${r.error ? `\n    ${excerpt(r.error, 240)}` : ''}`);
    const i = cases.indexOf(c);
    results.push({
      id: c.id,
      route: c.route,
      scheme: c.scheme,
      npm: c.npm,
      status: r.status,
      exitCode: r.exitCode,
      durationMs: r.durationMs,
      error: r.error,
      log: logRel,
      env: Object.fromEntries(Object.entries(c.env).map(([kk, v]) => [kk, v.startsWith(root) ? relative(root, v) : v])),
      estimate: { gasSponsor: costs[i].gasSponsor, gasAccount: costs[i].gasAccount, sponsorWei: costs[i].sponsorWei, immobilizedWei: costs[i].immobilizedWei },
      reports,
    });
  }

  // ---- synthèse
  const [blockEndHex, balAfterHex] = await Promise.all([rpc<Hex>(rpcUrl, 'eth_blockNumber').catch(() => undefined), rpc<Hex>(rpcUrl, 'eth_getBalance', [sponsor, 'latest']).catch(() => undefined)]);
  const summary = buildSummary(
    {
      startedAt,
      finishedAt: new Date().toISOString(),
      durationMs: Date.now() - t0,
      rpcUrl: rpcUrl.replace(/\/\/[^/@]*@/, '//<identifiants>@'),
      chainId: chainId.toString(),
      clientVersion,
      blockStart,
      blockEnd: blockEndHex ? BigInt(blockEndHex) : undefined,
      sponsor,
      sponsorBalanceBefore: balanceBefore,
      sponsorBalanceAfter: balAfterHex ? BigInt(balAfterHex) : undefined,
      repo,
      options: { ...o, fundWei: o.fundWei?.toString(), sendWei: o.sendWei?.toString() },
      prices,
      refGwei: o.refGwei,
      estimate: { sponsorWei: total.sponsorWei, immobilizedWei: total.immobilizedWei, totalSponsorWei: total.totalSponsorWei },
      sharedDeployments: sharedDeploymentsFrom(readBroadcasts(chainId), readJson(depFile)),
    },
    results,
  );
  writeFileSync(join(outDir, 'summary.json'), `${benchJson(summary)}\n`);
  writeFileSync(join(outDir, 'summary.md'), renderSummaryMd(summary));

  const m = summary.meta;
  console.log(`\n=== ${m.counts.ok}/${m.counts.total} cas OK en ${(m.durationMs / 60_000).toFixed(1)} min ; blocs ${blockStart} → ${m.blockEnd ?? '?'}`);
  console.log(`sponsor : ${fmtEth(m.sponsorBalanceBefore)} → ${fmtEth(m.sponsorBalanceAfter)} ETH (${fmtEth(m.spentWei)} ETH sortis, dont frais mesurés ${fmtEth(m.feesMeasuredWei, 9)} ETH)`);
  for (const c of results.filter((x) => x.status !== 'ok')) console.log(`  ✘ ${c.id} : ${excerpt(c.error, 200)}`);

  // ---- archive
  const secrets = knownSecrets();
  const { archive, redactions, excluded } = makeArchive(outDir, secrets);
  console.log(`\nsynthèse : ${relative(root, join(outDir, 'summary.md'))}`);
  console.log(`archive (${(statSync(archive).size / 1024).toFixed(0)} Ko, ${redactions} valeur(s) expurgée(s)${excluded.length ? `, ${excluded.length} fichier(s) de clés exclus` : ''}, vérifiée sans clé privée ni graine) :`);
  console.log(`\n  ${archive}\n\nÀ joindre dans le chat.`);
  return m.counts.failed ? 1 : 0;
}

main().then(
  (code) => process.exit(code),
  (e) => {
    console.error(`\nÉCHEC du bench : ${(e as Error).message}`);
    process.exit(2);
  },
);
