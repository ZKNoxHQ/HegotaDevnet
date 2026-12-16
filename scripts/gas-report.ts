/**
 * Rapport de gas pour des transactions déjà incluses (déploiements forge, tx quelconques), avec le même calcul que
 * les e2e (scripts/lib/gas-report.ts) : intrinsèque, plancher, exécution, state gas (dépôt de code, comptes, slots),
 * refund, réconciliation avec le reçu.
 *
 *   npm run gas:report -- contracts/broadcast/Deploy.s.sol/<chainid>/run-latest.json
 *   npm run gas:report -- 0x<hash> [0x<hash> ...]
 *
 * Variables : RPC_URL (.env à la racine ou environnement), NAME (nom du rapport, défaut déduit de l'argument).
 * Écrit e2e-out/gas-<nom>-all-<horodatage>.json.
 */
import { existsSync, readFileSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Hex } from 'viem';
import { rpc } from '../frametx/src/index.ts';
import { GasReport } from './lib/gas-report.ts';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
if (existsSync(resolve(root, '.env'))) process.loadEnvFile(resolve(root, '.env'));
const rpcUrl = process.env.RPC_URL;
if (!rpcUrl) throw new Error('RPC_URL manquante');
const args = process.argv.slice(2);
if (!args.length) throw new Error('usage : npm run gas:report -- <broadcast run-*.json | 0xhash ...>');

const items: { label: string; hash: Hex }[] = [];
let name = process.env.NAME;
for (const a of args) {
  if (/^0x[0-9a-fA-F]{64}$/.test(a)) {
    items.push({ label: `tx ${a.slice(0, 10)}…`, hash: a as Hex });
    continue;
  }
  const j = JSON.parse(readFileSync(a, 'utf8')) as {
    transactions?: { hash?: Hex; contractName?: string; function?: string; transactionType?: string }[];
    receipts?: { transactionHash: Hex }[];
  };
  name ??= `deploy-${basename(dirname(dirname(a))).replace(/\.s\.sol$/, '')}`;
  const txs = j.transactions ?? [];
  const hashes = txs.length ? txs.map((t) => t.hash) : (j.receipts ?? []).map((r) => r.transactionHash);
  hashes.forEach((h, i) => {
    if (!h) return;
    const t = txs[i];
    items.push({ label: t ? `${t.transactionType === 'CREATE' ? 'déploiement ' : ''}${t.contractName ?? ''}${t.function ? ` ${t.function}` : ''}`.trim() || `tx ${i}` : `tx ${i}`, hash: h });
  });
}
name ??= 'tx';

const gas = await GasReport.open({ rpcUrl, root, e2e: name, scheme: 'all' });
for (const it of items) {
  const type = Number((await rpc<{ type?: Hex }>(rpcUrl, 'eth_getTransactionByHash', [it.hash]))?.type ?? 0);
  if (type === 6) await gas.frame(it.label, it.hash);
  else await gas.classic(it.label, it.hash, { role: 'déploiement' });
}
gas.finish();
