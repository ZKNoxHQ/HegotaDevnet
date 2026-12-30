/**
 * Rejets de la route « clé de gas », sur un vrai nœud (à lancer après `npm run e2e:8141`, qui crée le compte A de
 * e2e-out/8141-<scheme>-keys.json, avec PRIVATE_KEY comme clé de gas). Chaque tx est signée et envoyée par
 * eth_sendRawTransaction ; la simulation du préfixe de validation par le mempool doit la refuser (verifyGasKey revert) :
 *   - frame SENDER execute(calls) : un vol avec la seule clé de gas,
 *   - frame SENDER vers une autre cible, autre sélecteur, deux frames SENDER dont une mauvaise, frame DEFAULT,
 *   - max_fee au-dessus du plafond, autre clé secp256k1, aucune frame SENDER,
 *   - les formes de devnet-0 : sponsor séparé (le mempool la refuse par sa structure).
 * Dernier cas : forme correcte mais signature PQ invalide. Le préfixe passe, la tx est incluse, la frame SENDER échoue
 * (executeRelayed revert), A paie le gas, rien d'autre ne bouge : le risque résiduel documenté, borné par le plafond.
 * Le script échoue (code 1) si une forme interdite est acceptée.
 *   SCHEME=falcon1024 npm run e2e:8141:rejects      (RPC_URL, PRIVATE_KEY comme e2e:8141)
 */
import { existsSync, readFileSync } from 'node:fs';
import { encodeFunctionData, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  Mode,
  buildGasKeyFrameTx,
  buildSponsoredPqFrameTx,
  computeTxHash,
  describeFrameReceipt,
  encodeExecute,
  encodeSetGasKey,
  frameGas,
  pqAccountAbi,
  readGasKey,
  rpc,
  sendRawFrameTx,
  serialize,
  signGasKeyFrameTx,
  signSponsoredFrameTx,
  waitForFrameReceipt,
  type FrameTx,
} from '../frametx/src/index.ts';
import { GasReport } from './lib/gas-report.ts';
if (existsSync('.env')) process.loadEnvFile('.env');
const env = process.env;
const key = env.PRIVATE_KEY as Hex;
const owner = privateKeyToAccount(key);
// SCHEME choisit le compte A testé ; la fausse signature est toujours au format ML-DSA-65 (la forme de la tx est testée)
const scheme = env.SCHEME ?? 'mldsa65';
const keys = JSON.parse(readFileSync(env.KEYS_FILE ?? (scheme === 'hss' ? 'e2e-out/8141-hss-soft-keys.json' : `e2e-out/8141-${scheme}-keys.json`), 'utf8'));
const A = keys.A.account as Address;
const B = keys.B.account as Address;
const url = env.RPC_URL!;
const chainId = BigInt(await rpc<Hex>(url, 'eth_chainId'));
const gas = await GasReport.open({ rpcUrl: url, root: process.cwd(), e2e: '8141-rejects', scheme, meterFrom: owner.address });
const cap = (await readGasKey(url, A))?.maxFeePerTx;
if (cap === undefined) throw new Error(`${A} n'a pas de clé de gas : lance e2e:8141 (ROUTE=gaskey) d'abord`);
const balance = async () => BigInt(await rpc<Hex>(url, 'eth_getBalance', [A, 'latest']));
const nonce = BigInt(await rpc<Hex>(url, 'eth_getTransactionCount', [A, 'pending']));
const calls = [{ to: owner.address, value: 10n ** 17n, data: '0x' as Hex }];
const common = {
  chainId,
  sender: A,
  nonce,
  fees: { maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 10n ** 9n },
  calls,
  relayNonce: 1n,
  deadline: 2n ** 40n,
  verifierPk: `0x${'11'.repeat(38112)}` as Hex,
  verifierSig: `0x${'22'.repeat(3309)}` as Hex,
};
const other = generatePrivateKey();
const build = (gasKey: Address = owner.address) => buildGasKeyFrameTx({ ...common, gasKey });

type Case = [name: string, tx: () => Promise<FrameTx>];
const mutated = (mut: (t: FrameTx) => void) => async () => {
  const t = build();
  mut(t);
  return (await signGasKeyFrameTx(t, key)).tx;
};
const cases: Case[] = [
  ['SENDER execute(calls) (vol avec la clé de gas)', mutated((t) => { t.frames[2].data = encodeExecute(calls); })],
  ['SENDER vers une autre cible (B)', mutated((t) => { t.frames[2].target = B; })],
  ['SENDER setGasKey (la clé de gas se remplace)', mutated((t) => { t.frames[2].data = encodeSetGasKey(owner.address, 2n ** 95n); })],
  ['SENDER disableEcdsa', mutated((t) => { t.frames[2].data = encodeFunctionData({ abi: pqAccountAbi, functionName: 'disableEcdsa' }); })],
  ['deux SENDER dont un execute', mutated((t) => { t.frames.push({ ...t.frames[2], data: encodeExecute(calls) }); })],
  ['frame DEFAULT dans le corps', mutated((t) => { t.frames.push({ ...t.frames[2], mode: Mode.DEFAULT, target: B, data: '0x' }); })],
  ['aucune frame SENDER', mutated((t) => { t.frames.pop(); })],
  ['max_fee = plafond + 1 wei', mutated((t) => { t.fees.maxFee = cap + 1n; })],
  ['autre clé secp256k1', async () => (await signGasKeyFrameTx(build(privateKeyToAccount(other).address), other)).tx],
  ['sponsor séparé (forme de devnet-0)', async () => (await signSponsoredFrameTx(buildSponsoredPqFrameTx({ ...common, sponsor: owner.address }), key)).tx],
];
let bad = 0;
const before = await balance();
for (const [name, make] of cases) {
  const raw = serialize(await make());
  try {
    const h = await sendRawFrameTx(url, raw);
    bad++;
    console.log(`✘ ${name} : ACCEPTÉE ${h}`);
  } catch (e) {
    console.log(`✔ ${name} : refusée -> ${(e as Error).message.slice(0, 300)}`);
    gas.notes.push(`${name} : refusée par la RPC, aucun gas consommé`);
  }
}
{
  const { tx } = await signGasKeyFrameTx(build(), key);
  const h = await sendRawFrameTx(url, serialize(tx));
  if (h !== computeTxHash(tx)) { bad++; console.log(`✘ hash du nœud ${h} != ${computeTxHash(tx)}`); }
  const labels = ['PROOF secp256k1 (clé de gas)', 'VERIFY verifyGasKey (A)', 'SENDER executeRelayed (revert)'];
  const r = await waitForFrameReceipt(url, h);
  console.log(`signature PQ invalide, forme correcte : admise ; ${describeFrameReceipt(r, labels)}`);
  const last = r.frameReceipts?.[2];
  if (last && frameGas(last as never).status !== 0) { bad++; console.log('✘ la frame SENDER aurait dû échouer'); }
  const lost = before - (await balance());
  if (lost <= 0n || lost > cap) { bad++; console.log(`✘ A a perdu ${lost} wei, attendu entre 0 et le plafond ${cap}`); }
  else console.log(`✔ A n'a perdu que le gas de cette tx : ${lost} wei (plafond ${cap})`);
  await gas.frame('signature PQ invalide, forme correcte (SENDER revert)', h, { role: '8141 clé de gas rejouée', tx, receipt: r, labels });
}
gas.finish();
if (bad) { console.error(`ÉCHEC : ${bad} contrôle(s)`); process.exit(1); }
console.log('OK');
