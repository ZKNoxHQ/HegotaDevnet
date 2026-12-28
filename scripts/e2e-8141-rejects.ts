/**
 * Rejets de la route 8141 sponsorisée, sur un vrai nœud (à lancer après `npm run e2e:8141`, qui crée le compte A de
 * e2e-out/8141-mldsa65-keys.json). Chaque tx est signée par le sponsor et envoyée par eth_sendRawTransaction ; la
 * simulation du préfixe de validation par le mempool doit la refuser (verifySponsored revert) :
 *   - frame SENDER execute(calls) (ce que verifySponsored empêche : un vol sans signature PQ),
 *   - frame SENDER vers une autre cible, autre sélecteur, deux frames SENDER dont une mauvaise,
 *   - VERIFY du compte avec le scope EXECUTION|PAYMENT (self_verify) au lieu d'EXECUTION.
 * Dernier cas : forme correcte mais signature PQ invalide. Le préfixe passe, la tx est incluse, la frame SENDER
 * échoue (executeRelayed revert), le sponsor paie et le nonce protocolaire de A avance : le risque résiduel documenté.
 * Testé sur ethrex hegota-devnet-0 (--dev). Coûte un peu de gas au sponsor (dernier cas seulement).
 *   npx tsx scripts/e2e-8141-rejects.ts      (RPC_URL, PRIVATE_KEY = sponsor, comme e2e:8141)
 */
import { existsSync } from 'node:fs';
import { readFileSync } from 'node:fs';
import { encodeFunctionData, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { buildSponsoredPqFrameTx, encodeExecute, rpc, sendRawFrameTx, serialize, signSponsoredFrameTx, pqAccountAbi } from '../frametx/src/index.ts';
import { GasReport } from './lib/gas-report.ts';
if (existsSync('.env')) process.loadEnvFile('.env');
const env = process.env;
const key = env.PRIVATE_KEY as Hex;
const sponsor = privateKeyToAccount(key);
// SCHEME choisit le compte A testé (e2e-out/8141-<scheme>-keys.json, créé par e2e:8141) ; la fausse signature est
// toujours au format ML-DSA-65 (la forme de la tx, pas le schéma du compte, est testée)
const scheme = env.SCHEME ?? 'mldsa65';
const keys = JSON.parse(readFileSync(env.KEYS_FILE ?? (scheme === 'hss' ? 'e2e-out/8141-hss-soft-keys.json' : `e2e-out/8141-${scheme}-keys.json`), 'utf8'));
const A = keys.A.account as Address; const B = keys.B.account as Address;
const url = env.RPC_URL!;
const chainId = BigInt(await rpc<Hex>(url, 'eth_chainId'));
// mesure du gas : les tx refusées par le mempool ne consomment rien ; seule la dernière (forme correcte, signature
// PQ invalide) est incluse et payée par le sponsor
const gas = await GasReport.open({ rpcUrl: url, root: process.cwd(), e2e: '8141-rejects', scheme, meterFrom: sponsor.address });
const nonce = BigInt(await rpc<Hex>(url, 'eth_getTransactionCount', [A, 'pending']));
const calls = [{ to: sponsor.address, value: 10n ** 17n, data: '0x' as Hex }];
const fakePk = `0x${'11'.repeat(38112)}` as Hex; const fakeSig = `0x${'22'.repeat(3309)}` as Hex;
const base = () => buildSponsoredPqFrameTx({ chainId, sender: A, nonce, sponsor: sponsor.address, fees: { maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 10n ** 9n }, calls, relayNonce: 1n, deadline: 2n ** 40n, verifierPk: fakePk, verifierSig: fakeSig });
const cases: [string, (t: ReturnType<typeof base>) => void][] = [
  ['SENDER execute(calls) (vol sans signature)', (t) => { t.frames[3].data = encodeExecute(calls); }],
  ['SENDER vers une autre cible (B)', (t) => { t.frames[3].target = B; }],
  ['SENDER autre sélecteur (disableEcdsa)', (t) => { t.frames[3].data = encodeFunctionData({ abi: pqAccountAbi, functionName: 'disableEcdsa' }); }],
  ['deux SENDER dont un execute', (t) => { t.frames.push({ ...t.frames[3], data: encodeExecute(calls) }); }],
];
for (const [name, mut] of cases) {
  const t = base(); mut(t);
  const { tx } = await signSponsoredFrameTx(t, key);
  try { const h = await sendRawFrameTx(url, serialize(tx)); console.log(`${name}: ACCEPTÉE ?! ${h}`); }
  catch (e) { console.log(`${name}: refusée -> ${(e as Error).message}`); gas.notes.push(`${name} : refusée par la RPC, aucun gas consommé`); }
}
// scope: frame 1 flags 3 needs target = sender (ok), static constraints fine
{
  const t = base(); t.frames[1].flags = 3; t.frames.splice(2, 1); // self_verify shape, no pay frame
  const { tx } = await signSponsoredFrameTx(t, key);
  try { const h = await sendRawFrameTx(url, serialize(tx)); console.log(`scope EXECUTION|PAYMENT: ACCEPTÉE ?! ${h}`); }
  catch (e) { console.log(`scope EXECUTION|PAYMENT (self_verify): refusée -> ${(e as Error).message}`); gas.notes.push('scope EXECUTION|PAYMENT (self_verify) : refusée par la RPC, aucun gas consommé'); }
}
// a valid-shape tx with a bad PQ signature IS admitted (the prefix is fine); it lands, SENDER reverts, sponsor pays
{
  const { tx } = await signSponsoredFrameTx(base(), key);
  const h = await sendRawFrameTx(url, serialize(tx));
  const { waitForFrameReceipt, describeFrameReceipt } = await import('../frametx/src/index.ts');
  const r = await waitForFrameReceipt(url, h);
  console.log('signature PQ invalide, forme correcte : admise ; ' + describeFrameReceipt(r, ['PROOF', 'VERIFY', 'PAY', 'SENDER']));
  console.log('nonce protocolaire de A après :', BigInt(await rpc<Hex>(url, 'eth_getTransactionCount', [A, 'latest'])));
  await gas.frame('signature PQ invalide, forme correcte (SENDER revert)', h, {
    role: '8141 sponsorisée rejouée',
    tx,
    receipt: r,
    labels: ['PROOF secp256k1 (sponsor)', 'VERIFY only_verify (A)', 'VERIFY pay (sponsor)', 'SENDER executeRelayed (revert)'],
  });
}
gas.finish();
