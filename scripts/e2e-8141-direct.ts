/**
 * hegota-devnet-1 : les mempools publics refusent cette forme (vérifieur PROOF contrat). À lancer sur un nœud privé ; sinon e2e:8141.
 *
 * E2E « 8141 directe » SHRINCS : une transaction de frames (type 0x06) signée SHRINCS, vérifiée DANS le préfixe de
 * validation par un vérifieur contrat de frame PROOF, et payée par le compte PQ lui-même. Pas de sponsor, pas de
 * relayer, pas d'ECDSA :
 *
 *   frame 0  PROOF   cible = ZKNOX_shrincs_proof   clé = keccak256(pk), msg = 0 (sig hash), preuve = pk(48) ‖ sig SHRINCS
 *   frame 1  VERIFY  flags 3                       cible = A   verify() -> HASCLAIM(proofVerifier, pkHash, sigHash) + APPROVE(3)
 *   frame 2  SENDER                                cible = A   execute(calls)
 *
 * Pourquoi c'est possible avec SHRINCS et pas avec ML-DSA-65 / Falcon-1024 : une signature SHRINCS avec état se vérifie
 * en ~67 000 gas (feuille de profondeur 1, +360 par niveau), tous les hachages passant par le précompilé SHA-256, permis en
 * contexte pur. PROOF (70 000 + 400 p déclarés) + VERIFY (14 000 ; 8 299 mesurés) reste sous MAX_VERIFY_GAS = 100 000
 * jusqu'à p = 40 : toutes les signatures avec état de l'arbre par défaut (déséquilibré, profondeur 32, 33 signatures).
 * Une fois l'arbre épuisé (signatures sans état, ~410 000 gas), le script s'arrête avant l'envoi : utiliser
 * `SCHEME=shrincs npm run e2e:8141` (route sponsorisée) ou e2e:7702.
 *
 * Étapes : 0. déploiements (DeployShrincs.s.sol : shrincs_7913, shrincsProof ; frameOpsV2) ; 1. compte PQAccount A
 * (scheme 3, initialisé au constructeur) et destinataire B (EOA neuve) ; 2. 1 ETH de l'EOA de déploiement vers A ;
 * 3. 0,1 ETH de A vers B en tx 0x06 signée SHRINCS, A paie le gas ; 4. reçu par frame, payer = A, soldes.
 *
 *   npm run e2e:8141:direct                       # signer logiciel (graine + compteur dans e2e-out/)
 *   SIGNER=speculos npm run e2e:8141:direct       # app Ledger ZKNOX SHRINCS sous Speculos
 *   SCHEME=ethshrincs npm run e2e:8141:direct     # ETHSHRINCS (SHRINCS avec Keccak-256, DeployEthShrincs.s.sol), signer logiciel
 *   SIGNER=ledger npm run e2e:8141:direct         # vrai Ledger (npm i -w sdk @ledgerhq/hw-transport-node-hid)
 *
 * Variables : RPC_URL, PRIVATE_KEY (finance A), ADDRESS (facultatif), FUND_WEI (1 ETH), SEND_WEI (0,1 ETH),
 * DEPLOYMENTS, KEYS_FILE (défaut e2e-out/8141-direct-shrincs-keys.json : relancer réutilise A et son compteur),
 * PRIORITY_FEE (1 gwei), SIGNER, SHRINCS_SLOT, SHRINCS_DEPTH (voir scripts/lib/shrincs-e2e.ts).
 * GAS_COMPARE (défaut 1 ; 0 = non) : étape 5, la même opération en route relayed (type 2 executeRelayed), pour mesurer
 * le surcoût de la route 8141. Mesure du gas de chaque tx : tableau final et e2e-out/gas-*.json (scripts/lib/gas-report.ts).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import {
  bytesToHex,
  concat,
  createPublicClient,
  createWalletClient,
  defineChain,
  formatEther,
  hexToBytes,
  http,
  parseEther,
  type Address,
  type Hex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount, privateKeyToAddress } from 'viem/accounts';
import { shrincsSfSigBytes, shrincsLeafSelect, SHRINCS } from '../sdk/src/index.ts';
import {
  attachProof,
  buildPqFrameTx,
  computeSigHash,
  computeTxHash,
  describeFrameReceipt,
  frameGas,
  receiptGasUsed,
  rpc,
  sendRawFrameTx,
  serialize,
  toBigOpt,
  validationPrefixGas,
  waitForFrameReceipt,
  hasFrameReceipts,
  MAX_VERIFY_GAS,
  SCHEME_ID,
  encodeExecuteRelayed,
  readRelayNonce,
  relayedExecutionDigest,
  sendRelayed,
} from '../frametx/src/index.ts';
import { GasReport, erc7913Input } from './lib/gas-report.ts';
import { shrincsDevice, shrincsSoftware, fileShrincsState, describeShrincsSig, isShrincsFamily, shrincsKeys, shrincsName, shrincsDeployScript, type ShrincsMaterial } from './lib/shrincs-e2e.ts';
import { accountMode, delegatedImplementation, delegatedImplementations, onboardDelegated, topUp } from './lib/delegated-8141.ts';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
if (existsSync(resolve(root, '.env'))) process.loadEnvFile(resolve(root, '.env'));
const env = process.env;
const need = (k: string) => {
  const v = env[k];
  if (!v) throw new Error(`variable ${k} manquante (.env à la racine ou environnement)`);
  return v;
};
const eth = (wei: bigint) => `${formatEther(wei)} ETH`;
const step = (s: string) => console.log(`\n=== ${s}`);
const ok = (s: string) => console.log(`  ✔ ${s}`);
let gas = undefined as unknown as GasReport; // assigned at the start of main()

async function main() {
  const scheme = env.SCHEME ?? 'shrincs';
  if (!isShrincsFamily(scheme)) throw new Error('e2e:8141:direct : SHRINCS ou ETHSHRINCS seulement (SCHEME=shrincs | ethshrincs)');
  const NAME = shrincsName(scheme);
  const KEYS = shrincsKeys(scheme);
  const rpcUrl = need('RPC_URL');
  const funder = privateKeyToAccount(need('PRIVATE_KEY') as Hex);
  if (env.ADDRESS && env.ADDRESS.toLowerCase() !== funder.address.toLowerCase())
    throw new Error(`ADDRESS ${env.ADDRESS} ne correspond pas à PRIVATE_KEY (${funder.address})`);
  const fund = env.FUND_WEI ? BigInt(env.FUND_WEI) : parseEther('1');
  const amount = env.SEND_WEI ? BigInt(env.SEND_WEI) : parseEther('0.1');
  const tip = env.PRIORITY_FEE ? BigInt(env.PRIORITY_FEE) : 1_000_000_000n;

  const chainId = BigInt(await rpc<Hex>(rpcUrl, 'eth_chainId'));
  const chain = defineChain({
    id: Number(chainId),
    name: `chain-${chainId}`,
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  const transport = http(rpcUrl, { timeout: 120_000 });
  const pub = createPublicClient({ chain, transport });
  const wallet = createWalletClient({ chain, transport, account: funder });
  const clientVersion = await rpc<string>(rpcUrl, 'web3_clientVersion').catch(() => '?');
  gas = await GasReport.open({ rpcUrl, root, e2e: '8141-direct', scheme, meterFrom: funder.address });

  // ---- 0. déploiements
  step(`0. Réseau chain id ${chainId} (${clientVersion}), EOA de financement ${funder.address}`);
  const depFile = env.DEPLOYMENTS ?? resolve(root, `contracts/deployments/${chainId}.json`);
  if (!existsSync(depFile)) throw new Error(`${depFile} introuvable : lance Deploy.s.sol, DeploySponsored.s.sol puis ${shrincsDeployScript(scheme)}.s.sol`);
  const dep = JSON.parse(readFileSync(depFile, 'utf8')) as Record<string, string>;
  const needed: Record<string, string> = { frameOpsV2: dep.frameOpsV2, [KEYS.relayVerifier]: dep[KEYS.relayVerifier], [KEYS.proofVerifier]: dep[KEYS.proofVerifier] };
  for (const [k, v] of Object.entries(needed)) {
    if (!v) throw new Error(`${k} absent de ${depFile} : lance contracts/script/${shrincsDeployScript(scheme)}.s.sol`);
    const code = (await pub.getCode({ address: v as Address })) ?? '0x';
    if (code === '0x') throw new Error(`${k} (${v}) n'a pas de code sur la chaîne ${chainId}`);
    ok(`${k} ${v} : ${(code.length - 2) / 2} octets de code`);
  }
  const frameOps = needed.frameOpsV2 as Address;
  const relayVerifier = needed[KEYS.relayVerifier] as Address;
  const proofVerifier = needed[KEYS.proofVerifier] as Address;
  const artifact = resolve(root, 'contracts/out/PQAccount.sol/PQAccount.json');
  if (!existsSync(artifact)) throw new Error(`${artifact} introuvable : lance \`forge build\` dans contracts/`);
  const art = JSON.parse(readFileSync(artifact, 'utf8'));
  if (!art.abi.some((x: { name?: string }) => x.name === (scheme === 'ethshrincs' ? 'SCHEME_ETHSHRINCS' : 'SCHEME_SHRINCS')))
    throw new Error(`${artifact} ne connaît pas le scheme ${SCHEME_ID[scheme]} : relance \`forge build\``);

  // ---- clé SHRINCS de A
  const keysFile = env.KEYS_FILE ?? resolve(root, `e2e-out/8141-direct-${scheme}-keys.json`);
  const stateFile = keysFile.replace(/\.json$/, '-state.json');
  type Keys = { chainId: string; frameOps: Address; seed: Hex; depth: number; account?: Address; pkHash?: Hex; eoaKey?: Hex };
  let keys: Keys | undefined = existsSync(keysFile) ? (JSON.parse(readFileSync(keysFile, 'utf8')) as Keys) : undefined;
  if (keys && (keys.chainId !== chainId.toString() || keys.frameOps.toLowerCase() !== frameOps.toLowerCase())) {
    console.log(`${keysFile} concerne une autre chaîne ou un autre PQFrameOps : nouveau compte (la graine est gardée)`);
    keys = { ...keys, chainId: chainId.toString(), frameOps, account: undefined };
  }
  keys ??= { chainId: chainId.toString(), frameOps, seed: bytesToHex(randomBytes(48)), depth: Number(env.SHRINCS_DEPTH ?? 32) };
  const save = () => {
    mkdirSync(dirname(keysFile), { recursive: true });
    writeFileSync(keysFile, `${JSON.stringify(keys, null, 2)}\n`);
  };
  save();
  const device = await shrincsDevice(scheme);
  const k: ShrincsMaterial = device ?? (await shrincsSoftware(keys.seed, stateFile, keys.depth, scheme));
  console.log(`clé ${NAME} : ${k.label}, pkHash ${k.pkHash}`);
  if (keys.pkHash && keys.pkHash.toLowerCase() !== k.pkHash.toLowerCase()) keys.account = undefined; // autre clé : autre compte (et nouvelle EOA)
  keys.pkHash = k.pkHash;

  // ---- 1. compte A
  const mode = accountMode();
  if (mode === 'delegated') {
    const impl = delegatedImplementation(dep, scheme);
    step(`1. Compte PQ délégué A (scheme ${SCHEME_ID[scheme]} ${NAME}) : EOA neuve, financée, activée en une tx 0x06 (0xef0101 → ${impl}), destinataire B`);
    if (!keys.eoaKey || !keys.account || keys.account.toLowerCase() !== privateKeyToAddress(keys.eoaKey).toLowerCase()) {
      keys.eoaKey = generatePrivateKey();
      keys.account = privateKeyToAddress(keys.eoaKey);
    }
    save();
    const r = await onboardDelegated({
      rpcUrl, pub, wallet, chainId, name: 'A', eoaKey: keys.eoaKey, implementation: impl, accepted: delegatedImplementations(dep, scheme),
      onNewKey: (eoaKey, account) => { keys.eoaKey = eoaKey; keys.account = account; save(); },
      scheme, pkHash: k.pkHash, relayVerifier, proofVerifier, fund, tip, gas,
    });
    keys.account = r.account;
    keys.eoaKey = r.eoaKey;
    save();
  } else {
    step(`1. Compte PQAccount A (scheme ${SCHEME_ID[scheme]} ${NAME}), destinataire B`);
    if (keys.account && ((await pub.getCode({ address: keys.account })) ?? '0x') !== '0x') {
      console.log(`A existe déjà : ${keys.account}`);
    } else {
      const hash = await wallet.deployContract({
        abi: art.abi,
        bytecode: art.bytecode.object as Hex,
        args: [frameOps, SCHEME_ID[scheme], k.pkHash, relayVerifier, proofVerifier],
      });
      const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
      if (r.status !== 'success' || !r.contractAddress) throw new Error(`déploiement de A échoué (${hash})`);
      keys.account = r.contractAddress;
      console.log(`A = ${keys.account} (tx ${hash}, gas ${r.gasUsed})`);
      await gas.classic('déploiement PQAccount A', hash, { role: 'déploiement' });
    }
  }
  save();
  const A = keys.account!;
  const B = (env.TO as Address | undefined) ?? privateKeyToAccount(generatePrivateKey()).address;
  console.log(`B = ${B}`);

  // ---- 2. financement
  step(`2. Financement de A`);
  // A paie le montant et le gas, puis une seconde fois le montant pour la comparaison (étape 5)
  const forSends = 2n * amount + parseEther('0.005');
  const required = forSends > fund / 2n ? forSends : fund / 2n;
  if (!(await topUp({ pub, wallet, name: 'A', account: A, required, fund, gas }))) ok(`A a déjà ${eth(await pub.getBalance({ address: A }))}`);
  const a0 = await pub.getBalance({ address: A });
  const b0 = await pub.getBalance({ address: B });

  // ---- 3. tx 0x06 signée SHRINCS
  step(`3. Envoi de ${eth(amount)} de A vers B en tx 0x06 auto-vérifiée ${NAME} (A paie le gas)`);
  // La longueur de la preuve entre dans le sig hash : il faut connaître la feuille avant de construire la tx.
  let nextCtr: number | undefined;
  let structure = { shape: 0 as 0 | 1, depth: keys.depth };
  if (device) {
    const info = await (device.signer as any).info();
    structure = { shape: info.shape, depth: info.depth };
    nextCtr = info.exhausted ? undefined : info.nextCounter;
  } else {
    nextCtr = await fileShrincsState(stateFile).load();
  }
  const pos = nextCtr === undefined ? undefined : shrincsLeafSelect(structure, nextCtr);
  const sigLength = pos ? shrincsSfSigBytes(255 - pos.height) : SHRINCS.SL_SIG_BYTES;
  console.log(
    pos
      ? `prochaine signature : avec état n° ${nextCtr! + 1}/${structure.shape === 0 ? structure.depth + 1 : 2 ** structure.depth}, feuille de profondeur ${255 - pos.height}, ${sigLength} o`
      : `prochaine signature : sans état (${sigLength} o)`,
  );
  const calls = [{ to: B, value: amount, data: '0x' as Hex }];
  const nonce = BigInt(await rpc<Hex>(rpcUrl, 'eth_getTransactionCount', [A, 'pending']));
  const block = await pub.getBlock();
  let tx = buildPqFrameTx({
    chainId,
    sender: A,
    nonce,
    fees: { maxPriorityFeePerGas: tip, baseFeePerGas: block.baseFeePerGas ?? 1_000_000_000n },
    proofVerifier,
    verifierPk: k.verifierPk,
    sigLength,
    calls,
    scheme,
  });
  const prefix = validationPrefixGas(tx).execution;
  console.log(`limites : ${tx.frames.map((f, i) => `frame ${i} [${f.gasLimit}, ${f.stateGasLimit}]`).join(', ')}`);
  console.log(`préfixe de validation déclaré : ${prefix} gas (MAX_VERIFY_GAS du mempool public : ${MAX_VERIFY_GAS})`);
  if (prefix > MAX_VERIFY_GAS && env.FORCE !== '1') {
    throw new Error(
      `préfixe ${prefix} > ${MAX_VERIFY_GAS} : le mempool public refusera la tx (feuille trop profonde ou signature sans état). ` +
        `Utilise SCHEME=${scheme} npm run e2e:8141 (route sponsorisée), ou FORCE=1 pour un nœud local sans plafond. Aucune signature consommée.`,
    );
  }
  const sigHash = computeSigHash(tx);
  const sig = bytesToHex(await k.signer.signHash(hexToBytes(sigHash)));
  if ((sig.length - 2) / 2 !== sigLength)
    throw new Error(`la signature fait ${(sig.length - 2) / 2} o, ${sigLength} attendus (compteur modifié entre-temps ?) : relance`);
  tx = attachProof(tx, concat([k.verifierPk, sig]));
  console.log(`signature ${NAME} ${describeShrincsSig(sig)} du sigHash ${sigHash}`);
  const raw = serialize(tx);
  console.log(`nonce protocolaire de A ${nonce}, txHash ${computeTxHash(tx)}, ${(raw.length - 2) / 2} o, max_fee ${eth(tx.fees.maxFee)} (réservé sur A)`);
  let got: Hex;
  try {
    got = await sendRawFrameTx(rpcUrl, raw);
  } catch (e) {
    throw new Error(`la RPC refuse la tx 0x06 : ${(e as Error).message} (la signature avec état est consommée ; relancer en utilise une nouvelle)`);
  }
  console.log(`acceptée par la RPC : ${got}, attente du reçu…`);
  const r = await waitForFrameReceipt(rpcUrl, got, { timeoutMs: 300_000 });
  const frameLabel = '8141 directe A → B';
  await gas.frame(frameLabel, got, {
    role: '8141 directe',
    tx,
    receipt: r,
    labels: [`PROOF ${NAME} (ZKNOX_${scheme}_proof)`, 'VERIFY verify() (A)', 'SENDER execute (A)'],
    verification: [{ label: `signature ${NAME} (frame PROOF)`, verifier: proofVerifier, input: GasReport.proofInput(tx, 0), kind: 'PROOF' }],
  });

  // ---- 4. reçu, soldes
  step('4. Reçu par frame, payer, soldes');
  console.log(describeFrameReceipt(r, [`PROOF ${NAME} (ZKNOX_${scheme}_proof)`, 'VERIFY verify() (A)', 'SENDER execute (A)']));
  const frameStatus = (r.frameReceipts ?? []).map((f) => frameGas(f as never).status ?? -1);
  const a1 = await pub.getBalance({ address: A });
  const b1 = await pub.getBalance({ address: B });
  const gasUsed = receiptGasUsed(r);
  const price = toBigOpt(r.effectiveGasPrice);
  if (gasUsed !== undefined && price !== undefined) console.log(`frais : ${gasUsed} gas × ${price} wei = ${eth(gasUsed * price)} (payés par A)`);
  console.log(`A ${A} : ${eth(a0)} -> ${eth(a1)} ; B ${B} : ${eth(b0)} -> ${eth(b1)}`);
  const complete = hasFrameReceipts(r);
  if (!complete) console.log('ATTENTION : la RPC ne renvoie pas les reçus par frame de cette tx ; contrôle par les soldes');
  if (complete && (r.frameReceipts ?? []).length !== 3) throw new Error(`reçu avec ${(r.frameReceipts ?? []).length} frames, 3 attendues`);
  if (frameStatus.some((s) => s !== 1)) throw new Error(`frames en échec : statuts ${frameStatus.join(', ')}`);
  if (complete) ok('les 3 frames ont réussi');
  if (r.payer && r.payer.toLowerCase() !== A.toLowerCase()) throw new Error(`payer ${r.payer} != A ${A}`);
  ok(`payer = A ${r.payer ?? '(champ absent du reçu)'}`);
  if (b1 - b0 !== amount) throw new Error(`B a reçu ${eth(b1 - b0)}, attendu ${eth(amount)}`);
  ok(`B a reçu exactement ${eth(amount)}`);
  if (!complete && (gasUsed === undefined || price === undefined || a0 - a1 !== amount + gasUsed * price))
    throw new Error(`reçu sans payer, et A a perdu ${eth(a0 - a1)} au lieu du montant plus les frais exacts`);
  if (a0 - a1 <= amount) throw new Error('A n\'a pas payé de gas ?');
  ok(`A a payé ${eth(a0 - a1 - amount)} de gas lui-même : aucune clé ECDSA dans la transaction`);

  // ---- 5. même opération en route relayed (type 2 executeRelayed, l'EOA de financement relaie) : surcoût 8141
  if (env.GAS_COMPARE !== '0') {
    // vers une autre adresse neuve, pour que la création du compte destinataire (state gas) soit la même ; consomme
    // une signature SHRINCS de plus (sans état si l'arbre est épuisé : signature plus longue, le noter)
    const B2 = privateKeyToAccount(generatePrivateKey()).address;
    step(`5. Comparaison : ${eth(amount)} de A vers ${B2} (adresse neuve) en route relayed (type 2 executeRelayed)`);
    const calls2 = [{ to: B2, value: amount, data: '0x' as Hex }];
    const n2 = await readRelayNonce(pub as never, A);
    const dl = (await pub.getBlock()).timestamp + 3600n;
    const digest2 = relayedExecutionDigest({ chainId, account: A, calls: calls2, nonce: n2, deadline: dl });
    const sig2 = bytesToHex(await k.signer.signHash(hexToBytes(digest2)));
    console.log(`signature ${NAME} ${describeShrincsSig(sig2)}, nonce de relais ${n2}`);
    const hash = await sendRelayed(wallet as never, { account: A, calls: calls2, nonce: n2, deadline: dl, verifierPk: k.verifierPk, verifierSig: sig2 });
    const rr = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (rr.status !== 'success') throw new Error(`relayed A -> B2 échoué (${hash})`);
    ok(`relayed : tx ${hash}, gas ${rr.gasUsed}`);
    await gas.classic('relayed A → B2 (type 2)', hash, {
      role: 'relayed',
      call: { to: A, data: encodeExecuteRelayed(calls2, n2, dl, k.verifierPk, sig2) },
      verification: [{ label: `signature ${NAME} (ERC-7913)`, verifier: relayVerifier, input: erc7913Input(k.verifierPk, digest2, sig2), kind: 'ERC-7913' }],
    });
    gas.compare(
      'surcoût de la route 8141 directe',
      frameLabel,
      'relayed A → B2 (type 2)',
      `même compte, même schéma, destinataire neuf dans les deux cas ; la route relayed écrit en plus le nonce de relais (${n2} -> ${n2 + 1n}${n2 === 0n ? ', nouveau slot' : ''}) et paie un relayer, la 8141 directe incrémente le nonce protocolaire (dans l'intrinsèque) ; signatures de longueurs ${(sig.length - 2) / 2} / ${(sig2.length - 2) / 2} o`,
    );
  }
  gas.finish();
  await device?.close();
  console.log('\nOK');
}

main().catch((e) => {
  if (gas && gas.entries.length) {
    console.error('\n(mesure de gas partielle, jusqu’à l’échec)');
    gas.finish();
  }
  console.error(`\nÉCHEC : ${(e as Error).message}`);
  process.exit(1);
});
