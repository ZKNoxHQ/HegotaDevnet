/**
 * E2E 8141 : deux comptes PQ, A et B, et un envoi A -> B en transaction de frames (type 0x06), la signature PQ étant
 * vérifiée hors du préfixe de validation. Deux routes (ROUTE) :
 *
 * ROUTE=gaskey (défaut, la seule des deux que le mempool public de hegota-devnet-1 accepte) : A paie son gas, autorisé
 * par une clé secp256k1 qui ne peut que dépenser du gas (ici PRIVATE_KEY), plafonné par tx (GAS_KEY_CAP_WEI, 0,05 ETH).
 *
 *   frame 0  PROOF   0x81a1 (SECP256K1_VERIFIER)  clé = clé de gas paddée, msg = 0 (sig hash), preuve = v ‖ r ‖ s
 *   frame 1  VERIFY  flags 3                      cible = A    verifyGasKey() -> APPROVE(EXECUTION | PAYMENT), payer = A
 *   frame 2  SENDER                               cible = A    executeRelayed(calls, nonce, deadline, pk, sig)
 *
 * ROUTE=sponsored (devnet-0 ; sur devnet-1, valide dans un bloc mais refusée par les mempools publics) : deux comptes PQ (implémentation V2) et un envoi A -> B en transaction de frames
 * (type 0x06) payée par un sponsor secp256k1, la signature PQ étant vérifiée hors du préfixe de validation.
 *
 *   frame 0  PROOF   0x81a1 (SECP256K1_VERIFIER)  clé = sponsor paddé, msg = 0 (sig hash), preuve = v ‖ r ‖ s
 *   frame 1  VERIFY  flags 2 (only_verify)  cible = A          verifySponsored() -> APPROVE(EXECUTION)
 *   frame 2  VERIFY  flags 1 (pay)          cible = sponsor    code par défaut -> APPROVE(PAYMENT), payer = sponsor
 *   frame 3  SENDER                         cible = A          executeRelayed(calls, nonce, deadline, pk, sig)
 *
 * Étapes :
 * Étapes, dans les deux cas (déploiements : npm run deploy:all) :
 *   0. vérifie que le code existe aux adresses de déploiement (frameOpsV2, pqAccountImplementationV2, vérifieurs) ;
 *   1. crée deux comptes PQAccount V2, A et B (contrats initialisés au constructeur, module PQFrameOps V2) ;
 *   2. envoie 1 ETH du sponsor vers A et vers B ;
 *   3. envoie 0,5 ETH de A vers B en tx 0x06 sponsorisée (signée PQ par A, puis secp256k1 par le sponsor) ;
 *   4. affiche le reçu par frame, le payer et les soldes ; vérifie que B a reçu exactement 0,5 ETH, que le payer
 *      est le sponsor et que le solde de A n'a baissé que des 0,5 ETH (A ne paie pas de gas).
 *
 * Lancement depuis la racine, après Deploy.s.sol (ou DeploySponsored.s.sol sur une chaîne qui a déjà la V1) :
 * ML-DSA-65 et ML-DSA-65p : DeployMldsaMain.s.sol en plus (vérifieurs d'ETHDILITHIUM main, implémentation V7).
 *   npm run e2e:8141                      # ML-DSA-65
 *   SCHEME=mldsa65p npm run e2e:8141      # ML-DSA-65p (clé compilée on-chain)
 *   SCHEME=falcon1024 npm run e2e:8141    # Falcon-1024
 *   SCHEME=hss npm run e2e:8141           # HSS (Keycard set) : HSS_SIGNER=soft | ledger | keycard (scripts/lib/hss-signer.ts)
 *   SCHEME=shrincs npm run e2e:8141    # SHRINCS (DeployShrincs.s.sol ; SIGNER=software|speculos|ledger, voir scripts/lib/shrincs-e2e.ts)
 *   SCHEME=ethshrincs npm run e2e:8141 # ETHSHRINCS = SHRINCS avec Keccak-256 (DeployEthShrincs.s.sol ; signer logiciel, fork noble)
 *
 * Variables (`.env` à la racine ou environnement) : RPC_URL, PRIVATE_KEY (le sponsor = EOA de déploiement, sans
 * code : finance A et B, signe le sig hash, paie le gas), ADDRESS (facultatif, contrôle), SCHEME
 * (mldsa65 | falcon1024, défaut mldsa65), FUND_WEI (défaut 1 ETH), SEND_WEI (défaut 0,5 ETH), DEPLOYMENTS,
 * KEYS_FILE (défaut e2e-out/8141-<scheme>-keys.json : relancer réutilise A et B ; supprimer le fichier en crée
 * deux nouveaux), PRIORITY_FEE (défaut 1 gwei).
 * GAS_COMPARE (défaut 1 ; 0 = non) : étape 5, la même opération en route relayed (type 2 executeRelayed), pour mesurer
 * le surcoût de la route 8141. Mesure du gas de chaque tx : tableau final et e2e-out/gas-*.json (scripts/lib/gas-report.ts).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import {
  bytesToHex,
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
import { nobleSigner, toVerifierPk, toVerifierSig, pkHash, type PQSigner, type Scheme } from '../sdk/src/index.ts';
import { hssSigner } from './lib/hss-signer.ts';
import {
  buildSponsoredPqFrameTx,
  buildGasKeyFrameTx,
  publicMempoolRejection,
  DEFAULT_MAX_FEE_PER_TX,
  GAS_KEY_REJECT_REASON,
  computeTxHash,
  describeFrameReceipt,
  frameGas,
  receiptGasUsed,
  toBigOpt,
  describeSponsoredGas,
  readRelayNonce,
  relayedExecutionDigest,
  rpc,
  sendRawFrameTx,
  sendRelayed,
  encodeExecuteRelayed,
  serialize,
  signSponsoredFrameTx,
  validationPrefixGas,
  waitForFrameReceipt,
  hasFrameReceipts,
  MAX_VERIFY_GAS,
  SCHEME_ID,
  SPONSORED_REJECT_REASON,
} from '../frametx/src/index.ts';
import { shrincsDevice, shrincsSoftware, describeShrincsSig, isShrincsFamily, shrincsKeys, shrincsDeployScript } from './lib/shrincs-e2e.ts';
import { GasReport, erc7913Input } from './lib/gas-report.ts';
import { depositMldsa65pKey, mldsa65pFactoryOf, mldsa65RelayPk, mldsa65pLayoutOf, MLDSA65_DEPLOYMENT_KEYS, MLDSA65P_DEPLOYMENT_KEYS, MLDSA_MAIN_SCRIPT } from './lib/mldsa65p-e2e.ts';
import { accountMode, delegatedImplementation, delegatedImplementations, onboardDelegated, topUp } from './lib/delegated-8141.ts';
import { deviceKind, hybridDevice, closeDevice } from './lib/hybrid-device.ts';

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
  const scheme = (env.SCHEME ?? 'mldsa65') as Scheme;
  if (scheme !== 'mldsa65' && scheme !== 'mldsa65p' && scheme !== 'falcon1024' && scheme !== 'shrincs' && scheme !== 'ethshrincs' && scheme !== 'hss') throw new Error(`SCHEME inconnu : ${scheme}`);
  const rpcUrl = need('RPC_URL');
  const sponsorKey = need('PRIVATE_KEY') as Hex;
  const sponsor = privateKeyToAccount(sponsorKey);
  if (env.ADDRESS && env.ADDRESS.toLowerCase() !== sponsor.address.toLowerCase())
    throw new Error(`ADDRESS ${env.ADDRESS} ne correspond pas à PRIVATE_KEY (${sponsor.address})`);
  const fund = env.FUND_WEI ? BigInt(env.FUND_WEI) : parseEther('1');
  const amount = env.SEND_WEI ? BigInt(env.SEND_WEI) : parseEther('0.5');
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
  const wallet = createWalletClient({ chain, transport, account: sponsor });
  const clientVersion = await rpc<string>(rpcUrl, 'web3_clientVersion').catch(() => '?');
  gas = await GasReport.open({ rpcUrl, root, e2e: '8141', scheme, meterFrom: sponsor.address });

  // ---- 0. déploiements
  step(`0. Réseau chain id ${chainId} (${clientVersion}), sponsor ${sponsor.address}`);
  const depFile = env.DEPLOYMENTS ?? resolve(root, `contracts/deployments/${chainId}.json`);
  if (!existsSync(depFile)) throw new Error(`${depFile} introuvable : lance contracts/script/Deploy.s.sol (ou DeploySponsored.s.sol)`);
  const dep = JSON.parse(readFileSync(depFile, 'utf8')) as Record<string, string>;
  // HSS (scheme 4) : vérifieur ERC-7913 seul, pas de vérifieur PROOF (la route sponsorisée n'en a pas besoin)
  const route = env.ROUTE ?? 'gaskey';
  if (route !== 'gaskey' && route !== 'sponsored') throw new Error(`ROUTE inconnue : ${route} (gaskey | sponsored)`);
  const isGasKey = route === 'gaskey';
  if (isGasKey && accountMode() !== 'delegated') throw new Error('ROUTE=gaskey : ACCOUNT=delegated seulement (délégation vers PQGasGate)');
  if (isGasKey && !dep.pqGasGate) throw new Error(`pqGasGate absent de ${depFile} : lance npm run deploy:all (contracts/script/DeployGasGate.s.sol)`);
  const gasKey = isGasKey ? { key: sponsor.address, maxFeePerTx: env.GAS_KEY_CAP_WEI ? BigInt(env.GAS_KEY_CAP_WEI) : DEFAULT_MAX_FEE_PER_TX } : undefined;
  const isHss = scheme === 'hss';
  // ML-DSA-65p (scheme 5) : vérifieur ERC-7913 à clé compilée (ETHDILITHIUM main), pas de vérifieur PROOF
  const isP = scheme === 'mldsa65p';
  const relayKey = isP ? MLDSA65P_DEPLOYMENT_KEYS.relayVerifier : isHss ? 'hss_7913' : isShrincsFamily(scheme) ? shrincsKeys(scheme).relayVerifier : scheme === 'mldsa65' ? MLDSA65_DEPLOYMENT_KEYS.relayVerifier : 'falcon1024_7913';
  const proofKey = isShrincsFamily(scheme) ? shrincsKeys(scheme).proofVerifier : scheme === 'mldsa65' ? 'mldsa65Proof' : 'falcon1024Proof';
  const need8141: Record<string, string> = isP
    ? { frameOpsV2: dep.frameOpsV2, pqAccountImplementationV7: dep.pqAccountImplementationV7, [relayKey]: dep[relayKey] }
    : isHss
    ? { frameOpsV2: dep.frameOpsV2, [relayKey]: dep[relayKey] }
    : scheme === 'mldsa65'
    ? { frameOpsV2: dep.frameOpsV2, pqAccountImplementationV7: dep.pqAccountImplementationV7, [relayKey]: dep[relayKey], [proofKey]: dep[proofKey] }
    : { frameOpsV2: dep.frameOpsV2, pqAccountImplementationV2: dep.pqAccountImplementationV2, [relayKey]: dep[relayKey], [proofKey]: dep[proofKey] };
  for (const [k, v] of Object.entries(need8141)) {
    if (!v) throw new Error(`${k} absent de ${depFile} : lance contracts/script/${isShrincsFamily(scheme) ? shrincsDeployScript(scheme) : isHss ? 'DeployHss' : (isP || scheme === 'mldsa65') && k !== 'frameOpsV2' && k !== proofKey ? MLDSA_MAIN_SCRIPT : 'DeploySponsored'}.s.sol`);
    const code = (await pub.getCode({ address: v as Address })) ?? '0x';
    if (code === '0x') throw new Error(`${k} (${v}) n'a pas de code sur la chaîne ${chainId} : déploiement incomplet (relance avec --skip-simulation)`);
    ok(`${k} ${v} : ${(code.length - 2) / 2} octets de code`);
  }
  const frameOps = dep.frameOpsV2 as Address;
  const relayVerifier = dep[relayKey] as Address;
  const proofVerifier = (isHss || isP ? '0x0000000000000000000000000000000000000000' : dep[proofKey]) as Address;
  const sponsorCode = (await pub.getCode({ address: sponsor.address })) ?? '0x';
  if (!isGasKey && sponsorCode !== '0x') throw new Error(`le sponsor ${sponsor.address} a du code (${sponsorCode.slice(0, 10)}…) : il faut une EOA sans code (code par défaut 8141)`);
  ok(`${isGasKey ? 'clé de gas et financement' : 'sponsor sans code (code par défaut)'}, solde ${eth(await pub.getBalance({ address: sponsor.address }))}`);

  const artifact = resolve(root, 'contracts/out/PQAccount.sol/PQAccount.json');
  if (!existsSync(artifact)) throw new Error(`${artifact} introuvable : lance \`forge build\` dans contracts/`);
  const art = JSON.parse(readFileSync(artifact, 'utf8'));
  if (!art.abi.some((x: { name?: string }) => x.name === 'verifySponsored'))
    throw new Error(`${artifact} ne contient pas verifySponsored : relance \`forge build\``);
  if (isHss && !art.abi.some((x: { name?: string }) => x.name === 'SCHEME_HSS'))
    throw new Error(`${artifact} n'accepte pas le schéma 4 (HSS) : relance \`forge build\` avec le PQAccount à jour`);
  if (isP && !art.abi.some((x: { name?: string }) => x.name === 'SCHEME_MLDSA65P'))
    throw new Error(`${artifact} n'accepte pas le schéma 5 (ML-DSA-65p) : relance \`forge build\` avec le PQAccount à jour`);

  // ---- clés PQ de A et B
  const keysFile = env.KEYS_FILE ?? resolve(root, isHss ? `e2e-out/8141-hss-${env.HSS_SIGNER ?? 'soft'}-keys.json` : `e2e-out/8141-${scheme}-keys.json`);
  type Keys = { chainId: string; frameOps: Address; A: { seed: Hex; account?: Address; eoaKey?: Hex }; B: { seed: Hex; account?: Address; eoaKey?: Hex } };
  let keys: Keys | undefined;
  if (existsSync(keysFile)) {
    keys = JSON.parse(readFileSync(keysFile, 'utf8')) as Keys;
    if (keys.chainId !== chainId.toString() || keys.frameOps?.toLowerCase() !== frameOps.toLowerCase()) {
      console.log(`${keysFile} concerne une autre chaîne ou un autre PQFrameOps : nouveaux comptes`);
      keys = undefined;
    }
  }
  const seedLen = scheme === 'mldsa65' || isP ? 32 : 48; // noble : 48 o pour Falcon-1024, 32 o pour ML-DSA-65 ; SHRINCS : 48 o
  keys ??= { chainId: chainId.toString(), frameOps, A: { seed: bytesToHex(randomBytes(seedLen)) }, B: { seed: bytesToHex(randomBytes(seedLen)) } };
  const save = () => {
    mkdirSync(dirname(keysFile), { recursive: true });
    writeFileSync(keysFile, `${JSON.stringify(keys, null, 2)}\n`);
  };
  save();
  const device = isShrincsFamily(scheme) ? await shrincsDevice(scheme) : undefined; // SIGNER=speculos|ledger : A signe sur le Ledger
  if (device) console.log(`A signe avec ${device.label}`);
  const material = async (seed: Hex, name: 'A' | 'B') => {
    if (isShrincsFamily(scheme)) {
      if (name === 'A' && device) return device;
      return shrincsSoftware(seed, keysFile.replace(/\.json$/, `-${name}-state.json`), undefined, scheme);
    }
    let signer: PQSigner;
    if (isHss) {
      // HSS est à état : la clé vit dans un keystore (graine + compteur) ou dans l'appareil ; `seed` sert de nom
      const h = await hssSigner(root, `8141-${chainId}-${frameOps.toLowerCase()}-${keys!.A.seed.slice(2, 10)}-${name}`, name === 'B' ? 'soft' : undefined);
      console.log(`signer HSS de ${name} : ${h.where}`);
      signer = h.signer;
    } else if (name === 'A' && deviceKind()) {
      // SIGNER=speculos | ledger : A signe sur HybridSigner (clé dérivée de la phrase de l'appareil)
      const d = await hybridDevice(scheme);
      console.log(`A signe avec ${d.label}`);
      signer = d.signer;
    } else signer = nobleSigner(scheme, hexToBytes(seed));
    if (isP) {
      // clé compilée installée on-chain (une fois par clé : un compte déjà créé la retrouve sans rien payer)
      const k = await depositMldsa65pKey({ pub, wallet, registry: relayVerifier, factory: mldsa65pFactoryOf(dep), layout: mldsa65pLayoutOf(dep), signer, gas, name });
      return { signer, verifierPk: k.verifierPk, pkHash: k.pkHash };
    }
    const verifierPk = toVerifierPk(scheme, await signer.getPublicKey());
    // ML-DSA-65 : la calldata porte la clé wire, le compte s'engage toujours sur la clé étendue
    return { signer, verifierPk: scheme === 'mldsa65' ? await mldsa65RelayPk(signer) : bytesToHex(verifierPk), pkHash: pkHash(verifierPk) as Hex };
  };
  if (isP) step(`0b. Clés ML-DSA-65 de A et B compilées et installées on-chain (DFQ65${mldsa65pLayoutOf(dep)})`);
  const kA = await material(keys.A.seed, 'A');
  const kB = await material(keys.B.seed, 'B');
  if (device && keys.A.account) {
    // the account of A must be bound to the device's key
    const onChain = (await pub.readContract({ address: keys.A.account, abi: art.abi, functionName: 'pkHash' }).catch(() => undefined)) as Hex | undefined;
    if (onChain && onChain.toLowerCase() !== kA.pkHash.toLowerCase()) keys.A.account = undefined;
  }

  // ---- 1. comptes
  const mode = accountMode();
  if (mode === 'delegated') {
    // EOA neuve -> une tx 0x06 : set-delegate (0xef0101 -> PQAccount V5, ECDSA désactivé) + initialize
    const impl = delegatedImplementation(dep, scheme);
    step(`1. Comptes PQ délégués ${scheme} A et B : EOA neuves, financées, puis activées en une tx 0x06 (0xef0101 → ${impl})`);
    for (const [name, k] of [['A', kA], ['B', kB]] as const) {
      const slot = keys[name];
      // compte inconnu (premier lancement, autre clé PQ, compte déployé d'avant) : nouvelle EOA
      if (!slot.eoaKey || !slot.account || slot.account.toLowerCase() !== privateKeyToAddress(slot.eoaKey).toLowerCase()) {
        slot.eoaKey = generatePrivateKey();
        slot.account = privateKeyToAddress(slot.eoaKey);
      }
      save();
      const r = await onboardDelegated({
        rpcUrl, pub, wallet, chainId, name, eoaKey: slot.eoaKey, implementation: impl, accepted: isGasKey ? [] : delegatedImplementations(dep, scheme),
        onNewKey: (eoaKey, account) => { slot.eoaKey = eoaKey; slot.account = account; save(); },
        scheme, pkHash: k.pkHash, relayVerifier, proofVerifier, gasKey, fund, tip, gas,
      });
      slot.account = r.account;
      slot.eoaKey = r.eoaKey;
      save();
    }
  } else {
    step(`1. Comptes PQAccount V2 ${scheme} A et B (PQFrameOps V2 ${frameOps})`);
    for (const [name, k] of [['A', kA], ['B', kB]] as const) {
      const slot = keys[name];
      if (slot.account && ((await pub.getCode({ address: slot.account })) ?? '0x') !== '0x') {
        const rv = (await pub.readContract({ address: slot.account, abi: art.abi, functionName: 'relayVerifier' }).catch(() => undefined)) as Address | undefined;
        if (rv?.toLowerCase() === relayVerifier.toLowerCase()) {
          console.log(`${name} existe déjà : ${slot.account}`);
          continue;
        }
        console.log(`${name} ${slot.account} utilise un autre vérifieur (${rv ?? '?'}) : nouveau compte`);
      }
      const hash = await wallet.deployContract({
        abi: art.abi,
        bytecode: art.bytecode.object as Hex,
        args: [frameOps, SCHEME_ID[scheme], k.pkHash, relayVerifier, proofVerifier],
      });
      const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
      if (r.status !== 'success' || !r.contractAddress) throw new Error(`déploiement de ${name} échoué (${hash})`);
      slot.account = r.contractAddress;
      save();
      console.log(`${name} = ${slot.account} (pkHash ${k.pkHash}, tx ${hash}, gas ${r.gasUsed})`);
      await gas.classic(`déploiement PQAccount ${name}`, hash, { role: 'déploiement' });
    }
  }
  const A = keys.A.account!;
  const B = keys.B.account!;
  const balances = async (label: string) => {
    const [a, b, s] = await Promise.all([A, B, sponsor.address].map((address) => pub.getBalance({ address })));
    console.log(`${label}\n  A ${A} : ${eth(a)}\n  B ${B} : ${eth(b)}\n  sponsor ${sponsor.address} : ${eth(s)}`);
    return { a, b, s };
  };

  // ---- 2. financement
  step(mode === 'delegated' ? '2. Financement : fait avant l\'activation (étape 1), complété si le compte est réutilisé et trop peu doté' : `2. Envoi de ${eth(fund)} du sponsor vers A et vers B`);
  for (const [name, to] of mode === 'delegated' ? [] : ([['A', A], ['B', B]] as const)) {
    const hash = await wallet.sendTransaction({ to, value: fund });
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success') throw new Error(`financement de ${name} échoué (${hash})`);
    console.log(`${name} financé : tx ${hash}`);
    await gas.classic(`financement ${name}`, hash, { role: 'financement' });
  }
  // un compte réutilisé peut ne plus avoir de quoi envoyer (executeRelayed échouerait, gas payé par le sponsor)
  await topUp({ pub, wallet, name: 'A', account: A, required: isGasKey ? amount + gasKey!.maxFeePerTx : amount, fund, gas });
  const before = await balances('soldes après financement :');

  // ---- 3. A -> B, tx 0x06 sponsorisée
  step(`3. Envoi de ${eth(amount)} de A vers B en tx 0x06 ${isGasKey ? '(payer = A, clé de gas)' : 'sponsorisée (payer = sponsor)'}`);
  const calls = [{ to: B, value: amount, data: '0x' as Hex }];
  const relayNonce = await readRelayNonce(pub as never, A);
  const latest = await pub.getBlock();
  const deadline = latest.timestamp + 3600n;
  const digest = relayedExecutionDigest({ chainId, account: A, calls, nonce: relayNonce, deadline });
  const verifierSig = bytesToHex(toVerifierSig(scheme, await kA.signer.signHash(hexToBytes(digest))));
  console.log(`signature PQ (${scheme}) du digest EIP-712 ${digest} : ${(verifierSig.length - 2) / 2} o, nonce de relais ${relayNonce}${isShrincsFamily(scheme) ? ` (${describeShrincsSig(verifierSig)})` : ''}`);
  const nonce = BigInt(await rpc<Hex>(rpcUrl, 'eth_getTransactionCount', [A, 'pending']));
  const labels = isGasKey
    ? ['PROOF secp256k1 (clé de gas)', 'VERIFY verifyGasKey (A)', 'SENDER executeRelayed (A)']
    : ['PROOF secp256k1 (sponsor)', 'VERIFY only_verify (A)', 'VERIFY pay (sponsor)', 'SENDER executeRelayed (A)'];
  const common = {
    chainId,
    sender: A,
    nonce,
    fees: { maxPriorityFeePerGas: tip, baseFeePerGas: latest.baseFeePerGas ?? 1_000_000_000n },
    calls,
    relayNonce,
    deadline,
    verifierPk: kA.verifierPk,
    verifierSig,
  };
  const unsigned = isGasKey
    ? buildGasKeyFrameTx({ ...common, gasKey: gasKey!.key, maxFeePerTx: gasKey!.maxFeePerTx })
    : buildSponsoredPqFrameTx({ ...common, sponsor: sponsor.address });
  const notPublic = publicMempoolRejection(unsigned);
  if (notPublic) console.log(`ATTENTION : le mempool public de devnet-1 refuse cette forme (${notPublic})`);
  const { tx, sigHash } = await signSponsoredFrameTx(unsigned, sponsorKey);
  const raw = serialize(tx);
  const prefix = validationPrefixGas(tx);
  console.log(`nonce protocolaire de A ${nonce}, sigHash ${sigHash}, txHash ${computeTxHash(tx)}, ${(raw.length - 2) / 2} o`);
  console.log(describeSponsoredGas(tx));
  console.log(`limites : ${tx.frames.map((f, i) => `frame ${i} [${f.gasLimit}, ${f.stateGasLimit}]`).join(', ')}`);
  console.log(`max_fee ${eth(tx.fees.maxFee)} (réservé sur ${isGasKey ? 'A' : 'le sponsor'})`);
  if (prefix.execution > MAX_VERIFY_GAS) throw new Error('préfixe de validation au-dessus de MAX_VERIFY_GAS');
  let got: Hex;
  try {
    got = await sendRawFrameTx(rpcUrl, raw);
  } catch (e) {
    const m = String((e as Error).message);
    const reason = /0x8921677d/.test(m) ? ` (raisons : ${JSON.stringify(GAS_KEY_REJECT_REASON)})` : /SponsoredRejected|0xa1ae547f/.test(m) ? ` (raisons : ${JSON.stringify(SPONSORED_REJECT_REASON)})` : '';
    throw new Error(`la RPC refuse la tx 0x06 : ${m}${reason}`);
  }
  if (got.toLowerCase() !== computeTxHash(tx).toLowerCase()) console.log(`ATTENTION : hash du nœud ${got} != computeTxHash`);
  console.log(`acceptée par la RPC : ${got}, attente du reçu…`);
  const r = await waitForFrameReceipt(rpcUrl, got, { timeoutMs: 300_000 });
  const role = isGasKey ? '8141 clé de gas' : '8141 sponsorisée';
  const frameLabel = `${role} A → B`;
  await gas.frame(frameLabel, got, {
    role,
    tx,
    receipt: r,
    labels,
    verification: [{ label: `signature ${scheme} de A`, verifier: relayVerifier, input: erc7913Input(kA.verifierPk, digest, verifierSig), kind: 'ERC-7913' }],
  });

  // ---- 4. reçu, payer, soldes
  step('4. Reçu par frame, payer, soldes');
  console.log(describeFrameReceipt(r, labels));
  const frameStatus = (r.frameReceipts ?? []).map((f) => frameGas(f as never).status ?? -1);
  const after = await balances('soldes finaux :');
  console.log(`variation A ${eth(after.a - before.a)}, B ${eth(after.b - before.b)}, sponsor ${eth(after.s - before.s)}`);
  const gasUsed = receiptGasUsed(r);
  const price = toBigOpt(r.effectiveGasPrice);
  if (gasUsed !== undefined && price !== undefined) console.log(`frais : ${gasUsed} gas × ${price} wei = ${eth(gasUsed * price)}`);
  const complete = hasFrameReceipts(r);
  if (!complete) console.log('ATTENTION : la RPC ne renvoie pas les reçus par frame de cette tx ; contrôle par les soldes et le nonce');
  if (complete && (r.frameReceipts ?? []).length !== tx.frames.length) throw new Error(`reçu avec ${(r.frameReceipts ?? []).length} frames, ${tx.frames.length} attendues`);
  if (frameStatus.some((s) => s !== 1)) throw new Error(`frames en échec : statuts ${frameStatus.join(', ')}`);
  if (complete) ok(`les ${tx.frames.length} frames ont réussi`);
  if (complete || r.payer) {
    const payer = isGasKey ? A : sponsor.address;
    if (!r.payer || r.payer.toLowerCase() !== payer.toLowerCase()) throw new Error(`payer ${r.payer} != ${payer}`);
    ok(`payer = ${isGasKey ? 'A' : 'sponsor'} ${r.payer}`);
  } else if (!isGasKey) {
    if (gasUsed === undefined || price === undefined || before.s - after.s !== gasUsed * price)
      throw new Error(`reçu sans payer, et le sponsor a perdu ${eth(before.s - after.s)} au lieu des frais exacts`);
    ok(`payer absent du reçu, mais le sponsor a perdu exactement les frais (${eth(gasUsed * price)})`);
  }
  if (after.b - before.b !== amount) throw new Error(`B n'a pas reçu exactement ${eth(amount)}`);
  ok(`B a reçu exactement ${eth(amount)}`);
  if (isGasKey) {
    const fee = before.a - after.a - amount;
    if (fee <= 0n || fee > gasKey!.maxFeePerTx) throw new Error(`frais payés par A : ${eth(fee)}, attendus entre 0 et ${eth(gasKey!.maxFeePerTx)}`);
    if (gasUsed !== undefined && price !== undefined && fee !== gasUsed * price) throw new Error(`frais payés par A ${eth(fee)} != ${eth(gasUsed * price)}`);
    ok(`A a payé son gas : ${eth(fee)} (plafond de la clé de gas ${eth(gasKey!.maxFeePerTx)})`);
    if (before.s !== after.s) throw new Error(`l'EOA de la clé de gas a perdu ${eth(before.s - after.s)}, attendu 0`);
    ok('la clé de gas ne détient et ne paie rien');
  } else if (before.a - after.a !== amount) throw new Error(`A a perdu ${eth(before.a - after.a)}, attendu ${eth(amount)} (A ne doit pas payer de gas)`);
  else ok(`A n'a perdu que ${eth(amount)} : le gas a été payé par le sponsor`);
  const n2 = await readRelayNonce(pub as never, A);
  if (n2 !== relayNonce + 1n) throw new Error(`nonce de relais ${n2}, attendu ${relayNonce + 1n}`);
  ok(`nonce de relais de A : ${relayNonce} -> ${n2}`);

  // ---- 5. même opération en route relayed (type 2 executeRelayed), pour mesurer le surcoût 8141
  if (env.GAS_COMPARE !== '0') {
    step(`5. Comparaison : ${eth(amount)} de B vers A en route relayed (type 2 executeRelayed, le sponsor relaie)`);
    // B -> A : même vérifieur, même forme d'appel, et le nonce de relais de B est dans le même état que celui de A
    // avant l'étape 3 (B n'a jamais servi de compte émetteur), donc même state gas.
    const callsB = [{ to: A, value: amount, data: '0x' as Hex }];
    const nB = await readRelayNonce(pub as never, B);
    const dl = (await pub.getBlock()).timestamp + 3600n;
    const digestB = relayedExecutionDigest({ chainId, account: B, calls: callsB, nonce: nB, deadline: dl });
    const sigB = bytesToHex(toVerifierSig(scheme, await kB.signer.signHash(hexToBytes(digestB))));
    const hash = await sendRelayed(wallet as never, { account: B, calls: callsB, nonce: nB, deadline: dl, verifierPk: kB.verifierPk, verifierSig: sigB });
    const rr = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (rr.status !== 'success') throw new Error(`relayed B -> A échoué (${hash})`);
    ok(`relayed B → A : tx ${hash}, gas ${rr.gasUsed} (nonce de relais de B ${nB}${nB === relayNonce ? ', comme A à l’étape 3' : `, A était à ${relayNonce}`})`);
    await gas.classic('relayed B → A (type 2)', hash, {
      role: 'relayed',
      call: { to: B, data: encodeExecuteRelayed(callsB, nB, dl, kB.verifierPk, sigB) },
      verification: [{ label: `signature ${scheme} de B`, verifier: relayVerifier, input: erc7913Input(kB.verifierPk, digestB, sigB), kind: 'ERC-7913' }],
    });
    gas.compare(
      `surcoût de la route ${role}`,
      frameLabel,
      'relayed B → A (type 2)',
      nB === relayNonce ? 'nonces de relais dans le même état (même state gas attendu)' : `nonces de relais différents (A ${relayNonce}, B ${nB}) : comparer aussi la ligne state`,
    );
  }
  gas.finish();
  await device?.close();
  await closeDevice();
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
