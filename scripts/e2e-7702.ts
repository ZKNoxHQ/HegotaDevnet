/**
 * E2E complet EIP-7702 + EIP-7851 : une EOA devient un compte PQ, puis perd son ECDSA pour de bon.
 *
 *   1. génère une nouvelle EOA (secp256k1) et une clé PQ (noble, SCHEME), l'EOA de déploiement la finance ;
 *   2. tx type 4 envoyée par l'EOA : délégation 7702 vers PQAccount + initialize(scheme, pkHash, …) ;
 *   3. envoi relayed n°1 : l'EOA de déploiement soumet executeRelayed, signé par la clé PQ, vers un destinataire ;
 *   4. disableEcdsa() par l'EOA (dernière tx ECDSA) -> SETSELFDELEGATE, code attendu 0xef0101 || implémentation ;
 *   5. vérifie qu'une tx ECDSA de l'EOA est désormais refusée ;
 *   6. envoi relayed n°2 : marche toujours ;
 *   7. soldes de l'EOA et du destinataire.
 *
 * Lancement depuis la racine, après Deploy.s.sol (et DeployMldsaMain.s.sol pour mldsa65 et mldsa65p) :
 *   npm run e2e:7702                    # ML-DSA-65
 *   SCHEME=mldsa65p npm run e2e:7702    # ML-DSA-65p (clé compilée on-chain)
 *   SCHEME=falcon1024 npm run e2e:7702  # Falcon-1024
 *   SCHEME=hss npm run e2e:7702         # HSS (Keycard set) : HSS_SIGNER=soft | ledger | keycard (scripts/lib/hss-signer.ts)
 *
 * Variables (`.env` à la racine ou environnement) : RPC_URL, PRIVATE_KEY (EOA de déploiement : finance et relaie),
 * ADDRESS (facultatif, contrôle), SCHEME (mldsa65 | falcon1024 | hss, défaut mldsa65), FUND_WEI (défaut 0,2 ETH),
 * SEND_WEI (défaut 0,01 ETH par envoi), TO (destinataire, défaut : une adresse neuve), DEPLOYMENTS,
 * WAIT_BLOCKS (défaut 5 : blocs attendus pour vérifier la non-inclusion de la tx ECDSA si le mempool l'admet).
 * SCHEME=shrincs : SHRINCS (DeployShrincs.s.sol, implémentation V3 ; SIGNER=software|speculos|ledger, voir
 * scripts/lib/shrincs-e2e.ts). SCHEME=ethshrincs : ETHSHRINCS, SHRINCS avec Keccak-256 (DeployEthShrincs.s.sol,
 * implémentation V6 ; signer logiciel seulement, fork noble).
 * Chaque lancement crée une nouvelle EOA ; ses clés sont écrites dans e2e-out/7702-<scheme>-<adresse>.json
 * (devnet seulement : l'EOA n'est plus pilotable que par la clé PQ après l'étape 4).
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
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { nobleSigner, toVerifierPk, toVerifierSig, pkHash, type PQSigner, type Scheme } from '../sdk/src/index.ts';
import { hssSigner } from './lib/hss-signer.ts';
import { deviceKind, hybridDevice, closeDevice } from './lib/hybrid-device.ts';
import {
  delegateAndInitialize,
  disableEcdsa,
  readDelegation,
  readRelayNonce,
  relayedExecutionDigest,
  rpc,
  sendRelayed,
  SCHEME_ID,
  encodeExecuteRelayed,
} from '../frametx/src/index.ts';
import { GasReport, erc7913Input } from './lib/gas-report.ts';
import { shrincsDevice, shrincsSoftware, describeShrincsSig, isShrincsFamily, shrincsKeys, shrincsName, shrincsDeployScript } from './lib/shrincs-e2e.ts';
import { depositMldsa65pKey, mldsa65pFactoryOf, mldsa65RelayPk, mldsa65pLayoutOf, MLDSA65_DEPLOYMENT_KEYS, MLDSA65P_DEPLOYMENT_KEYS, MLDSA_MAIN_SCRIPT } from './lib/mldsa65p-e2e.ts';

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
  const deployer = privateKeyToAccount(need('PRIVATE_KEY') as Hex);
  if (env.ADDRESS && env.ADDRESS.toLowerCase() !== deployer.address.toLowerCase())
    throw new Error(`ADDRESS ${env.ADDRESS} ne correspond pas à PRIVATE_KEY (${deployer.address})`);
  const fund = env.FUND_WEI ? BigInt(env.FUND_WEI) : parseEther('0.2');
  const amount = env.SEND_WEI ? BigInt(env.SEND_WEI) : parseEther('0.01');

  const chainId = BigInt(await rpc<Hex>(rpcUrl, 'eth_chainId'));
  const chain = defineChain({
    id: Number(chainId),
    name: `chain-${chainId}`,
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  const transport = http(rpcUrl, { timeout: 120_000 });
  const pub = createPublicClient({ chain, transport });
  const relayer = createWalletClient({ chain, transport, account: deployer });
  gas = await GasReport.open({ rpcUrl, root, e2e: '7702', scheme, meterFrom: deployer.address });

  const depFile = env.DEPLOYMENTS ?? resolve(root, `contracts/deployments/${chainId}.json`);
  if (!existsSync(depFile)) throw new Error(`${depFile} introuvable : lance d'abord contracts/script/Deploy.s.sol`);
  const dep = JSON.parse(readFileSync(depFile, 'utf8')) as Record<string, string>;
  // SHRINCS : implémentation V3 (accepte le scheme 3), vérifieurs de DeployShrincs.s.sol ;
  // ETHSHRINCS (scheme 6) : implémentation V6 et vérifieurs de DeployEthShrincs.s.sol
  const shr = isShrincsFamily(scheme) ? scheme : undefined;
  // HSS (scheme 4) : implémentation V3 (accepte les schémas 1 à 4) et vérifieur ERC-7913 seul (pas de vérifieur PROOF)
  const isHss = scheme === 'hss';
  // ML-DSA-65p (scheme 5) : vérifieur ERC-7913 à clé compilée (ETHDILITHIUM main), pas de vérifieur PROOF
  const isP = scheme === 'mldsa65p';
  const ZERO = '0x0000000000000000000000000000000000000000';
  // Audit 2026-12-16 : l'implémentation V5 (ERC-1271 lié au compte, rotateKey, schémas 1 à 5) est préférée.
  // V6 (DeployEthShrincs.s.sol) = le même code, qui accepte aussi le schéma 6 ; V7 (DeployMldsaMain.s.sol) accepte en
  // plus les clés wire ML-DSA-65 : la plus récente présente est préférée
  const v7 = dep.pqAccountImplementationV7 as Address | undefined;
  if ((scheme === 'mldsa65' || isP) && !v7) throw new Error(`pqAccountImplementationV7 absent : lance contracts/script/${MLDSA_MAIN_SCRIPT}.s.sol`);
  const v6 = dep.pqAccountImplementationV6 as Address | undefined;
  if (shr === 'ethshrincs' && !v6 && !v7) throw new Error('pqAccountImplementationV6 absent : lance contracts/script/DeployEthShrincs.s.sol');
  // devnet-1 : PQGasGate (devant V7) quand il est déployé, pour que le compte puisse aussi avoir une clé de gas
  const gate = dep.pqGasGate as Address | undefined;
  const v5 = (gate ?? v7 ?? v6 ?? dep.pqAccountImplementationV5) as Address | undefined;
  if (!v5) console.warn('⚠ pqAccountImplementationV5 absent : implémentation SANS les correctifs d\'audit (lance contracts/script/DeployAccountV5.s.sol)');
  const implementation = v5 ?? (shr ? dep[shrincsKeys(shr).implementation] : isHss ? dep.pqAccountImplementationV3 : dep.pqAccountImplementation) as Address;
  const relayVerifier = (shr ? dep[shrincsKeys(shr).relayVerifier] : isHss ? dep.hss_7913 : isP ? dep[MLDSA65P_DEPLOYMENT_KEYS.relayVerifier] : scheme === 'mldsa65' ? dep[MLDSA65_DEPLOYMENT_KEYS.relayVerifier] : dep.falcon1024_7913) as Address;
  const proofVerifier = (shr ? dep[shrincsKeys(shr).proofVerifier] : isHss || isP ? ZERO : scheme === 'mldsa65' ? dep.mldsa65Proof : dep.falcon1024Proof) as Address;
  const implKey = gate ? 'pqGasGate' : v7 ? 'pqAccountImplementationV7' : v6 ? 'pqAccountImplementationV6' : v5 ? 'pqAccountImplementationV5' : isHss ? 'pqAccountImplementationV3' : 'pqAccountImplementation';
  const needed: Record<string, string> = isHss
    ? { [implKey]: implementation, hss_7913: relayVerifier }
    : isP
      ? { [implKey]: implementation, [MLDSA65P_DEPLOYMENT_KEYS.relayVerifier]: relayVerifier }
      : scheme === 'mldsa65'
      ? { [implKey]: implementation, [MLDSA65_DEPLOYMENT_KEYS.relayVerifier]: relayVerifier, proofVerifier }
      : { [implKey]: implementation, relayVerifier, proofVerifier };
  for (const [k, v] of Object.entries(needed)) {
    if (!v) throw new Error(`${k} absent de ${depFile}${isHss ? ' : lance contracts/script/DeployHss.s.sol' : isP || scheme === 'mldsa65' ? ` : lance contracts/script/${MLDSA_MAIN_SCRIPT}.s.sol` : shr ? ` : lance contracts/script/${shrincsDeployScript(shr)}.s.sol` : ''}`);
    if (((await pub.getCode({ address: v as Address })) ?? '0x') === '0x')
      throw new Error(`${k} (${v}) n'a pas de code sur la chaîne ${chainId} : relance Deploy.s.sol avec --skip-simulation`);
  }

  step(`Réseau chain id ${chainId}, schéma ${scheme}, relayer ${deployer.address} (${eth(await pub.getBalance({ address: deployer.address }))})`);
  console.log(`PQAccount ${implementation}, vérifieur ERC-7913 ${relayVerifier}, vérifieur PROOF ${proofVerifier}`);

  // ---- 1. nouvelle EOA + clé PQ
  step('1. Nouvelle EOA et clé PQ, financement');
  const eoaKey = generatePrivateKey();
  const eoaAccount = privateKeyToAccount(eoaKey);
  const eoa = createWalletClient({ chain, transport, account: eoaAccount });
  const pqSeed = bytesToHex(randomBytes(scheme === 'mldsa65' || isP ? 32 : 48)); // noble : 48 o pour Falcon, 32 o pour ML-DSA ; SHRINCS 48 o
  const device = shr ? await shrincsDevice(shr) : undefined; // SIGNER=speculos|ledger
  const shrincs = shr
    ? (device ?? (await shrincsSoftware(pqSeed, resolve(root, `e2e-out/7702-${scheme}-${eoaAccount.address}-state.json`), undefined, shr)))
    : undefined;
  if (shrincs && shr) console.log(`${shrincsName(shr)} : ${shrincs.label}`);
  let signer: PQSigner;
  if (isHss) {
    // HSS est à état : la graine et le compteur vivent ensemble (keystore) ou dans l'appareil, jamais dans ce fichier
    const h = await hssSigner(root, `7702-${eoaAccount.address}`);
    console.log(`signer HSS : ${h.where}`);
    signer = h.signer;
  } else if (!shrincs && deviceKind()) {
    // SIGNER=speculos | ledger : ML-DSA-65 / ML-DSA-65p / Falcon-1024 sur HybridSigner
    const d = await hybridDevice(scheme);
    console.log(`signer PQ : ${d.label}`);
    signer = d.signer;
  } else signer = shrincs ? shrincs.signer : nobleSigner(scheme, hexToBytes(pqSeed));
  let verifierPk: Hex; // envoyée dans la calldata : pour ML-DSA-65, la clé wire (le compte s'engage sur la clé étendue)
  let pkh: Hex;
  if (isP) {
    // la clé publique est compilée en contrats installés une fois ; le compte ne connaît que l'adresse de la racine
    const layout = mldsa65pLayoutOf(dep);
    step(`1a. Installation on-chain de la clé ML-DSA-65 compilée (DFQ65${layout})`);
    const k = await depositMldsa65pKey({ pub, wallet: relayer, registry: relayVerifier, factory: mldsa65pFactoryOf(dep), layout, signer, gas, name: 'EOA' });
    verifierPk = k.verifierPk;
    pkh = k.pkHash;
  } else {
    const verifierPkBytes = toVerifierPk(scheme, await signer.getPublicKey());
    verifierPk = scheme === 'mldsa65' ? await mldsa65RelayPk(signer) : bytesToHex(verifierPkBytes);
    pkh = pkHash(verifierPkBytes) as Hex;
  }
  const to = (env.TO as Address | undefined) ?? privateKeyToAccount(generatePrivateKey()).address;
  const out = resolve(root, `e2e-out/7702-${scheme}-${eoaAccount.address}.json`);
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify({ chainId: chainId.toString(), scheme, eoa: eoaAccount.address, eoaKey, pqSeed, pkHash: pkh, to }, null, 2)}\n`);
  console.log(`EOA ${eoaAccount.address}, pkHash ${pkh}, destinataire ${to}`);
  console.log(`clés (devnet seulement) : ${out}`);
  {
    const hash = await relayer.sendTransaction({ to: eoaAccount.address, value: fund });
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success') throw new Error(`financement échoué (${hash})`);
    ok(`EOA financée de ${eth(fund)} (tx ${hash})`);
    await gas.classic('financement EOA', hash, { role: 'financement' });
  }

  // ---- 2. délégation 7702 + initialize
  step('2. Délégation 7702 vers PQAccount + initialize (tx type 4 envoyée par l\'EOA)');
  {
    const hash = await delegateAndInitialize(eoa as never, { implementation, scheme, pkHash: pkh, relayVerifier, proofVerifier });
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success') throw new Error(`tx type 4 échouée (${hash})`);
    const d = await readDelegation(pub as never, eoaAccount.address);
    if (d.kind !== 'eip7702' || d.delegate?.toLowerCase() !== implementation.toLowerCase())
      throw new Error(`délégation inattendue : ${JSON.stringify(d)}`);
    const abi = [
      { type: 'function', name: 'scheme', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint8' }] },
      { type: 'function', name: 'pkHash', stateMutability: 'view', inputs: [], outputs: [{ type: 'bytes32' }] },
    ] as const;
    const [s, h] = await Promise.all([
      pub.readContract({ address: eoaAccount.address, abi, functionName: 'scheme' }),
      pub.readContract({ address: eoaAccount.address, abi, functionName: 'pkHash' }),
    ]);
    if (s !== SCHEME_ID[scheme] || h.toLowerCase() !== pkh.toLowerCase()) throw new Error(`initialize : scheme ${s}, pkHash ${h}`);
    ok(`tx ${hash}, gas ${r.gasUsed} ; code 0xef0100 || ${implementation} ; scheme ${s}, pkHash enregistré`);
    await gas.classic('type 4 : délégation 7702 + initialize', hash, { role: 'délégation 7702' });
  }

  const relayedSend = async (label: string) => {
    const calls = [{ to, value: amount, data: '0x' as Hex }];
    const nonce = await readRelayNonce(pub as never, eoaAccount.address);
    const deadline = (await pub.getBlock()).timestamp + 3600n;
    const digest = relayedExecutionDigest({ chainId, account: eoaAccount.address, calls, nonce, deadline });
    const verifierSig = bytesToHex(toVerifierSig(scheme, await signer.signHash(hexToBytes(digest))));
    const before = await pub.getBalance({ address: to });
    const hash = await sendRelayed(relayer as never, { account: eoaAccount.address, calls, nonce, deadline, verifierPk, verifierSig });
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success') throw new Error(`${label} : executeRelayed a échoué (${hash})`);
    const after = await pub.getBalance({ address: to });
    if (after - before !== amount) throw new Error(`${label} : le destinataire a reçu ${eth(after - before)}`);
    ok(`${label} : ${eth(amount)} envoyés, relay nonce ${nonce}, tx ${hash}, gas ${r.gasUsed} (payé par le relayer)`);
    await gas.classic(`relayed ${label} (type 2)`, hash, {
      role: 'relayed',
      call: { to: eoaAccount.address, data: encodeExecuteRelayed(calls, nonce, deadline, verifierPk, verifierSig) },
      verification: [{ label: `signature ${scheme}`, verifier: relayVerifier, input: erc7913Input(verifierPk, digest, verifierSig), kind: 'ERC-7913' }],
    });
  };

  // ---- 3. envoi relayed n°1
  step(`3. Envoi relayed n°1 signé ${scheme}`);
  await relayedSend('envoi n°1');

  // ---- 4. désactivation ECDSA (7851)
  step('4. disableEcdsa() : désactivation définitive de l\'ECDSA (EIP-7851)');
  {
    const hash = await disableEcdsa(eoa as never);
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success') throw new Error(`disableEcdsa a échoué (${hash})`);
    const code = ((await pub.getCode({ address: eoaAccount.address })) ?? '0x').toLowerCase();
    const expected = `0xef0101${implementation.slice(2).toLowerCase()}`;
    if (code !== expected) throw new Error(`code après disableEcdsa : ${code}, attendu ${expected}`);
    ok(`tx ${hash}, gas ${r.gasUsed} ; code = ${code}`);
    await gas.classic('disableEcdsa (7851)', hash, { role: '7851' });
  }

  // ---- 5. une tx ECDSA de l'EOA doit être refusée
  step('5. Une tx ECDSA de l\'EOA doit maintenant être refusée');
  {
    let accepted: Hex | undefined;
    try {
      const nonce = await pub.getTransactionCount({ address: eoaAccount.address, blockTag: 'pending' });
      const fees = await pub.estimateFeesPerGas();
      const raw = await eoa.signTransaction({
        account: eoaAccount,
        chain,
        to,
        value: 1n,
        gas: 100_000n,
        nonce,
        maxFeePerGas: fees.maxFeePerGas,
        maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
      });
      accepted = await pub.sendRawTransaction({ serializedTransaction: raw });
    } catch (e) {
      ok(`refusée par le nœud : ${((e as Error).message.split('\n')[0] ?? '').slice(0, 200)}`);
    }
    if (accepted) {
      // Certains txpools (nimbus-eth1, la RPC publique) admettent la tx : 7851 est alors appliqué à l'inclusion.
      // On vérifie qu'elle n'est jamais incluse et que le nonce de l'EOA ne bouge pas.
      const nonceBefore = await pub.getTransactionCount({ address: eoaAccount.address, blockTag: 'latest' });
      const start = await pub.getBlockNumber();
      const waitBlocks = BigInt(env.WAIT_BLOCKS ?? '5');
      console.log(`  acceptée par le mempool (${accepted}) : attente de ${waitBlocks} blocs pour vérifier qu'elle n'est pas incluse…`);
      const deadlineMs = Date.now() + 15 * 60_000;
      while ((await pub.getBlockNumber()) < start + waitBlocks) {
        if (Date.now() > deadlineMs) throw new Error('le réseau ne produit plus de blocs');
        await new Promise((r) => setTimeout(r, 4_000));
      }
      const r = await pub.getTransactionReceipt({ hash: accepted }).catch(() => undefined);
      if (r) throw new Error(`la tx ECDSA ${accepted} a été incluse au bloc ${r.blockNumber} (statut ${r.status}) : 7851 non appliqué`);
      const nonceAfter = await pub.getTransactionCount({ address: eoaAccount.address, blockTag: 'latest' });
      if (nonceAfter !== nonceBefore) throw new Error(`nonce de l'EOA passé de ${nonceBefore} à ${nonceAfter}`);
      ok(`jamais incluse après ${waitBlocks} blocs, nonce inchangé (${nonceAfter}) : 7851 appliqué à l'inclusion`);
    }
  }

  // ---- 6. envoi relayed n°2
  step('6. Envoi relayed n°2 après désactivation de l\'ECDSA');
  await relayedSend('envoi n°2');

  // ---- 7. soldes
  step('7. Soldes');
  const [b1, b2] = await Promise.all([pub.getBalance({ address: eoaAccount.address }), pub.getBalance({ address: to })]);
  console.log(`  EOA (compte PQ) ${eoaAccount.address} : ${eth(b1)}`);
  console.log(`  destinataire    ${to} : ${eth(b2)}`);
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
