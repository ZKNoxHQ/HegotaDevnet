/**
 * Test post-déploiement : deux comptes PQ ML-DSA-65 sur le réseau de RPC_URL.
 *
 *   1. crée deux comptes PQAccount A et B (clés ML-DSA-65 noble, scheme 1) ;
 *   2. envoie 1 ETH de l'EOA de déploiement vers A et vers B ;
 *   3. envoie 0,5 ETH de A vers B, signé par la clé ML-DSA-65 de A ;
 *   4. affiche les soldes de A et B avant et après.
 *
 * Vérifieur ERC-7913 : ZKNOX_mldsa_wire4x d'ETHDILITHIUM main (DeployMldsaMain.s.sol) ; la route relayed envoie une clé
 * « wire » (WIRE4X), la route frame (vérifieur PROOF, inchangé) la clé étendue.
 *
 * Lancement, depuis la racine du repo, après `Deploy.s.sol` et `DeployMldsaMain.s.sol` :
 *   npx tsx scripts/e2e-mldsa.ts
 *
 * Variables (fichier `.env` à la racine, lu automatiquement, ou environnement) :
 *   RPC_URL       RPC du réseau (obligatoire)
 *   PRIVATE_KEY   clé de l'EOA de déploiement, qui finance A et B et sert de relayer (obligatoire)
 *   ADDRESS       adresse de cette EOA (facultatif : vérifiée contre PRIVATE_KEY si présente)
 *   ROUTE         frame | relayed | auto (défaut auto) : route du transfert A -> B
 *                   frame   : transaction de frames EIP-8141 envoyée par A (PROOF + VERIFY + SENDER) ;
 *                   relayed : l'EOA appelle A.executeRelayed(...) avec la signature ML-DSA-65 de A ;
 *                   auto    : frame, puis relayed si la RPC refuse la tx 8141 (sur devnet-1, toujours : vérifieur PROOF contrat).
 *   FUND_WEI      montant envoyé à chaque compte (défaut 1 ETH)
 *   SEND_WEI      montant A -> B (défaut 0,5 ETH)
 *   DEPLOYMENTS   fichier d'adresses (défaut contracts/deployments/<chainid>.json)
 *   KEYS_FILE     seeds ML-DSA de A et B (défaut e2e-out/mldsa-keys.json, créé au premier lancement ;
 *                 supprimer le fichier pour recréer deux nouveaux comptes)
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
import { privateKeyToAccount } from 'viem/accounts';
import { nobleSigner, toVerifierPk, toVerifierSig, pkHash } from '../sdk/src/index.ts';
import {
  attachProof,
  buildPqFrameTx,
  computeSigHash,
  computeTxHash,
  describeFrameReceipt,
  readRelayNonce,
  relayedExecutionDigest,
  rpc,
  sendRawFrameTx,
  sendRelayed,
  serialize,
  validationPrefixGas,
  waitForFrameReceipt,
  SCHEME_ID,
  SCHEME_SIZES,
  MAX_VERIFY_GAS,
  encodeExecuteRelayed,
} from '../frametx/src/index.ts';
import { GasReport, erc7913Input } from './lib/gas-report.ts';
import { mldsa65RelayPk, MLDSA65_DEPLOYMENT_KEYS, MLDSA_MAIN_SCRIPT } from './lib/mldsa65p-e2e.ts';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
if (existsSync(resolve(root, '.env'))) process.loadEnvFile(resolve(root, '.env'));
const env = process.env;

function need(k: string): string {
  const v = env[k];
  if (!v) throw new Error(`variable ${k} manquante (.env à la racine ou environnement)`);
  return v;
}
const eth = (wei: bigint) => `${formatEther(wei)} ETH`;
const step = (s: string) => console.log(`\n=== ${s}`);
let gas = undefined as unknown as GasReport; // assigned at the start of main()

async function main() {
  const rpcUrl = need('RPC_URL');
  const deployer = privateKeyToAccount(need('PRIVATE_KEY') as Hex);
  if (env.ADDRESS && env.ADDRESS.toLowerCase() !== deployer.address.toLowerCase())
    throw new Error(`ADDRESS ${env.ADDRESS} ne correspond pas à PRIVATE_KEY (${deployer.address})`);
  const route = (env.ROUTE ?? 'auto') as 'frame' | 'relayed' | 'auto';
  if (!['frame', 'relayed', 'auto'].includes(route)) throw new Error(`ROUTE inconnue : ${route}`);
  const fund = env.FUND_WEI ? BigInt(env.FUND_WEI) : parseEther('1');
  const amount = env.SEND_WEI ? BigInt(env.SEND_WEI) : parseEther('0.5');

  const chainId = BigInt(await rpc<Hex>(rpcUrl, 'eth_chainId'));
  const chain = defineChain({
    id: Number(chainId),
    name: `chain-${chainId}`,
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  const transport = http(rpcUrl, { timeout: 120_000 });
  const pub = createPublicClient({ chain, transport });
  const wallet = createWalletClient({ chain, transport, account: deployer });
  gas = await GasReport.open({ rpcUrl, root, e2e: 'mldsa', scheme: 'mldsa65', meterFrom: deployer.address });

  const depFile = env.DEPLOYMENTS ?? resolve(root, `contracts/deployments/${chainId}.json`);
  if (!existsSync(depFile)) throw new Error(`${depFile} introuvable : lance d'abord contracts/script/Deploy.s.sol`);
  const dep = JSON.parse(readFileSync(depFile, 'utf8')) as Record<string, string>;
  const frameOps = dep.frameOps as Address;
  const relayVerifier = dep[MLDSA65_DEPLOYMENT_KEYS.relayVerifier] as Address;
  const proofVerifier = dep.mldsa65Proof as Address;
  for (const [k, v] of Object.entries({ frameOps, mldsaWire4x: relayVerifier, mldsa65Proof: proofVerifier }))
    if (!v) throw new Error(`${k} absent de ${depFile} : lance contracts/script/${k === 'mldsaWire4x' ? MLDSA_MAIN_SCRIPT : 'Deploy'}.s.sol`);
  // Deploy.s.sol écrit le fichier dès la simulation : vérifier que le code existe vraiment on-chain.
  for (const [k, v] of Object.entries({ frameOps, mldsaWire4x: relayVerifier, mldsa65Proof: proofVerifier }))
    if (((await pub.getCode({ address: v })) ?? '0x') === '0x')
      throw new Error(`${k} (${v}) n'a pas de code sur la chaîne ${chainId} : le déploiement n'est pas allé au bout, relance le script forge avec --skip-simulation`);

  const artifact = resolve(root, 'contracts/out/PQAccount.sol/PQAccount.json');
  if (!existsSync(artifact)) throw new Error(`${artifact} introuvable : lance \`forge build\` dans contracts/`);
  const art = JSON.parse(readFileSync(artifact, 'utf8'));
  const abi = art.abi;
  const bytecode = art.bytecode.object as Hex;

  step(`Réseau chain id ${chainId}, EOA ${deployer.address}, solde ${eth(await pub.getBalance({ address: deployer.address }))}`);
  console.log(`déploiements : ${depFile}`);
  console.log(`vérifieur ERC-7913 ML-DSA-65 (clé wire) ${relayVerifier}, vérifieur PROOF ${proofVerifier}, PQFrameOps ${frameOps}`);

  // ---- clés ML-DSA-65 de A et B (seeds conservées pour pouvoir relancer)
  const keysFile = env.KEYS_FILE ?? resolve(root, 'e2e-out/mldsa-keys.json');
  type Keys = { chainId: string; A: { seed: Hex; account?: Address }; B: { seed: Hex; account?: Address } };
  let keys: Keys;
  if (existsSync(keysFile)) {
    keys = JSON.parse(readFileSync(keysFile, 'utf8'));
    if (keys.chainId !== chainId.toString()) throw new Error(`${keysFile} concerne la chaîne ${keys.chainId} : supprime-le`);
  } else {
    keys = { chainId: chainId.toString(), A: { seed: bytesToHex(randomBytes(32)) }, B: { seed: bytesToHex(randomBytes(32)) } };
  }
  const save = () => {
    mkdirSync(dirname(keysFile), { recursive: true });
    writeFileSync(keysFile, `${JSON.stringify(keys, null, 2)}\n`);
  };
  save();
  console.log(`seeds ML-DSA (devnet seulement, ne pas réutiliser) : ${keysFile}`);

  const material = async (seed: Hex) => {
    const signer = nobleSigner('mldsa65', hexToBytes(seed));
    const verifierPk = toVerifierPk('mldsa65', await signer.getPublicKey());
    return { signer, verifierPk: bytesToHex(verifierPk), pkHash: pkHash(verifierPk) as Hex };
  };
  const kA = await material(keys.A.seed);
  const kB = await material(keys.B.seed);
  const relayPkA = await mldsa65RelayPk(kA.signer);

  // ---- 1. création des comptes
  step('1. Création des comptes ML-DSA-65 A et B');
  for (const [name, k] of [['A', kA], ['B', kB]] as const) {
    const slot = keys[name];
    if (slot.account && ((await pub.getCode({ address: slot.account })) ?? '0x') !== '0x') {
      const rv = (await pub.readContract({ address: slot.account, abi, functionName: 'relayVerifier' }).catch(() => undefined)) as Address | undefined;
      if (rv?.toLowerCase() === relayVerifier.toLowerCase()) {
        console.log(`${name} existe déjà : ${slot.account} (pkHash ${k.pkHash})`);
        continue;
      }
      console.log(`${name} ${slot.account} utilise un autre vérifieur (${rv ?? '?'}) : nouveau compte`);
    }
    const hash = await wallet.deployContract({
      abi,
      bytecode,
      args: [frameOps, SCHEME_ID.mldsa65, k.pkHash, relayVerifier, proofVerifier],
    });
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success' || !r.contractAddress) throw new Error(`déploiement de ${name} échoué (${hash})`);
    slot.account = r.contractAddress;
    save();
    console.log(`${name} = ${slot.account} (pkHash ${k.pkHash}, tx ${hash}, gas ${r.gasUsed})`);
    await gas.classic(`déploiement PQAccount ${name}`, hash, { role: 'déploiement' });
  }
  const A = keys.A.account!;
  const B = keys.B.account!;

  const balances = async (label: string) => {
    const [a, b] = await Promise.all([pub.getBalance({ address: A }), pub.getBalance({ address: B })]);
    console.log(`${label}  A ${A} : ${eth(a)}   |   B ${B} : ${eth(b)}`);
    return { a, b };
  };

  // ---- 2. financement
  step(`2. Envoi de ${eth(fund)} de l'EOA vers A et vers B`);
  for (const [name, to] of [['A', A], ['B', B]] as const) {
    const hash = await wallet.sendTransaction({ to, value: fund });
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success') throw new Error(`financement de ${name} échoué (${hash})`);
    console.log(`${name} financé : tx ${hash}`);
    await gas.classic(`financement ${name}`, hash, { role: 'financement' });
  }
  const before = await balances('soldes après financement :');

  // ---- 3. A -> B
  step(`3. Envoi de ${eth(amount)} de A vers B (route ${route})`);
  const calls = [{ to: B, value: amount, data: '0x' as Hex }];
  let done = false;

  if (route !== 'relayed') {
    try {
      const nonce = BigInt(await rpc<Hex>(rpcUrl, 'eth_getTransactionCount', [A, 'pending']));
      const block = await pub.getBlock();
      let tx = buildPqFrameTx({
        chainId,
        sender: A,
        nonce,
        fees: { maxPriorityFeePerGas: 1_000_000_000n, baseFeePerGas: block.baseFeePerGas ?? 1_000_000_000n },
        proofVerifier,
        verifierPk: kA.verifierPk,
        sigLength: SCHEME_SIZES.mldsa65.verifierSig,
        calls,
      });
      const sigHash = computeSigHash(tx);
      const sig = toVerifierSig('mldsa65', await kA.signer.signHash(hexToBytes(sigHash)));
      tx = attachProof(tx, concat([kA.verifierPk, bytesToHex(sig)]));
      const prefix = validationPrefixGas(tx).execution;
      console.log(`frame tx 8141 : sigHash ${sigHash}, txHash ${computeTxHash(tx)}`);
      console.log(`préfixe de validation ${prefix} gas (plafond du mempool public : ${MAX_VERIFY_GAS})`);
      const got = await sendRawFrameTx(rpcUrl, serialize(tx));
      console.log(`acceptée par la RPC : ${got}, attente du reçu…`);
      const r = await waitForFrameReceipt(rpcUrl, got);
      console.log(describeFrameReceipt(r, ['PROOF', 'VERIFY', 'SENDER']));
      await gas.frame('8141 auto-vérifiée A → B', got, {
        role: '8141 PROOF PQ',
        tx,
        receipt: r,
        labels: ['PROOF ML-DSA-65', 'VERIFY verify() (A)', 'SENDER execute (A)'],
        verification: [{ label: 'signature ML-DSA-65 (frame PROOF)', verifier: proofVerifier, input: GasReport.proofInput(tx, 0), kind: 'PROOF' }],
      });
      done = true;
    } catch (e) {
      if (route === 'frame') throw e;
      console.log(`frame tx 8141 refusée ou en échec : ${(e as Error).message}`);
      console.log('repli sur la route relayed (executeRelayed par l\'EOA de déploiement)');
    }
  }

  if (!done) {
    const nonce = await readRelayNonce(pub as never, A);
    const latest = await pub.getBlock();
    const deadline = latest.timestamp + 3600n;
    const digest = relayedExecutionDigest({ chainId, account: A, calls, nonce, deadline });
    const verifierSig = bytesToHex(toVerifierSig('mldsa65', await kA.signer.signHash(hexToBytes(digest))));
    console.log(`executeRelayed : nonce ${nonce}, digest EIP-712 ${digest}, signature ${(verifierSig.length - 2) / 2} o`);
    const hash = await sendRelayed(wallet as never, { account: A, calls, nonce, deadline, verifierPk: relayPkA, verifierSig });
    const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success') throw new Error(`executeRelayed a échoué (${hash})`);
    console.log(`tx ${hash} : gas ${r.gasUsed} (payé par l'EOA)`);
    await gas.classic('relayed A → B (type 2)', hash, {
      role: 'relayed',
      call: { to: A, data: encodeExecuteRelayed(calls, nonce, deadline, relayPkA, verifierSig) },
      verification: [{ label: 'signature ML-DSA-65 de A', verifier: relayVerifier, input: erc7913Input(relayPkA, digest, verifierSig), kind: 'ERC-7913' }],
    });
  }

  // ---- 4. soldes
  step('4. Soldes');
  const after = await balances('soldes finaux :');
  console.log(`variation A ${eth(after.a - before.a)}, variation B ${eth(after.b - before.b)}`);
  if (after.b - before.b !== amount) throw new Error('B n\'a pas reçu exactement le montant attendu');
  gas.finish();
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
