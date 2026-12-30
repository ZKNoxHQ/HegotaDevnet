/**
 * Delegated 8141 accounts in the e2e scripts (ACCOUNT=delegated, the default): instead of deploying a PQAccount per
 * user (≈ 12.2 M gas, 7.1 KB of code at 1,530 gas per byte), a fresh EOA is funded, then onboarded by ONE frame
 * transaction signed once with its secp256k1 key (frametx/src/onboard.ts):
 *   PROOF secp256k1 · VERIFY default code (approve) · SENDER set-delegate -> 0xef0101 || PQAccount V5 · SENDER initialize
 *   · SENDER setGasKey(gas key, cap) when the delegate is PQGasGate (devnet-1, contracts/script/DeployGasGate.s.sol)
 * Its code is then the EIP-7851 ECDSA-disabled delegation: the secp256k1 key can no longer send anything, and every
 * frame targeting the account runs PQAccount (verify, verifySponsored, execute, executeRelayed).
 * ACCOUNT=deployed keeps the former PQAccount deployment.
 */
import { formatEther, parseAbi, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAddress } from 'viem/accounts';
import {
  buildOnboardFrameTx,
  signOnboardFrameTx,
  ecdsaDisabledDelegation,
  serialize,
  sendRawFrameTx,
  waitForFrameReceipt,
  hasFrameReceipts,
  describeFrameReceipt,
  frameGas,
  rpc,
  readGasKey,
  type GasKey,
  type Scheme,
} from '../../frametx/src/index.ts';
import type { GasReport } from './gas-report.ts';

const viewAbi = parseAbi(['function pkHash() view returns (bytes32)', 'function relayVerifier() view returns (address)']);

export type AccountMode = 'delegated' | 'deployed';

export function accountMode(): AccountMode {
  const m = process.env.ACCOUNT ?? 'delegated';
  if (m !== 'delegated' && m !== 'deployed') throw new Error(`ACCOUNT inconnu : ${m} (delegated | deployed)`);
  return m;
}

/**
 * Delegated accounts need the fixed implementation: V7 (DeployMldsaMain.s.sol, schemes 1 to 6, wire keys) when
 * present, else V6 (DeployEthShrincs.s.sol, schemes 1 to 6), else V5 (DeployAccountV5.s.sol, schemes 1 to 5).
 * ML-DSA-65 with a wire key requires V7, ETHSHRINCS (scheme 6) V6 or V7. PQGasGate, when deployed, comes first: it
 * forwards to V7 and is what the public mempool of devnet-1 needs.
 */
export function delegatedImplementation(dep: Record<string, string>, scheme?: string): Address {
  if (dep.pqGasGate) return dep.pqGasGate as Address;
  const v7 = dep.pqAccountImplementationV7 as Address | undefined;
  if (v7) return v7;
  if (scheme === 'mldsa65') throw new Error('pqAccountImplementationV7 absent : lance contracts/script/DeployMldsaMain.s.sol');
  const v6 = dep.pqAccountImplementationV6 as Address | undefined;
  if (scheme === 'ethshrincs' && !v6) throw new Error('pqAccountImplementationV6 absent : lance contracts/script/DeployEthShrincs.s.sol');
  const impl = v6 ?? (dep.pqAccountImplementationV5 as Address | undefined);
  if (!impl) throw new Error('pqAccountImplementationV5/V6 absent : lance contracts/script/DeployAccountV5.s.sol (ou ACCOUNT=deployed)');
  return impl;
}

/**
 * Implementations an existing delegated account may already point to and still be reused: a 0xef0101 delegation is
 * frozen (EIP-7851, the ECDSA key can no longer re-delegate), so an account onboarded on V5 stays on V5 after V6 or V7
 * is deployed. V5 to V7 have the same interface for schemes 2 to 5; ETHSHRINCS (6) needs V6, a wire key (1) V7.
 */
export function delegatedImplementations(dep: Record<string, string>, scheme?: string): Address[] {
  const v6 = dep.pqAccountImplementationV6 as Address | undefined;
  const v5 = dep.pqAccountImplementationV5 as Address | undefined;
  const v7 = dep.pqAccountImplementationV7 as Address | undefined;
  return (scheme === 'mldsa65' ? [v7] : scheme === 'ethshrincs' ? [v7, v6] : [v7, v6, v5]).filter((a): a is Address => !!a);
}

export const onboardLabels = ['PROOF secp256k1 (EOA)', 'VERIFY code par défaut (EOA)', 'SENDER set-delegate (0xef0101)', 'SENDER initialize', 'SENDER setGasKey'];

/**
 * Funds `account` when its balance is below `required`: with `fund`, or with what is missing if that is more.
 * Returns false when nothing was sent.
 */
export async function topUp(o: { pub: any; wallet: any; name: string; account: Address; required: bigint; fund: bigint; gas?: GasReport }): Promise<boolean> {
  const balance: bigint = await o.pub.getBalance({ address: o.account });
  if (balance >= o.required) return false;
  const missing = o.required - balance;
  const value = missing > o.fund ? missing : o.fund;
  const hash = await o.wallet.sendTransaction({ to: o.account, value });
  const r = await o.pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
  if (r.status !== 'success') throw new Error(`rechargement de ${o.name} échoué (${hash})`);
  console.log(`  ✔ ${o.name} n'avait que ${formatEther(balance)} ETH : rechargé de ${formatEther(value)} ETH (tx ${hash})`);
  await o.gas?.classic(`rechargement ${o.name}`, hash, { role: 'financement' });
  return true;
}

/**
 * Reuses `eoaKey`'s account when it is already delegated (0xef0101) to `implementation` or one of `accepted`, with the
 * same pkHash and relayVerifier. Otherwise, if the address already has other code (older run, other key, other implementation), a new
 * EOA key is generated and handed to `onNewKey` (to be saved BEFORE it is funded). Then funds the address with `fund`
 * if it has less than half of it and onboards it. Returns the account address and the EOA key in use.
 */
export async function onboardDelegated(o: {
  rpcUrl: string;
  pub: any;
  wallet: any;
  chainId: bigint;
  name: string;
  eoaKey: Hex;
  implementation: Address;
  /** other implementations accepted for an account that is already delegated (see delegatedImplementations) */
  accepted?: Address[];
  /** called with a new EOA key when the given one cannot be used; persist it before returning */
  onNewKey?: (eoaKey: Hex, account: Address) => void;
  scheme: Scheme;
  pkHash: Hex;
  relayVerifier: Address;
  proofVerifier: Address;
  /** gas key to register (delegate = PQGasGate); an account that has another one is not reused */
  gasKey?: GasKey;
  fund: bigint;
  tip: bigint;
  gas?: GasReport;
  log?: (s: string) => void;
}): Promise<{ account: Address; eoaKey: Hex }> {
  const log = o.log ?? console.log;
  let eoaKey = o.eoaKey;
  let account = privateKeyToAddress(eoaKey);
  const want = ecdsaDisabledDelegation(o.implementation);
  const reusable = [o.implementation, ...(o.accepted ?? [])].map((a) => ecdsaDisabledDelegation(a).toLowerCase());
  const code = ((await o.pub.getCode({ address: account })) ?? '0x').toLowerCase();
  if (reusable.includes(code)) {
    const onChain = (await o.pub.readContract({ address: account, abi: viewAbi, functionName: 'pkHash' }).catch(() => undefined)) as Hex | undefined;
    const rv = (await o.pub.readContract({ address: account, abi: viewAbi, functionName: 'relayVerifier' }).catch(() => undefined)) as Address | undefined;
    const samePk = onChain?.toLowerCase() === o.pkHash.toLowerCase();
    const gk = o.gasKey ? await readGasKey(o.rpcUrl, account).catch(() => undefined) : undefined;
    const sameGasKey = !o.gasKey || (gk?.key.toLowerCase() === o.gasKey.key.toLowerCase() && gk.maxFeePerTx >= o.gasKey.maxFeePerTx);
    if (samePk && rv?.toLowerCase() === o.relayVerifier.toLowerCase() && sameGasKey) {
      log(`${o.name} = ${account} : déjà délégué (0xef0101 → 0x${code.slice(8)}), réutilisé`);
      return { account, eoaKey };
    }
    log(`${o.name} ${account} : délégué avec un autre ${samePk ? (sameGasKey ? `vérifieur (${rv ?? '?'})` : `réglage de clé de gas (${gk ? `${gk.key}, plafond ${formatEther(gk.maxFeePerTx)} ETH` : 'aucune'})`) : `pkHash (${onChain ?? '?'})`} : nouvelle EOA`);
  } else if (code !== '0x') {
    log(`${o.name} ${account} a déjà un autre code (${code.slice(0, 50)}…) : nouvelle EOA`);
  }
  if (code !== '0x') {
    eoaKey = generatePrivateKey();
    account = privateKeyToAddress(eoaKey);
    o.onNewKey?.(eoaKey, account);
  }

  if ((await o.pub.getBalance({ address: account })) < o.fund / 2n) {
    const hash = await o.wallet.sendTransaction({ to: account, value: o.fund });
    const r = await o.pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
    if (r.status !== 'success') throw new Error(`financement de ${o.name} échoué (${hash})`);
    log(`${o.name} (EOA ${account}) financé : tx ${hash}`);
    await o.gas?.classic(`financement ${o.name}`, hash, { role: 'financement' });
  }

  const nonce = await o.pub.getTransactionCount({ address: account });
  const block = await o.pub.getBlock();
  const unsigned = buildOnboardFrameTx({
    chainId: o.chainId,
    account,
    nonce,
    implementation: o.implementation,
    scheme: o.scheme,
    pkHash: o.pkHash,
    relayVerifier: o.relayVerifier,
    proofVerifier: o.proofVerifier,
    gasKey: o.gasKey,
    fees: { maxPriorityFeePerGas: o.tip, baseFeePerGas: block.baseFeePerGas ?? 1_000_000_000n },
  });
  const { tx } = await signOnboardFrameTx(unsigned, eoaKey);
  const hash = await sendRawFrameTx(o.rpcUrl, serialize(tx)).catch((e: Error) => {
    throw new Error(`la RPC refuse la tx 0x06 d'activation de ${o.name} : ${e.message}`);
  });
  const r = await waitForFrameReceipt(o.rpcUrl, hash, { timeoutMs: 300_000 });
  log(describeFrameReceipt(r, onboardLabels));
  const st = (r.frameReceipts ?? []).map((f) => frameGas(f as never).status ?? -1);
  // reçu sans frames (RPC publique) : le code et le pkHash lus plus bas établissent seuls l'activation
  if (hasFrameReceipts(r) && (st.length !== unsigned.frames.length || st.some((s) => s !== 1))) throw new Error(`activation de ${o.name} : frames ${st.join(', ')} (tx ${hash})`);
  const after = ((await rpc<Hex>(o.rpcUrl, 'eth_getCode', [account, 'latest'])) ?? '0x').toLowerCase();
  if (after !== want) throw new Error(`activation de ${o.name} : code ${after}, attendu ${want}`);
  const onChain = (await o.pub.readContract({ address: account, abi: viewAbi, functionName: 'pkHash' })) as Hex;
  if (onChain.toLowerCase() !== o.pkHash.toLowerCase()) throw new Error(`activation de ${o.name} : pkHash ${onChain}`);
  if (o.gasKey) {
    const gk = await readGasKey(o.rpcUrl, account);
    if (gk?.key.toLowerCase() !== o.gasKey.key.toLowerCase()) throw new Error(`activation de ${o.name} : clé de gas ${gk?.key ?? 'absente'}`);
    log(`${o.name} : clé de gas ${gk.key}, plafond ${formatEther(gk.maxFeePerTx)} ETH par tx`);
  }
  log(`${o.name} = ${account} : délégué en une tx 0x06 ${hash} (code ${want}, ECDSA désactivé, pkHash ${o.pkHash})`);
  await o.gas?.frame(`activation 8141 déléguée ${o.name}`, hash, { role: 'déploiement', tx, receipt: r, labels: onboardLabels });
  return { account, eoaKey };
}
