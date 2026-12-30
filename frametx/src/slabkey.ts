/**
 * ML-DSA-65p (scheme 5) on ETHDILITHIUM main: the public key is COMPILED into executable contracts ("slabs", two for
 * DFQ65G3H, four for DFQ65X2H) that `deployCode` of ZKNOX_mldsa65p_slab_7913 or ZKNOX_mldsa65p_hinted_7913 creates with CREATE2 (salt 0: an address fixes the code,
 * a key is never paid twice). The last one, the root, ends with the addresses of the others; `register(root)` then
 * creates the per-key instance (45-byte proxy to the implementation). verifierPk = address of the root (20 bytes),
 * pkHash = keccak256(verifierPk).
 *
 * The creator of the contracts (`factory`) and the verifier the key is registered in (`registry`) can differ: a key
 * installed for the v28 verifier is reused by the hinted one, `register` is then the only transaction.
 *
 * The compiler is in @pqh/sdk (mldsa65pCompile, mldsa65pRoot); this package does not import it. The caller compiles
 * the key itself: the addresses below are predicted from that compilation, and the code of every contract is
 * compared with it, so the registry and the RPC are not trusted for the content of the key.
 *
 * The former layout (expanded key as data, KeyDataFactory) is in keydata.ts: existing accounts still use it.
 */
import {
  concat,
  encodeFunctionData,
  getContractAddress,
  keccak256,
  parseAbi,
  size,
  toHex,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from 'viem';
import { CPSB } from './gas.ts';

export const slabRegistryAbi = parseAbi([
  'function implementation() view returns (address)',
  'function deployCode(bytes code) returns (address)',
  'function codeAddress(bytes code) view returns (address)',
  'function register(address root) returns (address)',
  'function instanceOf(address root) view returns (address)',
]);

const create2 = (from: Address, initcode: Hex): Address =>
  getContractAddress({ opcode: 'CREATE2', from, salt: toHex(0, { size: 32 }), bytecodeHash: keccak256(initcode) });

/** ZKNOX_mldsa65p_slab_7913._codeInit */
export function slabInitcode(code: Hex): Hex {
  const n = size(code);
  if (n === 0 || n > 0xffff) throw new Error(`slab: ${n} bytes`);
  return concat([`0x61${n.toString(16).padStart(4, '0')}80600a3d393df3` as Hex, code]);
}

/** Address of `deployCode(code)`. */
export const slabAddress = (registry: Address, code: Hex): Address => create2(registry, slabInitcode(code));

/** Runtime of the per-key instance: EIP-1167 minimal proxy to the implementation. */
export const slabInstanceCode = (implementation: Address): Hex =>
  `0x363d3d373d3d3d363d73${implementation.slice(2).toLowerCase()}5af43d82803e903d91602b57fd5bf3`;

/** Address of `register(root)`. */
export const slabInstanceAddress = (registry: Address, implementation: Address, root: Address): Address =>
  create2(registry, concat(['0x73', root, '0x5f55602d8060205f395ff3', slabInstanceCode(implementation)]));

/**
 * Gas limit of one deployCode: state gas (EIP-8037: code + account), the EIP-7976 calldata floor and the copies.
 * Passed explicitly: a G3 slab costs ~68M gas and many RPCs cap eth_estimateGas at 50M. Unused gas is refunded.
 */
export function slabDeployGas(codeBytes: number): bigint {
  const b = BigInt(codeBytes);
  return (b + 120n) * CPSB + 64n * (b + 200n) + 500_000n;
}
/** register: 1 account (120 B), 1 slot (64 B), 45 B of code, and the execution. */
export const SLAB_REGISTER_GAS = (120n + 64n + 45n) * CPSB + 250_000n;

export type SlabTx = { step: number; steps: number; kind: 'slab' | 'root' | 'register'; bytes: number; address: Address; hash?: Hex; gasUsed?: bigint; reused: boolean };

export type SlabPlan = { codes: Hex[]; addresses: Address[]; root: Address; verifierPk: Hex };

/**
 * Codes and addresses of a compiled key, in deployment order (children, then root).
 * `registry` is the contract that creates them (the factory). `programs` and `buildRoot` come from the SDK: programs[0] is the body of the root.
 */
export function planSlabKey(registry: Address, programs: readonly Hex[], buildRoot: (children: Address[]) => Hex): SlabPlan {
  const codes = programs.slice(1);
  const addresses = codes.map((c) => slabAddress(registry, c));
  const rootCode = buildRoot(addresses);
  const root = slabAddress(registry, rootCode);
  return { codes: [...codes, rootCode], addresses: [...addresses, root], root, verifierPk: root.toLowerCase() as Hex };
}

/** Installs a compiled key (or finds it already installed), one transaction per contract, then register. */
export async function installSlabKey(
  pub: PublicClient<Transport, Chain | undefined>,
  wallet: WalletClient<Transport, Chain | undefined, Account>,
  p: { registry: Address; factory?: Address; plan: SlabPlan; onTx?: (t: SlabTx) => void | Promise<void>; timeoutMs?: number },
): Promise<{ txs: SlabTx[]; instance: Address }> {
  const { registry, plan, factory = registry } = p;
  const implementation = await pub.readContract({ address: registry, abi: slabRegistryAbi, functionName: 'implementation' });
  const instance = slabInstanceAddress(registry, implementation, plan.root);
  const steps = plan.codes.length + 1;
  const txs: SlabTx[] = [];
  for (let i = 0; i < steps; i++) {
    const last = i === steps - 1;
    const address = last ? instance : plan.addresses[i];
    const expected = (last ? slabInstanceCode(implementation) : plan.codes[i]).toLowerCase();
    const t: SlabTx = { step: i + 1, steps, kind: last ? 'register' : i === steps - 2 ? 'root' : 'slab', bytes: size(expected as Hex), address, reused: true };
    const codeAt = async () => ((await pub.getCode({ address })) ?? '0x').toLowerCase();
    let code = await codeAt();
    if (code === '0x') {
      const hash = await wallet.sendTransaction({
        to: last ? registry : factory,
        data: last
          ? encodeFunctionData({ abi: slabRegistryAbi, functionName: 'register', args: [plan.root] })
          : encodeFunctionData({ abi: slabRegistryAbi, functionName: 'deployCode', args: [plan.codes[i]] }),
        gas: last ? SLAB_REGISTER_GAS : slabDeployGas(t.bytes),
        chain: wallet.chain,
      } as never);
      const r = await pub.waitForTransactionReceipt({ hash, timeout: p.timeoutMs ?? 300_000 });
      if (r.status !== 'success') throw new Error(`ML-DSA-65p key, step ${i + 1}/${steps} (${t.kind}): transaction reverted (${hash})`);
      code = await codeAt();
      Object.assign(t, { hash, gasUsed: r.gasUsed, reused: false });
    }
    if (code !== expected) throw new Error(`ML-DSA-65p key, step ${i + 1}/${steps} (${t.kind}): unexpected code at ${address}`);
    txs.push(t);
    await p.onTx?.(t);
  }
  return { txs, instance };
}
