/**
 * ML-DSA-65p (scheme 5): the public key is compiled into executable contracts (DFQ65 layouts of ETHDILITHIUM,
 * two for G3, four for X2), created with CREATE2, salt 0, by `deployCode` of the ERC-7913 verifier
 * (ZKNOX_mldsa65p_hinted_7913) or of the v28 one, then registered in the verifier. The last one, the root, holds the addresses of the others: its address, the account's verifierPk
 * (20 bytes), fixes the whole key. The addresses are predicted from the key compiled here, and the code found on
 * chain is compared with it. Same encoding as frametx/src/slabkey.ts.
 */
import { bytesToHex, concat, encodeFunctionData, getContractAddress, keccak256, parseAbi, size, toHex, type Address, type Hex } from "viem";
import type { Mldsa65pLayout, SdkApi } from "./types";

export const SLAB_REGISTRY_ABI = parseAbi([
  "function deployCode(bytes code) returns (address)",
  "function register(address root) returns (address)",
  "function instanceOf(address root) view returns (address)",
]);

export function slabInitcode(code: Hex): Hex {
  return concat([`0x61${size(code).toString(16).padStart(4, "0")}80600a3d393df3` as Hex, code]);
}

export function slabAddress(registry: Address, code: Hex): Address {
  return getContractAddress({ opcode: "CREATE2", from: registry, salt: toHex(0, { size: 32 }), bytecodeHash: keccak256(slabInitcode(code)) });
}

export interface KeyDataPlan {
  /** verifier the key is registered in */
  registry: Address;
  /** contract that creates the key contracts (the verifier itself, or the v28 one whose keys are reused) */
  factory: Address;
  layout: Mldsa65pLayout;
  /** in deployment order: the root is the last one */
  contracts: { code: Hex; address: Address }[];
  root: Address;
  /** verifierPk of the account: the root address */
  verifierPk: Hex;
}

export async function planKeyData(sdk: SdkApi, registry: Address, layout: Mldsa65pLayout, rawPk: Uint8Array, factory: Address = registry): Promise<KeyDataPlan> {
  if (!sdk.mldsa65pCompile || !sdk.mldsa65pRoot) throw new Error("this @pqh/sdk build cannot compile an ML-DSA-65p key (mldsa65pCompile)");
  const compiled = await sdk.mldsa65pCompile(rawPk, layout);
  const contracts = compiled.programs.slice(1).map((p) => {
    const code = bytesToHex(p);
    return { code, address: slabAddress(factory, code) };
  });
  const rootCode = bytesToHex(sdk.mldsa65pRoot(compiled, contracts.map((c) => c.address)));
  const root = slabAddress(factory, rootCode);
  contracts.push({ code: rootCode, address: root });
  return { registry, factory, layout, contracts, root, verifierPk: root.toLowerCase() as Hex };
}

export const encodeDeployCode = (code: Hex): Hex => encodeFunctionData({ abi: SLAB_REGISTRY_ABI, functionName: "deployCode", args: [code] });
export const encodeRegister = (root: Address): Hex => encodeFunctionData({ abi: SLAB_REGISTRY_ABI, functionName: "register", args: [root] });

/**
 * Gas limit of one deployCode (EIP-8037: 1,530 gas per byte of code and of new account, plus the calldata). Sent
 * explicitly: a G3 contract costs about 68M gas, over the 50M cap that many RPCs put on eth_estimateGas.
 */
export const slabDeployGas = (codeBytes: number): bigint => BigInt(codeBytes + 120) * 1_530n + 64n * BigInt(codeBytes + 200) + 500_000n;
export const SLAB_REGISTER_GAS = (120n + 64n + 45n) * 1_530n + 250_000n;
