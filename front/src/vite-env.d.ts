/// <reference types="vite/client" />

declare const __PQH_SDK_AVAILABLE__: boolean;
declare const __PQH_FRAMETX_AVAILABLE__: boolean;

interface ImportMetaEnv {
  readonly VITE_MOCK?: string;
}

interface Window {
  ethereum?: import("viem").EIP1193Provider;
}

declare module "virtual:pqaccount-artifact" {
  /** Bytecode de création de PQAccount (artefact Foundry au moment du build), ou null. */
  export const pqAccountBytecode: `0x${string}` | null;
  export const pqAccountArtifactPath: string;
}

declare module "virtual:pqh-deployments" {
  /** contracts/deployments/<chainid>.json au moment du build, par chain id (clé décimale). */
  export const deployments: Record<string, unknown>;
  export const deploymentsDir: string;
}
