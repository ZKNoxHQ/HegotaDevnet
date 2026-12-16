/**
 * Adresses déployées par contracts/script/Deploy.s.sol (fichier deployments/<chainid>.json, embarqué au build par
 * vite.config.ts → virtual:pqh-deployments). Elles servent de valeur par défaut pour le chain id lu par eth_chainId :
 * un champ renseigné dans « Réseau et compte » (localStorage) l'emporte toujours ; un champ vide prend l'adresse du
 * déploiement.
 */
import { isAddress, type Address } from "viem";
import type { AppConfig } from "../config";
import type { Scheme } from "./types";

export interface Deployment {
  chainId: number;
  pqAccountImpl?: Address;
  /** PQFrameOps V2 (approveSponsoredExecution), if deployed. */
  frameOpsV2?: Address;
  relayVerifier: Partial<Record<Scheme, Address>>;
  /** Vérifieurs de frame PROOF 8141 (ZKNOX_dilithium65_proof, ZKNOX_falcon1024_proof). */
  proofVerifier: Partial<Record<Scheme, Address>>;
}

/**
 * Clés de deployments/<chainid>.json (Deploy.s.sol). The V2 implementation (verifySponsored, written by
 * DeploySponsored.s.sol or a full Deploy.s.sol) is preferred: new accounts then support the sponsored 8141 route.
 */
const KEYS = {
  pqAccountImplV2: "pqAccountImplementationV2",
  pqAccountImpl: "pqAccountImplementation",
  relayVerifier: { mldsa65: "mldsa65", falcon1024: "falcon1024_7913" },
  proofVerifier: { mldsa65: "mldsa65Proof", falcon1024: "falcon1024Proof" },
} as const;

const ZERO = "0x0000000000000000000000000000000000000000";

function addr(o: Record<string, unknown>, k: string): Address | undefined {
  const v = o[k];
  return typeof v === "string" && isAddress(v) && v.toLowerCase() !== ZERO ? (v as Address) : undefined;
}

/** L'entrée du chain id, ou null (chain id inconnu, pas de fichier, fichier d'un autre réseau). */
export function deploymentFor(all: Record<string, unknown>, chainId: number | null): Deployment | null {
  if (chainId === null) return null;
  const raw = all[String(chainId)];
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  // le fichier porte son chain id (Deploy.s.sol) : il doit correspondre au nom
  if (o.chainId !== undefined && Number(o.chainId) !== chainId) return null;
  return {
    chainId,
    pqAccountImpl: addr(o, KEYS.pqAccountImplV2) ?? addr(o, KEYS.pqAccountImpl),
    frameOpsV2: addr(o, "frameOpsV2"),
    relayVerifier: { mldsa65: addr(o, KEYS.relayVerifier.mldsa65), falcon1024: addr(o, KEYS.relayVerifier.falcon1024) },
    proofVerifier: { mldsa65: addr(o, KEYS.proofVerifier.mldsa65), falcon1024: addr(o, KEYS.proofVerifier.falcon1024) },
  };
}

/** La config effective : les champs vides prennent l'adresse du déploiement. */
export function withDeployment(cfg: AppConfig, d: Deployment | null): AppConfig {
  if (!d) return cfg;
  const pick = (mine: Address | "", dep: Address | undefined): Address | "" => (mine !== "" ? mine : (dep ?? ""));
  return {
    ...cfg,
    pqAccountImpl: pick(cfg.pqAccountImpl, d.pqAccountImpl),
    verifiers: {
      mldsa65: {
        relayVerifier: pick(cfg.verifiers.mldsa65.relayVerifier, d.relayVerifier.mldsa65),
        proofVerifier: pick(cfg.verifiers.mldsa65.proofVerifier, d.proofVerifier.mldsa65),
      },
      falcon1024: {
        relayVerifier: pick(cfg.verifiers.falcon1024.relayVerifier, d.relayVerifier.falcon1024),
        proofVerifier: pick(cfg.verifiers.falcon1024.proofVerifier, d.proofVerifier.falcon1024),
      },
    },
  };
}
