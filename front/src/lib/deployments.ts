/**
 * Adresses déployées par contracts/script/Deploy.s.sol (fichier deployments/<chainid>.json, embarqué au build par
 * vite.config.ts → virtual:pqh-deployments). Elles servent de valeur par défaut pour le chain id lu par eth_chainId :
 * un champ renseigné dans « Réseau et compte » (localStorage) l'emporte toujours ; un champ vide prend l'adresse du
 * déploiement.
 */
import { isAddress, type Address } from "viem";
import type { AppConfig } from "../config";
import { SCHEMES } from "./sizes";
import type { Mldsa65pLayout, Scheme } from "./types";

export interface Deployment {
  chainId: number;
  pqAccountImpl?: Address;
  /** PQFrameOps V2 (approveSponsoredExecution), if deployed. */
  frameOpsV2?: Address;
  /** PQGasGate (DeployGasGate.s.sol): the delegate of new accounts, in front of pqAccountImplementationV7. */
  pqGasGate?: Address;
  relayVerifier: Partial<Record<Scheme, Address>>;
  /** Vérifieurs de frame PROOF 8141 (ZKNOX_dilithium65_proof, ZKNOX_falcon1024_proof). */
  proofVerifier: Partial<Record<Scheme, Address>>;
  /** Layout of the compiled ML-DSA-65p keys (DeployMldsaMain.s.sol). */
  mldsa65pLayout?: Mldsa65pLayout;
  mldsa65pKeyFactory?: Address;
}

/**
 * Clés de deployments/<chainid>.json (Deploy.s.sol). The V2 implementation (verifySponsored, written by
 * DeploySponsored.s.sol or a full Deploy.s.sol) is preferred: new accounts then support the sponsored 8141 route.
 */
const KEYS = {
  pqGasGate: "pqGasGate",
  pqAccountImplV7: "pqAccountImplementationV7",
  pqAccountImplV6: "pqAccountImplementationV6",
  pqAccountImplV5: "pqAccountImplementationV5",
  pqAccountImplV4: "pqAccountImplementationV4",
  pqAccountImplV3: "pqAccountImplementationV3",
  pqAccountImplV2: "pqAccountImplementationV2",
  pqAccountImpl: "pqAccountImplementation",
  relayVerifier: { mldsa65: "mldsa65", falcon1024: "falcon1024_7913", shrincs: "shrincs_7913", hss: "hss_7913", mldsa65p: "mldsa65pHinted_7913", ethshrincs: "ethshrincs_7913" },
  /** ZKNOX_mldsa_wire4x, or ZKNOX_mldsa_wire before v32: compact ML-DSA-65 key; only with the V7 account implementation */
  mldsaWire4x: "mldsaWire4x",
  mldsaWire: "mldsaWire",
  // HSS and ML-DSA-65p have no PROOF verifier (relayed / sponsored routes only)
  proofVerifier: { mldsa65: "mldsa65Proof", falcon1024: "falcon1024Proof", shrincs: "shrincsProof", ethshrincs: "ethshrincsProof" },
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
  const v7 = addr(o, KEYS.pqAccountImplV7);
  const gate = addr(o, KEYS.pqGasGate);
  // a verifier that takes wire keys needs an account that accepts the key hash it returns (V7)
  const relay = (s: Scheme) => (s === "mldsa65" && v7 ? (addr(o, KEYS.mldsaWire4x) ?? addr(o, KEYS.mldsaWire)) : undefined) ?? addr(o, KEYS.relayVerifier[s]);
  return {
    chainId,
    pqGasGate: gate,
    // PQGasGate = V7 + the gas key of the devnet-1 public route; V7 (DeployMldsaMain) = V6 + wire ML-DSA-65 keys, V6 (DeployEthShrincs) accepts schemes 1 to 6, V5 (DeployAccountV5) 1 to 5 (audit fixes), V4 (DeployMldsa65p) 1 to 5, V3 (DeployShrincs / DeployHss) 1 to 4, V2 adds verifySponsored, V1 schemes 1 and 2 only
    pqAccountImpl: gate ?? v7 ?? addr(o, KEYS.pqAccountImplV6) ?? addr(o, KEYS.pqAccountImplV5) ?? addr(o, KEYS.pqAccountImplV4) ?? addr(o, KEYS.pqAccountImplV3) ?? addr(o, KEYS.pqAccountImplV2) ?? addr(o, KEYS.pqAccountImpl),
    frameOpsV2: addr(o, "frameOpsV2"),
    mldsa65pLayout: o.mldsa65pLayout === "G3" || o.mldsa65pLayout === "X2" ? o.mldsa65pLayout : undefined,
    mldsa65pKeyFactory: addr(o, "mldsa65pKeyFactory"),
    relayVerifier: Object.fromEntries(SCHEMES.map((s) => [s, relay(s)])),
    proofVerifier: Object.fromEntries(SCHEMES.map((s) => [s, s in KEYS.proofVerifier ? addr(o, KEYS.proofVerifier[s as keyof typeof KEYS.proofVerifier]) : undefined])),
  };
}

/** La config effective : les champs vides prennent l'adresse du déploiement. */
export function withDeployment(cfg: AppConfig, d: Deployment | null): AppConfig {
  if (!d) return cfg;
  const pick = (mine: Address | "", dep: Address | undefined): Address | "" => (mine !== "" ? mine : (dep ?? ""));
  return {
    ...cfg,
    pqAccountImpl: pick(cfg.pqAccountImpl, d.pqAccountImpl),
    mldsa65pLayout: cfg.mldsa65pLayout || (d.mldsa65pLayout ?? ""),
    mldsa65pKeyFactory: d.mldsa65pKeyFactory ?? "",
    verifiers: Object.fromEntries(
      SCHEMES.map((s) => [
        s,
        {
          relayVerifier: pick(cfg.verifiers[s].relayVerifier, d.relayVerifier[s]),
          proofVerifier: pick(cfg.verifiers[s].proofVerifier, d.proofVerifier[s]),
        },
      ]),
    ) as AppConfig["verifiers"],
  };
}
