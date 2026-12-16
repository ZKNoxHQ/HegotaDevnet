import type { Scheme } from "./types";

/** Tailles fixes du tableau §1 de la spec. */
export const SIZES: Record<Scheme, { verifierPk: number; verifierSig: number; seed: number; label: string }> = {
  mldsa65: { verifierPk: 38_112, verifierSig: 3_309, seed: 32, label: "ML-DSA-65" },
  falcon1024: { verifierPk: 2_048, verifierSig: 2_088, seed: 48, label: "Falcon-1024" },
};

/** Taille de la clé brute selon le signer (§1). */
export function rawPkSize(scheme: Scheme, kind: "noble" | "ledger"): number {
  if (scheme === "mldsa65") return 1_952;
  return kind === "noble" ? 1_793 : 2_048;
}

export const SCHEMES: Scheme[] = ["mldsa65", "falcon1024"];

/** Plafond de gas de validation du mempool public EIP-8141 (MAX_VERIFY_GAS). */
export const MAX_VERIFY_GAS = 100_000n;
