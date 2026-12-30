import type { Scheme } from "./types";

/**
 * Sizes of the verifier inputs (SPEC §1). SHRINCS signatures have a variable length: 548 + 16 (p - 1) bytes for a
 * stateful signature at leaf depth p, 5,777 bytes stateless (verifierSig below is that maximum).
 */
export const SIZES: Record<Scheme, { verifierPk: number; verifierSig: number; seed: number; label: string }> = {
  mldsa65: { verifierPk: 38_112, verifierSig: 3_309, seed: 32, label: "ML-DSA-65" },
  falcon1024: { verifierPk: 2_048, verifierSig: 2_088, seed: 48, label: "Falcon-1024" },
  shrincs: { verifierPk: 48, verifierSig: 5_777, seed: 48, label: "SHRINCS" },
  /** SHRINCS with Keccak-256 instead of SHA-256 (cheaper on chain), same sizes */
  ethshrincs: { verifierPk: 48, verifierSig: 5_777, seed: 48, label: "ETHSHRINCS (Keccak)" },
  hss: { verifierPk: 52, verifierSig: 5_212, seed: 32, label: "HSS" },
  /** verifierPk = address of the root contract of the compiled key, see keydata.ts; verifierSig = signature (3,309) || hint (600) */
  mldsa65p: { verifierPk: 20, verifierSig: 3_909, seed: 32, label: "ML-DSA-65p (key on chain)" },
};

/** Raw public key size per signer (SPEC §1). */
export function rawPkSize(scheme: Scheme, kind: "noble" | "ledger" | "software"): number {
  if (scheme === "mldsa65" || scheme === "mldsa65p") return 1_952;
  if (scheme === "shrincs" || scheme === "ethshrincs") return 48;
  if (scheme === "hss") return 52;
  return kind === "ledger" ? 2_048 : 1_793;
}

/** SHRINCS stateful signature at leaf depth p (same formula as the SDK's shrincsSfSigBytes). */
export const shrincsSfSigBytes = (p: number): number => 1 + 16 + Math.ceil(Math.min(p, 32) / 8) + 2 + 512 + 16 * p;
export const SHRINCS_SL_SIG_BYTES = 5_777;

/** Accepted verifierSig lengths. */
export function sigLengthOk(scheme: Scheme, n: number): boolean {
  if (scheme !== "shrincs" && scheme !== "ethshrincs") return n === SIZES[scheme].verifierSig;
  if (n === SHRINCS_SL_SIG_BYTES) return true;
  for (let p = 1; p <= 64; p++) if (shrincsSfSigBytes(p) === n) return true;
  return false;
}

export const SCHEMES: Scheme[] = ["mldsa65", "mldsa65p", "falcon1024", "shrincs", "ethshrincs", "hss"];

/** SHRINCS family: same sizes, stateful, same signer options (SHA-256 or Keccak-256). */
export const isShrincsFamily = (s: Scheme): s is "shrincs" | "ethshrincs" => s === "shrincs" || s === "ethshrincs";

/** Schemes the Ledger HybridSigner app can sign (ETHSHRINCS: software only for now). */
export const HAS_LEDGER: Record<Scheme, boolean> = { mldsa65: true, mldsa65p: true, falcon1024: true, shrincs: true, hss: true, ethshrincs: true };

/** Stateful schemes: every signature consumes a counter that must never go back. */
export const STATEFUL: Record<Scheme, boolean> = { mldsa65: false, falcon1024: false, shrincs: true, hss: true, mldsa65p: false, ethshrincs: true };

/**
 * Direct 8141 route (PQ verification in a PROOF frame): ML-DSA-65 / Falcon-1024 exceed MAX_VERIFY_GAS (the public
 * mempool rejects them), SHRINCS stateful signatures fit (~70k gas, ETHSHRINCS ~27k), HSS and ML-DSA-65p have no PROOF verifier.
 */
export const DIRECT_8141: Record<Scheme, "over-cap" | "ok" | "none"> = { mldsa65: "over-cap", falcon1024: "over-cap", shrincs: "ok", hss: "none", mldsa65p: "none", ethshrincs: "ok" };

/** Plafond de gas de validation du mempool public EIP-8141 (MAX_VERIFY_GAS). */
export const MAX_VERIFY_GAS = 100_000n;
