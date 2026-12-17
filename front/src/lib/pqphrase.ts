/**
 * Seed phrase of the PQ SOFTWARE keys. The keys derive from it exactly as the HybridSigner Ledger app derives them
 * from the device's recovery phrase (SDK hybridSoftSeed / hybridSoftSigner, default paths of the app): the same
 * phrase in a Ledger gives the same PQ keys, so the same pkHash and the same PQ account.
 *
 * Default phrase: the one remembered for PQ keys ("pqMnemonic"), else the test wallet's (one phrase for the
 * ECDSA address and the PQ keys, as on a Ledger). Test secret, devnet only.
 */
import { generateTestMnemonic, loadTestMnemonic, normalizeMnemonic } from "./wallet";
import { loadSecret, storeSecret } from "./secrets";
import type { EvmSigner } from "./chain";
import type { Backend, PQSigner, Scheme } from "./types";

export function defaultPqPhrase(payer?: EvmSigner | null): string {
  const own = normalizeMnemonic(loadSecret("pqMnemonic"));
  if (own) return own;
  if (payer?.kind === "local" && payer.mnemonic) return payer.mnemonic;
  return loadTestMnemonic() ?? "";
}

export function rememberPqPhrase(m: string, remember: boolean) {
  storeSecret("pqMnemonic", m, remember);
}

export const newPqPhrase = generateTestMnemonic;
export { normalizeMnemonic };

function bip39(backend: Backend, phrase: string): Uint8Array {
  if (!backend.sdk.mnemonicToBip39Seed) throw new Error("this @pqh/sdk build has no mnemonicToBip39Seed");
  const m = normalizeMnemonic(phrase);
  if (!m) throw new Error("seed phrase: 12 to 24 English BIP-39 words expected");
  return backend.sdk.mnemonicToBip39Seed(m);
}

/** Stateless software signer (ML-DSA-65, ML-DSA-65p, Falcon-1024) with the Ledger key of the phrase. */
export async function phraseSigner(backend: Backend, scheme: Scheme, phrase: string, path?: string): Promise<PQSigner> {
  if (scheme !== "mldsa65" && scheme !== "mldsa65p" && scheme !== "falcon1024") throw new Error(`${scheme}: not a stateless scheme`);
  if (!backend.sdk.hybridSoftSigner) throw new Error("this @pqh/sdk build has no hybridSoftSigner");
  return backend.sdk.hybridSoftSigner(bip39(backend, phrase), scheme, { path: path || undefined });
}

/** Key seed of a SHRINCS / ETHSHRINCS key derived from the phrase (stored with its counter in the keystore). */
export function phraseStatefulSeed(backend: Backend, scheme: "shrincs" | "ethshrincs", phrase: string, path: string): Uint8Array {
  if (!backend.sdk.hybridSoftSeed) throw new Error("this @pqh/sdk build has no hybridSoftSeed");
  return backend.sdk.hybridSoftSeed(bip39(backend, phrase), scheme, path);
}
