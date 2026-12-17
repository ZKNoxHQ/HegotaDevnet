/**
 * Secrets remembered IN PLAIN TEXT in localStorage (devnet only):
 * - "seed": PQ noble seed, only on explicit request ("remember");
 * - "mnemonic": BIP-39 mnemonic of the generated test wallet (12 English words, m/44'/60'/0'/0/0), see wallet.ts;
 * - "pqMnemonic": seed phrase of the PQ software keys (HybridSigner derivation, see pqphrase.ts), when "remember".
 * A private key or mnemonic imported by hand, and injected wallets, are never stored.
 */
export type SecretName = "seed" | "mnemonic" | "pqMnemonic";
const key = (n: SecretName) => `pqh.secret.${n}`;

export function loadSecret(n: SecretName, storage: Storage | undefined = globalThis.localStorage): string {
  try {
    return storage?.getItem(key(n)) ?? "";
  } catch {
    return "";
  }
}

export function storeSecret(n: SecretName, value: string, remember: boolean, storage: Storage | undefined = globalThis.localStorage) {
  try {
    if (remember && value) storage?.setItem(key(n), value);
    else storage?.removeItem(key(n));
  } catch {
    /* stockage indisponible : on reste en mémoire */
  }
}
