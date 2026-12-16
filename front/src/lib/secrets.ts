/**
 * Seed PQ noble : en mémoire par défaut ; sur demande explicite, stockée EN CLAIR dans localStorage
 * (devnet seulement). Les clés ECDSA (EOA, financeur, relayer) restent toujours en mémoire seulement.
 */
export type SecretName = "seed";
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
