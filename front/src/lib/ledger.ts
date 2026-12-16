import type { Backend, PQSigner, Scheme } from "./types";

/** Ouvre un transport WebHID (Chrome/Edge, contexte sécurisé) et crée le signer Ledger du schéma. */
export async function connectLedger(backend: Backend, scheme: Scheme, path?: string): Promise<{ signer: PQSigner; close: () => Promise<void> }> {
  if (backend.mock) {
    const signer = scheme === "mldsa65" ? backend.sdk.ledgerEcmlSigner(null, { path }) : backend.sdk.ledgerFalconSigner(null);
    return { signer, close: async () => {} };
  }
  if (!("hid" in navigator)) throw new Error("WebHID unavailable: use Chrome or Edge, over https or on localhost");
  const { default: TransportWebHID } = await import("@ledgerhq/hw-transport-webhid");
  const transport = await TransportWebHID.create();
  const signer =
    scheme === "mldsa65"
      ? backend.sdk.ledgerEcmlSigner(transport, path ? { path } : undefined)
      : backend.sdk.ledgerFalconSigner(transport);
  return { signer, close: () => transport.close() };
}

export const LEDGER_APPS: Record<Scheme, string> = {
  mldsa65: "ECML (ecml-signer), app ML-DSA-65",
  falcon1024: "ZKNOX-HW-FALCON, app Falcon-1024",
};

/** Status words des apps Ledger (ecml-signer, ZKNOX-HW-FALCON ≥ 2.4.0), exposés par le SDK dans `statusCode`. */
export const SW_USER_REJECTED = 0x6985;
export const SW_BLIND_SIGNING_DISABLED = 0xb00a;

/** Message affiché pendant l'attente de la validation sur l'appareil. */
export function ledgerConfirmHint(scheme: Scheme): string {
  const what = scheme === "falcon1024" ? "the scheme (Falcon-1024) and the hash" : "the hash";
  return `Confirm on the device: check ${what} shown, then approve (${LEDGER_APPS[scheme]}, "Blind signing" enabled in its settings)`;
}

/** Erreur Ledger -> message en français (refus, réglage Blind signing) ; `undefined` si rien de spécifique. */
export function ledgerErrorMessage(e: unknown): string | undefined {
  const sw = (e as { statusCode?: unknown } | null)?.statusCode;
  if (sw === SW_USER_REJECTED) return "Signature rejected on the Ledger device";
  if (sw === SW_BLIND_SIGNING_DISABLED)
    return "\"Blind signing\" is disabled in the Ledger app: enable it in its settings (Settings > Blind signing), then retry";
  return undefined;
}
