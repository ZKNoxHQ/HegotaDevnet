import type { Backend, PQSigner, Scheme } from "./types";

/** Ouvre un transport WebHID (Chrome/Edge, contexte sécurisé) et crée le signer Ledger du schéma. */
export async function connectLedger(backend: Backend, scheme: Scheme, path?: string): Promise<{ signer: PQSigner; close: () => Promise<void> }> {
  if (backend.mock) {
    const signer = scheme === "mldsa65" ? backend.sdk.ledgerEcmlSigner(null, { path }) : backend.sdk.ledgerFalconSigner(null);
    return { signer, close: async () => {} };
  }
  if (!("hid" in navigator)) throw new Error("WebHID indisponible : utilisez Chrome ou Edge, en https ou localhost");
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
