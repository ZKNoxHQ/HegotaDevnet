import type { Backend, PQSigner, Scheme } from "./types";

export interface LedgerOptions {
  /** ECML derivation path */
  path?: string;
  /** SHRINCS key slot 0..3 */
  slot?: number;
  onConfirmationRequest?: () => void;
  /** HSS key generation / next-tree progress */
  onStep?: (done: number, total: number, job: "keygen" | "renew") => void;
}

/** Opens a WebHID transport (Chrome/Edge, secure context) and creates the Ledger signer of the scheme. */
export async function connectLedger(backend: Backend, scheme: Scheme, o: LedgerOptions = {}): Promise<{ signer: PQSigner; close: () => Promise<void> }> {
  const make = (transport: unknown): PQSigner => {
    if (scheme === "mldsa65") return backend.sdk.ledgerEcmlSigner(transport, o.path ? { path: o.path } : undefined);
    if (scheme === "mldsa65p") {
      // same ECML app and key as ML-DSA-65: only the on-chain encoding of the key differs
      const s = backend.sdk.ledgerEcmlSigner(transport, o.path ? { path: o.path } : undefined);
      return { scheme: "mldsa65p", kind: s.kind, getPublicKey: () => s.getPublicKey(), signHash: (h) => s.signHash(h) };
    }
    if (scheme === "falcon1024") return backend.sdk.ledgerFalconSigner(transport);
    if (scheme === "ethshrincs") {
      if (!backend.sdk.ledgerShrincsSigner) throw new Error("this @pqh/sdk build has no ledgerShrincsSigner");
      return backend.sdk.ledgerShrincsSigner(transport, { slot: o.slot ?? 0, onConfirmationRequest: () => o.onConfirmationRequest?.() });
    }
    if (!backend.sdk.ledgerHssSigner) throw new Error("this @pqh/sdk build has no ledgerHssSigner");
    return backend.sdk.ledgerHssSigner(transport, { onStep: o.onStep, onConfirmationRequest: () => o.onConfirmationRequest?.() });
  };
  if (backend.mock) return { signer: make(null), close: async () => {} };
  if (!("hid" in navigator)) throw new Error("WebHID unavailable: use Chrome or Edge, over https or on localhost");
  const { default: TransportWebHID } = await import("@ledgerhq/hw-transport-webhid");
  const transport = await TransportWebHID.create();
  try {
    return { signer: make(transport), close: () => transport.close() };
  } catch (e) {
    await transport.close();
    throw e;
  }
}

export const LEDGER_APPS: Record<Scheme, string> = {
  mldsa65: "ECML (ecml-signer), app ML-DSA-65",
  falcon1024: "ZKNOX-HW-FALCON, app Falcon-1024",
  ethshrincs: "ZKNOX SHRINCS (ledger-shrincs), app SHRINCS",
  hss: "ZKNOX HSS (ledger-hss), app ZKNOX HSS",
  mldsa65p: "ECML (ecml-signer), app ML-DSA-65",
};

/** Status words des apps Ledger (ecml-signer, ZKNOX-HW-FALCON ≥ 2.4.0), exposés par le SDK dans `statusCode`. */
export const SW_USER_REJECTED = 0x6985;
export const SW_BLIND_SIGNING_DISABLED = 0xb00a;

/** Message affiché pendant l'attente de la validation sur l'appareil. */
export function ledgerConfirmHint(scheme: Scheme): string {
  const what =
    scheme === "falcon1024" ? "the scheme (Falcon-1024) and the hash" : scheme === "hss" ? "the hash and the signature number" : "the hash";
  return `Confirm on the device: check ${what} shown, then approve (${LEDGER_APPS[scheme]}, "Blind signing" enabled in its settings)`;
}

/** Erreur Ledger -> message en français (refus, réglage Blind signing) ; `undefined` si rien de spécifique. */
export function ledgerErrorMessage(e: unknown): string | undefined {
  const sw = (e as { statusCode?: unknown } | null)?.statusCode;
  if (sw === SW_USER_REJECTED) return "Signature rejected on the Ledger device";
  if (sw === 0x6986) return "The Ledger app is busy with a review on screen: finish or reject it, then retry";
  if (sw === SW_BLIND_SIGNING_DISABLED)
    return "\"Blind signing\" is disabled in the Ledger app: enable it in its settings (Settings > Blind signing), then retry";
  return undefined;
}
