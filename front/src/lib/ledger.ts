import { openLedgerTransport, type LedgerLink } from "./transport";
import type { Backend, HybridDeviceSigner, Scheme } from "./types";

export interface LedgerOptions {
  /** USB (WebHID, default) or Bluetooth (Web Bluetooth) */
  link?: LedgerLink;
  /** derivation path (advanced; default: DEFAULT_PATH, the HybridSigner app defaults). SHRINCS: overrides `slot`. */
  path?: string;
  /** SHRINCS / ETHSHRINCS key slot 0..3 = path m/44'/9005'/0'/0'/slot' (as ledger-shrincs; the two schemes get different keys) */
  slot?: number;
  onConfirmationRequest?: () => void;
  /** HSS key generation / next-tree progress */
  onStep?: (done: number, total: number, job: "keygen" | "renew") => void;
}

/** SHRINCS tree created on the device (as ledger-shrincs): unbalanced, depth 32 = 33 stateful signatures. */
export const LEDGER_SHRINCS_DEPTH = 32;

export const shrincsSlotPath = (slot: number) => `m/44'/9005'/0'/0'/${slot}'`;

/**
 * Default paths of the HybridSigner app (SDK HS_DEFAULT_PATH): the Ledger and the software signer derive the same
 * key from the same seed phrase on them. Changing the path is an advanced option.
 */
export const DEFAULT_PATH: Record<Exclude<Scheme, "hss">, string> = {
  mldsa65: "m/44'/60'/0'/0/0",
  mldsa65p: "m/44'/60'/0'/0/0",
  falcon1024: "m/44'/9004'/0'/0/0",
  shrincs: shrincsSlotPath(0),
  ethshrincs: shrincsSlotPath(0),
};

/** Path actually used for a scheme: SHRINCS family = slot path unless an explicit path is given. */
export function effectivePath(scheme: Scheme, path?: string, slot = 0): string | undefined {
  if (scheme === "hss") return undefined;
  if (path && path.trim()) return path.trim();
  return scheme === "shrincs" || scheme === "ethshrincs" ? shrincsSlotPath(slot) : DEFAULT_PATH[scheme];
}

/** Accepts m/a'/b'/… with 1 to 10 numeric components (hardened or not: the PQ keys harden them all). */
export function pathError(path: string): string | undefined {
  const p = path.trim();
  if (!p) return undefined;
  const parts = p.replace(/^m\//, "").split("/");
  if (!/^m\//.test(p) || parts.length > 10 || parts.some((x) => !/^\d+['h]?$/.test(x) || Number(x.replace(/['h]$/, "")) >= 2 ** 31))
    return "expected m/44'/60'/0'/0/0 style (1 to 10 numeric components)";
  return undefined;
}

/** Opens a USB (WebHID) or Bluetooth (Web Bluetooth) link and creates the HybridSigner signer of the scheme. */
export async function connectLedger(backend: Backend, scheme: Scheme, o: LedgerOptions = {}): Promise<{ signer: HybridDeviceSigner; close: () => Promise<void> }> {
  const make = (transport: unknown): HybridDeviceSigner => {
    if (!backend.sdk.ledgerHybridSigner) throw new Error("this @pqh/sdk build has no ledgerHybridSigner (HybridSigner app)");
    const sh = scheme === "shrincs" || scheme === "ethshrincs";
    const path = effectivePath(scheme, o.path, o.slot ?? 0);
    return backend.sdk.ledgerHybridSigner(transport, scheme, {
      path,
      depth: sh ? LEDGER_SHRINCS_DEPTH : undefined,
      onConfirmationRequest: () => o.onConfirmationRequest?.(),
      onStep: o.onStep,
    });
  };
  if (backend.mock) return { signer: make(null), close: async () => {} };
  const transport = await openLedgerTransport(o.link ?? "usb");
  if (o.link === "ble") transport.setExchangeTimeout(300_000); // reviews on the device; BLE is slower
  try {
    return { signer: make(transport), close: () => transport.close() };
  } catch (e) {
    await transport.close();
    throw e;
  }
}

export const LEDGER_APPS: Record<Scheme, string> = {
  mldsa65: "HybridSigner (ML-DSA-65)",
  falcon1024: "HybridSigner (Falcon-1024)",
  shrincs: "HybridSigner (SHRINCS)",
  hss: "HybridSigner (HSS)",
  mldsa65p: "HybridSigner (ML-DSA-65)",
  ethshrincs: "HybridSigner 0.2.0 or later (ETHSHRINCS)",
};

/** Status words of HybridSigner (doc/APDU.md), exposed by the SDK in `statusCode`. */
export const SW_USER_REJECTED = 0x6985;
export const SW_BLIND_SIGNING_DISABLED = 0xb00a;

/** Message affiché pendant l'attente de la validation sur l'appareil. */
export function ledgerConfirmHint(scheme: Scheme): string {
  const what =
    scheme === "hss" || scheme === "shrincs" || scheme === "ethshrincs" ? "the signer, the one-time signature number and the hash" : "the signer, the path and the hash";
  return `Confirm on the device: check ${what} shown, then approve (${LEDGER_APPS[scheme]}, "Blind signing" enabled in its settings)`;
}

/** Erreur Ledger -> message en français (refus, réglage Blind signing) ; `undefined` si rien de spécifique. */
export function ledgerErrorMessage(e: unknown): string | undefined {
  const sw = (e as { statusCode?: unknown } | null)?.statusCode;
  if (sw === SW_USER_REJECTED) return "Signature rejected on the Ledger device";
  if (sw === 0x6986) return "The Ledger app is busy (review on screen, or HSS key still building): finish or reject it, then retry";
  if (sw === 0x6a88) return "No key for this signer on the device yet: reconnect the Ledger signer to create it";
  if (sw === 0xb00b) return "The stateful key on the device is exhausted (or retired after an app update): rotate the account key";
  if (sw === 0xb00c) return "This HybridSigner build does not contain the signer: install the full build from the \"Ledger apps\" section";
  if (sw === 0x6a84) return "The 4 SHRINCS / ETHSHRINCS slots of the device are used";
  if (sw === SW_BLIND_SIGNING_DISABLED)
    return "\"Blind signing\" is disabled in the Ledger app: enable it in its settings (Settings > Blind signing), then retry";
  return undefined;
}
