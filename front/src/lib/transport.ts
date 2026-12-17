/**
 * Ledger link of the page: USB (WebHID) or Bluetooth (Web Bluetooth, BLE). Same APDUs either way, for the
 * HybridSigner signer and for the sideloader (dashboard). Chrome / Edge (desktop or Android), page served over
 * https or on localhost. Bluetooth: Nano X, Nano Gen5, Stax and Flex (the Nano S Plus has no radio).
 */
export type LedgerLink = "usb" | "ble";

export const LINK_LABEL: Record<LedgerLink, string> = { usb: "USB", ble: "Bluetooth" };

const PREF = "pqh.ledger.link";

export function loadLink(storage: Storage | undefined = globalThis.localStorage): LedgerLink {
  try {
    return storage?.getItem(PREF) === "ble" ? "ble" : "usb";
  } catch {
    return "usb";
  }
}
export function storeLink(l: LedgerLink, storage: Storage | undefined = globalThis.localStorage) {
  try {
    storage?.setItem(PREF, l);
  } catch {
    /* memory only */
  }
}

/** Is the link usable in this browser? `undefined` = yes, else why not. */
export function linkUnavailable(l: LedgerLink, nav: Navigator | undefined = globalThis.navigator): string | undefined {
  if (l === "usb") return nav && "hid" in nav ? undefined : "WebHID unavailable: use Chrome or Edge, over https or on localhost";
  return nav && "bluetooth" in nav
    ? undefined
    : "Web Bluetooth unavailable: use Chrome or Edge (desktop or Android), over https or on localhost; on Linux enable chrome://flags/#enable-experimental-web-platform-features if needed";
}

/** Minimal surface of @ledgerhq/hw-transport used by the page. */
export interface PageTransport {
  send(cla: number, ins: number, p1: number, p2: number, data?: Buffer, statusList?: number[]): Promise<Buffer>;
  exchange(apdu: Buffer): Promise<Buffer>;
  setExchangeTimeout(ms: number): void;
  close(): Promise<void>;
}

/**
 * Opens the browser's device picker (must run from a click) and connects. Bluetooth: pair the device in the picker
 * (the device shows a pairing code the first time); keep it unlocked and close to the computer.
 */
export async function openLedgerTransport(l: LedgerLink): Promise<PageTransport> {
  const why = linkUnavailable(l);
  if (why) throw new Error(why);
  if (l === "usb") {
    const { default: TransportWebHID } = await import("@ledgerhq/hw-transport-webhid");
    return (await TransportWebHID.create()) as unknown as PageTransport;
  }
  const { default: TransportWebBLE } = await import("@ledgerhq/hw-transport-web-ble");
  const t = (await TransportWebBLE.create()) as unknown as PageTransport;
  return t;
}
