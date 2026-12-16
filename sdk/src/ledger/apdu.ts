import type { LedgerTransport } from "../types.js";

export const CLA = 0xe0;
export const SW_OK = 0x9000;
export const CHUNK = 255;
/** Rejected by the user on the device (SWO_CONDITIONS_NOT_SATISFIED), ecml-signer and ZKNOX-HW-FALCON >= 2.4.0. */
export const SW_USER_REJECTED = 0x6985;
/** Blind signing disabled in the app settings (SW_BLIND_SIGNING_DISABLED), ecml-signer and ZKNOX-HW-FALCON >= 2.4.0. */
export const SW_BLIND_SIGNING_DISABLED = 0xb00a;

const hex4 = (sw: number) => `0x${sw.toString(16).padStart(4, "0")}`;

export class LedgerStatusError extends Error {
  constructor(
    public readonly statusCode: number,
    what: string,
    message = `${what}: device status ${hex4(statusCode)}`,
  ) {
    super(message);
    this.name = "LedgerStatusError";
  }
}

/** The user pressed Reject on the device (SW 0x6985). */
export class LedgerUserRejectedError extends LedgerStatusError {
  constructor(what: string) {
    super(SW_USER_REJECTED, what, `${what}: rejected by the user on the device (${hex4(SW_USER_REJECTED)})`);
    this.name = "LedgerUserRejectedError";
  }
}

/** Hash signing needs "Blind signing" enabled in the app settings on the device (SW 0xB00A). */
export class LedgerBlindSigningDisabledError extends LedgerStatusError {
  constructor(what: string) {
    super(
      SW_BLIND_SIGNING_DISABLED,
      what,
      `${what}: blind signing is disabled on the device; enable it in the app Settings (Blind signing) and retry (${hex4(SW_BLIND_SIGNING_DISABLED)})`,
    );
    this.name = "LedgerBlindSigningDisabledError";
  }
}

/** Status word -> error, with dedicated classes for the user's refusal and the blind-signing setting. */
export function statusError(sw: number, what: string): LedgerStatusError {
  if (sw === SW_USER_REJECTED) return new LedgerUserRejectedError(what);
  if (sw === SW_BLIND_SIGNING_DISABLED) return new LedgerBlindSigningDisabledError(what);
  return new LedgerStatusError(sw, what);
}

const toWire = (data: Uint8Array): any => {
  // @ledgerhq/hw-transport concatenates `data` with Buffer.concat: hand it a Buffer when one exists
  const B = (globalThis as any).Buffer;
  return B ? B.from(data) : data;
};

/**
 * One APDU; returns the response data without the status word. No timeout is set here: an APDU that
 * waits for the user (on-device review) stays pending until the user answers.
 */
export async function apdu(
  t: LedgerTransport,
  ins: number,
  p1: number,
  p2: number,
  data: Uint8Array = new Uint8Array(0),
  what = `INS 0x${ins.toString(16)}`,
): Promise<Uint8Array> {
  if (data.length > 255) throw new Error(`${what}: APDU data too long (${data.length})`);
  let r: Uint8Array;
  try {
    r = await t.send(CLA, ins, p1, p2, toWire(data), [SW_OK]);
  } catch (e: any) {
    if (typeof e?.statusCode === "number") throw statusError(e.statusCode, what);
    throw e;
  }
  const resp = new Uint8Array(r.buffer, r.byteOffset, r.length);
  if (resp.length < 2) throw new Error(`${what}: short response`);
  const sw = (resp[resp.length - 2] << 8) | resp[resp.length - 1];
  if (sw !== SW_OK) throw statusError(sw, what);
  return Uint8Array.from(resp.subarray(0, resp.length - 2));
}
