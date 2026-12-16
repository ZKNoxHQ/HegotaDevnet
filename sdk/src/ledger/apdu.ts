import type { LedgerTransport } from "../types.js";

export const CLA = 0xe0;
export const SW_OK = 0x9000;
export const CHUNK = 255;

export class LedgerStatusError extends Error {
  constructor(
    public readonly statusCode: number,
    what: string,
  ) {
    super(`${what}: device status 0x${statusCode.toString(16).padStart(4, "0")}`);
    this.name = "LedgerStatusError";
  }
}

const toWire = (data: Uint8Array): any => {
  // @ledgerhq/hw-transport concatenates `data` with Buffer.concat: hand it a Buffer when one exists
  const B = (globalThis as any).Buffer;
  return B ? B.from(data) : data;
};

/** One APDU; returns the response data without the status word. */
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
    if (typeof e?.statusCode === "number") throw new LedgerStatusError(e.statusCode, what);
    throw e;
  }
  const resp = new Uint8Array(r.buffer, r.byteOffset, r.length);
  if (resp.length < 2) throw new Error(`${what}: short response`);
  const sw = (resp[resp.length - 2] << 8) | resp[resp.length - 1];
  if (sw !== SW_OK) throw new LedgerStatusError(sw, what);
  return Uint8Array.from(resp.subarray(0, resp.length - 2));
}
