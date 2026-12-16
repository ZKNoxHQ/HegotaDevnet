import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import Transport from "@ledgerhq/hw-transport";

export const fixture = (name: string) =>
  JSON.parse(readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)), "utf8"));
export const vectors = () =>
  JSON.parse(readFileSync(fileURLToPath(new URL(`../vectors/cross_vectors.json`, import.meta.url)), "utf8"));
export const wordsHex = (ws: string[]) => "0x" + ws.map((w) => w.slice(2).padStart(64, "0")).join("");

/**
 * A real @ledgerhq/hw-transport Transport whose exchange() replays a recorded APDU trace:
 * every APDU must match the recorded one byte for byte, in order.
 */
export class ReplayTransport extends (Transport as any) {
  i = 0;
  constructor(
    public exchanges: { apdu: string; response: string }[],
    public patch?: (i: number, response: Buffer) => Buffer,
  ) {
    super();
  }
  async exchange(apdu: Buffer): Promise<Buffer> {
    const e = this.exchanges[this.i];
    if (!e) throw new Error(`unexpected APDU #${this.i}: ${apdu.toString("hex")}`);
    if (apdu.toString("hex") !== e.apdu) throw new Error(`APDU #${this.i}: sent ${apdu.toString("hex")}, recorded ${e.apdu}`);
    const r = Buffer.from(e.response, "hex");
    return this.patch ? this.patch(this.i++, r) : (this.i++, r);
  }
  get done() {
    return this.i === this.exchanges.length;
  }
}
