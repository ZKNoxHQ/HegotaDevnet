// Speculos helpers shared by scripts/record-speculos-ecml.ts and test/speculos.test.ts.
import net from "node:net";
import Transport from "@ledgerhq/hw-transport";

const API = process.env.SPECULOS_API ?? "http://127.0.0.1:5055";
const APDU_PORT = Number(process.env.SPECULOS_APDU_PORT ?? 9999);

export class SpeculosTransport extends (Transport as any) {
  sock!: net.Socket;
  buf = Buffer.alloc(0);
  waiters: ((b: Buffer) => void)[] = [];
  log: { apdu: string; response: string }[] = [];
  static async connect(port: number): Promise<SpeculosTransport> {
    const t = new SpeculosTransport();
    t.sock = await new Promise<net.Socket>((res, rej) => {
      const s = net.createConnection({ host: "127.0.0.1", port }, () => res(s));
      s.on("error", rej);
    });
    t.sock.on("data", (c: Buffer) => {
      t.buf = Buffer.concat([t.buf, c]);
      while (t.buf.length >= 4) {
        const size = t.buf.readUInt32BE(0) + 2; // speculos: length excludes the status word
        if (t.buf.length < 4 + size) break;
        const body = t.buf.subarray(4, 4 + size);
        t.buf = t.buf.subarray(4 + size);
        t.waiters.shift()?.(Buffer.from(body));
      }
    });
    return t;
  }
  async exchange(apdu: Buffer): Promise<Buffer> {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(apdu.length);
    const p = new Promise<Buffer>((r) => this.waiters.push(r));
    this.sock.write(Buffer.concat([len, apdu]));
    const r = await p;
    this.log.push({ apdu: apdu.toString("hex"), response: r.toString("hex") });
    return r;
  }
  async close() {
    this.sock.destroy();
  }
}

export async function screen(): Promise<string> {
  const r = await fetch(`${API}/events?currentscreenonly=true`);
  const j = (await r.json()) as { events: { text: string }[] };
  return j.events.map((e) => e.text).join(" | ");
}
export async function press(b: "left" | "right" | "both") {
  await fetch(`${API}/button/${b}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "press-and-release" }),
  });
  await new Promise((r) => setTimeout(r, 300));
}

/** Walks the review to the "Sign with ECDSA + ML-DSA?" screen and confirms it. */
export async function approve(done: () => boolean) {
  for (let i = 0; i < 40 && !done(); i++) {
    const s = await screen();
    if (/Sign with/i.test(s)) {
      await press("both");
      return;
    }
    if (/accept risk|continue/i.test(s)) await press("both");
    else await press("right");
  }
}


/** Rejects a pending review: on Nano, "right" on the blind-signing warning leads to "Reject transaction". */
export async function reject(done: () => boolean) {
  for (let i = 0; i < 40 && !done(); i++) {
    const s = await screen();
    if (/^Reject/i.test(s)) {
      await press("both");
      return;
    }
    await press("right");
  }
}
