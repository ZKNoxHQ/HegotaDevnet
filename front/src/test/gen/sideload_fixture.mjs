// fixture: device keys/certs + synthetic hex
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha2";
import { writeFileSync } from "node:fs";
const hx = (b) => Buffer.from(b).toString("hex");
const k = (n) => Uint8Array.from(Buffer.from(n.toString(16).padStart(64, "0"), "hex"));
const root = k(0x1111n), eph = k(0x2222n), dev = k(0x3333n), devEph = k(0x4444n);
const nonce = Uint8Array.from([1,2,3,4,5,6,7,8]), deviceNonce = Uint8Array.from([9,10,11,12,13,14,15,16]);
const devPub = secp256k1.getPublicKey(dev, false), devEphPub = secp256k1.getPublicKey(devEph, false);
const header = Uint8Array.from([0x02, 0x00]);
const s0 = secp256k1.sign(sha256(Uint8Array.from([0x02, ...header, ...devPub])), k(0x5555n)).toDERRawBytes(); // not from root: warn
const s1 = secp256k1.sign(sha256(Uint8Array.from([0x12, ...deviceNonce, ...nonce, ...devEphPub])), dev).toDERRawBytes();
const cert = (h, p, s) => Uint8Array.from([h.length, ...h, p.length, ...p, s.length, ...s]);
// hex: zone 0xC0DE, two areas, boot record
const lines = [];
const rec = (type, addr, data) => { const b = [data.length, addr >> 8, addr & 255, type, ...data]; const ck = (-b.reduce((a, x) => a + x, 0)) & 255; lines.push(":" + hx(Uint8Array.from([...b, ck])).toUpperCase()); };
rec(4, 0, [0xc0, 0xde]);
const a1 = Array.from({ length: 1000 }, (_, i) => (i * 7 + 3) & 255);
for (let o = 0; o < a1.length; o += 32) rec(0, o, a1.slice(o, o + 32));
const a2 = Array.from({ length: 300 }, (_, i) => (i * 13 + 1) & 255);
for (let o = 0; o < a2.length; o += 32) rec(0, 0x0800 + o, a2.slice(o, o + 32));
rec(5, 0, [0xc0, 0xde, 0x00, 0x41]);
rec(1, 0, []);
writeFileSync(process.argv[2] + "/app.hex", lines.join("\n") + "\n");
writeFileSync(process.argv[2] + "/fx.json", JSON.stringify({ root: hx(root), eph: hx(eph), nonce: hx(nonce), deviceNonce: hx(deviceNonce),
  cert0: hx(cert(header, devPub, s0)), cert1: hx(cert(new Uint8Array(), devEphPub, s1)), sign: hx(k(1n)) }));
