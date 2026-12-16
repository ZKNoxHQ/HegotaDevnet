import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { secp256k1 } from "@noble/curves/secp256k1";
import { appHash, crc16, fromHex, loadApp, openSecureChannel, parseAppMap, parseIntelHex, toHex, type ApduDevice } from "../lib/sideload";

// Reference APDUs from ledgerblue 0.1.58 (src/test/gen/sideload_ref.py) on the fixture of src/test/gen/sideload_fixture.mjs.
const dir = `${process.cwd()}/src/test/vectors/sideload/`;
const fx = JSON.parse(readFileSync(dir + "fx.json", "utf8"));
const ref = JSON.parse(readFileSync(dir + "ref.json", "utf8")) as { log: string[]; hash: string };
const hexText = readFileSync(dir + "app.hex", "utf8");

function mockDevice(log: string[]): ApduDevice {
  const ok = Uint8Array.from([0x90, 0x00]);
  return {
    async exchange(apdu) {
      log.push(toHex(apdu));
      const h = toHex(apdu.slice(0, 4));
      if (h.startsWith("e050")) return Uint8Array.from([0, 0, 0, 1, ...fromHex(fx.deviceNonce), 0x90, 0x00]);
      if (h === "e0520000") return Uint8Array.from([...fromHex(fx.cert0), 0x90, 0x00]);
      if (h === "e0528000") return Uint8Array.from([...fromHex(fx.cert1), 0x90, 0x00]);
      return ok;
    },
  };
}

describe("sideload (port of ledgerblue loadApp)", () => {
  it("CRC-16/CCITT-FALSE", () => {
    expect(crc16(new TextEncoder().encode("123456789")).toString(16)).toBe("29b1");
  });

  it("app.map sizes", () => {
    const map = "                0xc0de0000                _nvram_data = .\n                0xc0de0040                _envram_data = .\n 0x00000000c0de1000                _install_parameters = .\n 0x00000000c0de1020                _einstall_parameters = .\n";
    expect(parseAppMap(map)).toEqual({ dataSize: 0x40, installParamsSize: 0x20 });
  });

  it("same APDU stream and app hash as ledgerblue (SCP v3, createApp, segments, CRC, commit)", async () => {
    const log: string[] = [];
    const dev = mockDevice(log);
    const T = 0x33100004;
    const sc = await openSecureChannel(dev, T, { rootPrivateKey: fromHex(fx.root), ephemeralPrivateKey: fromHex(fx.eph), nonce: fromHex(fx.nonce) });
    const image = parseIntelHex(hexText);
    const p = { image, appName: "TESTAPP", targetId: T, apiLevel: 25, appFlags: 0x800, dataSize: 64, installParamsSize: 32, deleteFirst: true };
    const { hash } = await loadApp(sc, p);
    expect(hash).toBe(ref.hash);
    expect(log.length).toBe(ref.log.length);
    // certificate APDUs (e051) carry ECDSA signatures: python-ecdsa is randomized, noble is RFC 6979
    log.forEach((a, i) => {
      if (a.startsWith("e051")) expect(a.slice(0, 8) + a.slice(10, 12 + 2 * 65)).toBe(ref.log[i].slice(0, 8) + ref.log[i].slice(10, 12 + 2 * 65));
      else expect(a).toBe(ref.log[i]);
    });
    // signed commit with the test CA (private key = 1)
    const sig = secp256k1.sign(appHash(p), fromHex(fx.sign));
    expect(secp256k1.verify(sig, fromHex(ref.hash), secp256k1.getPublicKey(fromHex(fx.sign)))).toBe(true);
  });
});
