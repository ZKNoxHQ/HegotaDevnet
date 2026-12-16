/**
 * Sideload a Ledger app (.hex + app.map) from the browser, without Ledger Live.
 *
 * TypeScript port of the parts of ledgerblue (Apache-2.0, LedgerHQ/blue-loader-python 0.1.58) used by
 * `ledger app load` / `python -m ledgerblue.loadApp --tlv`: Intel HEX parsing, SCP v2 mutual authentication
 * (getDeployedSecretV2), secure channel SCP v3 (AES-CBC + CBC-MAC, ISO 7816-4 padding), createApp / load /
 * crc / commit, deleteApp, and the custom CA enrolment (setupCustomCA, recovery mode).
 *
 * The device must be on the dashboard (no app open). Without a custom CA, the device asks the user to allow
 * an unknown manager and flags the app as non-genuine: that is the normal sideloading flow.
 */
import { cbc } from "@noble/ciphers/aes";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha2";

export interface ApduDevice {
  /** Sends a full APDU (CLA INS P1 P2 Lc data) and returns the response including the 2-byte status word. */
  exchange(apdu: Uint8Array): Promise<Uint8Array>;
}

export class SwError extends Error {
  constructor(
    public readonly sw: number,
    what: string,
  ) {
    super(`${what}: status 0x${sw.toString(16).padStart(4, "0")}${SW_TEXT[sw] ? ` (${SW_TEXT[sw]})` : ""}`);
  }
}

const SW_TEXT: Record<number, string> = {
  0x5501: "rejected on the device",
  0x6985: "rejected on the device",
  0x6982: "security status not satisfied: unlock the device and stay on the dashboard",
  0x6a84: "not enough space on the device",
  0x6a85: "not enough space on the device",
  0x6a80: "invalid data (wrong target, API level or flags?)",
  0x6d00: "unknown instruction: close the open app and go back to the dashboard",
  0x6e00: "unknown class: close the open app and go back to the dashboard",
  0x6511: "an app is open: go back to the dashboard",
  0x6512: "custom CA setup requires recovery mode",
};

// ---------------------------------------------------------------- bytes

const enc = new TextEncoder();
export const ascii = (s: string) => enc.encode(s);
export function concat(...parts: (Uint8Array | number[])[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
const u16 = (n: number) => [(n >>> 8) & 0xff, n & 0xff];
const u32 = (n: number) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
export const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export function fromHex(h: string): Uint8Array {
  const s = h.replace(/^0x/, "").replace(/\s+/g, "");
  if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw new Error(`invalid hex: ${h.slice(0, 20)}…`);
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
}
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------------------------------------------------------------- Intel HEX

export interface HexArea {
  start: number;
  data: Uint8Array;
}
export interface HexImage {
  areas: HexArea[];
  bootAddr: number;
}

export function parseIntelHex(text: string): HexImage {
  const areas: HexArea[] = [];
  let bootAddr = 0;
  let zone: number | null = null;
  let first: number | null = null;
  let current = 0;
  let chunks: Uint8Array[] = [];
  const flush = () => {
    if (chunks.length && zone !== null && first !== null) {
      const data = concat(...chunks);
      const a = { start: zone * 0x10000 + first, data };
      const i = areas.findIndex((x) => a.start < x.start);
      areas.splice(i === -1 ? areas.length : i, 0, a);
    }
    chunks = [];
    first = null;
  };
  text.split(/\r?\n/).forEach((line, n) => {
    if (!line.trim()) return;
    if (line[0] !== ":") throw new Error(`invalid HEX at line ${n + 1}`);
    const d = fromHex(line.slice(1).trim());
    const count = d[0];
    const address = (d[1] << 8) | d[2];
    const type = d[3];
    if (type === 0x00) {
      if (zone === null) throw new Error(`HEX data record without zone at line ${n + 1}`);
      if (first === null) {
        first = address;
        current = address;
      }
      if (address !== current) {
        const z = zone;
        flush();
        zone = z;
        first = address;
        current = address;
      }
      chunks.push(d.slice(4, 4 + count));
      current += count;
    } else if (type === 0x01) {
      flush();
      zone = null;
    } else if (type === 0x04) {
      flush();
      zone = (d[4] << 8) | d[5];
    } else if (type === 0x05) {
      bootAddr = ((d[4] << 24) | (d[5] << 16) | (d[6] << 8) | d[7]) >>> 0;
    } else if (type === 0x02 || type === 0x03) {
      throw new Error(`unsupported HEX record ${type}`);
    }
  });
  flush();
  if (!areas.length) throw new Error("empty HEX file");
  return { areas, bootAddr };
}

export const minAddr = (img: HexImage) => Math.min(...img.areas.map((a) => a.start));
export const maxAddr = (img: HexImage) => Math.max(...img.areas.map((a) => a.start + a.data.length));

// ---------------------------------------------------------------- app.map

export interface MapSizes {
  dataSize: number;
  installParamsSize: number;
}

/** Data and install-params sizes from a GNU ld map (symbols _nvram_data/_envram_data, _install_parameters/_einstall_parameters). */
export function parseAppMap(text: string): MapSizes {
  const sym = (name: string): number | undefined => {
    const m =
      new RegExp(`^\\s*0x([0-9a-f]+)\\s+${name}\\b`, "im").exec(text) ??
      new RegExp(`0x([0-9a-f]+)\\s+${name}\\s*=`, "i").exec(text) ??
      // lld (LLVM) map: "VMA LMA Size Align Out In Symbol", e.g. "c0de7400 c0de7400 0 1   _nvram_data = ."
      new RegExp(`^\\s*([0-9a-f]+)\\s+[0-9a-f]+\\s+[0-9a-f]+\\s+\\d+\\s+${name}\\s*=`, "im").exec(text);
    return m ? parseInt(m[1], 16) : undefined;
  };
  const nv = sym("_nvram_data");
  const env = sym("_envram_data");
  const ip = sym("_install_parameters");
  const eip = sym("_einstall_parameters");
  if (nv === undefined || env === undefined) throw new Error("app.map: _nvram_data / _envram_data not found");
  if (ip === undefined || eip === undefined) throw new Error("app.map: _install_parameters / _einstall_parameters not found");
  return { dataSize: env - nv, installParamsSize: eip - ip };
}

// ---------------------------------------------------------------- crc / tlv

export function crc16(data: Uint8Array): number {
  let crc = 0xffff;
  for (const b of data) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

// ---------------------------------------------------------------- devices

export const DEVICES: Record<string, { name: string; targetId: number }> = {
  nanosp: { name: "Nano S Plus", targetId: 0x33100004 },
  nanox: { name: "Nano X", targetId: 0x33000004 },
  stax: { name: "Stax", targetId: 0x33200004 },
  flex: { name: "Flex", targetId: 0x33300004 },
  apexp: { name: "Apex P", targetId: 0x33400004 },
};
export const deviceName = (targetId: number) =>
  Object.values(DEVICES).find((d) => d.targetId === targetId)?.name ?? `target 0x${targetId.toString(16)}`;

async function plain(dev: ApduDevice, apdu: Uint8Array, what: string): Promise<Uint8Array> {
  const r = await dev.exchange(apdu);
  const sw = (r[r.length - 2] << 8) | r[r.length - 1];
  if (sw !== 0x9000) throw new SwError(sw, what);
  return r.slice(0, -2);
}

/** Dashboard GET_VERSION: target id and OS version. */
export async function getDashboardVersion(dev: ApduDevice): Promise<{ targetId: number; version: string }> {
  const r = await plain(dev, Uint8Array.from([0xe0, 0x01, 0x00, 0x00, 0x00]), "get version");
  const targetId = ((r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]) >>> 0;
  const len = r[4] ?? 0;
  return { targetId, version: new TextDecoder().decode(r.slice(5, 5 + len)) };
}

// ---------------------------------------------------------------- SCP

/** ZKNOX test custom CA: private key = 1, public key = G (as on zknox.com/sideloader.html). */
export const TEST_CA_PRIVATE_KEY = fromHex("0000000000000000000000000000000000000000000000000000000000000001");

const ecdsaDer = (priv: Uint8Array, msg: Uint8Array) => secp256k1.sign(sha256(msg), priv).toDERRawBytes();
const ecdh = (priv: Uint8Array, pub: Uint8Array) => sha256(secp256k1.getSharedSecret(priv, pub, true));
function ecdsaVerify(pub: Uint8Array, msg: Uint8Array, der: Uint8Array): boolean {
  try {
    return secp256k1.verify(secp256k1.Signature.fromDER(der), sha256(msg), pub, { lowS: false });
  } catch {
    return false;
  }
}

export interface ScpOptions {
  /** Signer (root) key of the secure channel: a random key (user manager) or the custom CA private key. */
  rootPrivateKey?: Uint8Array;
  /** Test hooks: fixed ephemeral key and nonce. */
  ephemeralPrivateKey?: Uint8Array;
  nonce?: Uint8Array;
  log?: (msg: string) => void;
}

/** SCP v2 mutual authentication (ledgerblue getDeployedSecretV2) for targets with targetId & 0xF >= 3. */
export async function openSecureChannel(dev: ApduDevice, targetId: number, o: ScpOptions = {}): Promise<SecureChannel> {
  if ((targetId & 0xf) < 3) throw new Error("this target does not support SCP v3");
  const master = o.rootPrivateKey ?? secp256k1.utils.randomPrivateKey();
  const masterPub = secp256k1.getPublicKey(master, false);
  await plain(dev, concat([0xe0, 0x04, 0x00, 0x00, 4], u32(targetId)), "identify (is the device on the dashboard?)");
  const nonce = o.nonce ?? crypto.getRandomValues(new Uint8Array(8));
  const auth = await plain(dev, concat([0xe0, 0x50, 0x00, 0x00, nonce.length], nonce), "get device nonce");
  const deviceNonce = auth.slice(4, 12);

  // signer certificate (self-signed root)
  let sig = ecdsaDer(master, concat([0x01], masterPub));
  let cert = concat([masterPub.length], masterPub, [sig.length], sig);
  await plain(dev, concat([0xe0, 0x51, 0x00, 0x00, cert.length], cert), "signer certificate");

  // ephemeral certificate
  const eph = o.ephemeralPrivateKey ?? secp256k1.utils.randomPrivateKey();
  const ephPub = secp256k1.getPublicKey(eph, false);
  sig = ecdsaDer(master, concat([0x11], nonce, deviceNonce, ephPub));
  cert = concat([ephPub.length], ephPub, [sig.length], sig);
  o.log?.("Allow the manager on the device if asked");
  await plain(dev, concat([0xe0, 0x51, 0x80, 0x00, cert.length], cert), "ephemeral certificate (rejected on device?)");

  // device certificates
  let last = masterPub;
  for (let index = 0; index < 2; index++) {
    const c = await plain(dev, Uint8Array.from([0xe0, 0x52, index === 0 ? 0x00 : 0x80, 0x00, 0x00]), "device certificate");
    if (c.length === 0) break;
    let off = 1;
    const header = c.slice(off, off + c[off - 1]);
    off += c[off - 1] + 1;
    const pub = c.slice(off, off + c[off - 1]);
    off += c[off - 1] + 1;
    const s = c.slice(off, off + c[off - 1]);
    const signed = index === 0 ? concat([0x02], header, pub) : concat([0x12], deviceNonce, nonce, pub);
    if (!ecdsaVerify(last, signed, s)) {
      if (index === 0) o.log?.("Device certificate not issued by this signer: loading as a user manager");
      else throw new Error("broken device certificate chain");
    }
    last = pub;
  }
  await plain(dev, Uint8Array.from([0xe0, 0x53, 0x00, 0x00, 0x00]), "commit secure channel");
  return new SecureChannel(dev, ecdh(eph, last));
}

const SCP_MAC_LENGTH = 0x0e;

function scpDeriveKey(secret: Uint8Array, keyIndex: number): Uint8Array {
  for (let retry = 0; ; retry++) {
    const d = sha256(concat(u32(keyIndex), [retry], secret));
    let n = 0n;
    for (const b of d) n = (n << 8n) | BigInt(b);
    if (n === 0n || n >= secp256k1.CURVE.n) continue;
    return sha256(secp256k1.getPublicKey(d, false));
  }
}

const aesCbc = (key: Uint8Array, iv: Uint8Array) => cbc(key, iv, { disablePadding: true });

/** ledgerblue HexLoader in SCP v3 mode (AES-CBC encryption, CBC-MAC truncated to 14 bytes). */
export class SecureChannel {
  private encKey: Uint8Array;
  private macKey: Uint8Array;
  private encIv = new Uint8Array(16);
  private macIv = new Uint8Array(16);
  readonly maxMtu = 0xf0;

  constructor(
    private dev: ApduDevice,
    secret: Uint8Array,
  ) {
    this.encKey = scpDeriveKey(secret, 0).slice(0, 16);
    this.macKey = scpDeriveKey(secret, 1).slice(0, 16);
  }

  wrap(data: Uint8Array): Uint8Array {
    if (!data.length) return data;
    const padded = new Uint8Array(Math.ceil((data.length + 1) / 16) * 16);
    padded.set(data);
    padded[data.length] = 0x80;
    const encrypted = aesCbc(this.encKey, this.encIv).encrypt(padded);
    this.encIv = encrypted.slice(-16);
    const mac = aesCbc(this.macKey, this.macIv).encrypt(encrypted);
    this.macIv = mac.slice(-16);
    return concat(encrypted, this.macIv.slice(-SCP_MAC_LENGTH));
  }

  unwrap(data: Uint8Array): Uint8Array {
    if (data.length === 0 || data.length === 2) return data;
    const body = data.slice(0, -SCP_MAC_LENGTH);
    const mac = aesCbc(this.macKey, this.macIv).encrypt(body);
    this.macIv = mac.slice(-16);
    if (!eq(this.macIv.slice(-SCP_MAC_LENGTH), data.slice(-SCP_MAC_LENGTH))) throw new Error("invalid secure channel MAC");
    const plainData = aesCbc(this.encKey, this.encIv).decrypt(body);
    this.encIv = body.slice(-16);
    let l = plainData.length - 1;
    while (l >= 0 && plainData[l] !== 0x80) l--;
    if (l < 0) throw new Error("invalid secure channel padding");
    return plainData.slice(0, l);
  }

  async send(data: Uint8Array, what: string): Promise<Uint8Array> {
    const w = this.wrap(data);
    return this.unwrap(await plain(this.dev, concat([0xe0, 0x00, 0x00, 0x00, w.length], w), what));
  }

  deleteApp = (name: string) => this.send(concat([0x0c, name.length], ascii(name)), `delete ${name}`);
  setupCustomCA = (name: string, pub: Uint8Array) =>
    this.send(concat([0x12, name.length], ascii(name), [pub.length], pub), "setup custom CA (recovery mode, confirm on device)");
  resetCustomCA = () => this.send(Uint8Array.from([0x13]), "reset custom CA");
}

// ---------------------------------------------------------------- load

export interface LoadParams {
  image: HexImage;
  appName: string;
  targetId: number;
  apiLevel: number;
  appFlags: number;
  dataSize: number;
  installParamsSize: number;
  /** Delete an app with the same name first (ignored for flags & 2). */
  deleteFirst: boolean;
  /** Custom CA private key used to sign the app hash (no "non-genuine" warning once that CA is enrolled). */
  signKey?: Uint8Array;
  onProgress?: (done: number, total: number) => void;
  log?: (msg: string) => void;
}

/** Application hash as computed by the device (ledgerblue.hashApp). */
export function appHash(p: Pick<LoadParams, "image" | "targetId" | "apiLevel" | "appFlags" | "dataSize" | "installParamsSize">): Uint8Array {
  const min = minAddr(p.image);
  const span = maxAddr(p.image) - min;
  const codeLength = span - p.dataSize - p.installParamsSize;
  if (codeLength < 0) throw new Error("dataSize + installParamsSize exceed the image");
  const img = new Uint8Array(span);
  for (const a of p.image.areas) img.set(a.data, a.start - min);
  let boot = p.image.bootAddr;
  if (boot > min) boot -= min;
  return sha256(concat(u32(p.targetId), [p.apiLevel], u32(codeLength), u32(p.dataSize), u32(p.installParamsSize), u32(p.appFlags), u32((boot | 1) >>> 0), img));
}

/** createApp + segments + crc + commit, as `ledgerblue.loadApp --tlv` with dataSize/installparamsSize from app.map. */
export async function loadApp(sc: SecureChannel, p: LoadParams): Promise<{ hash: string }> {
  const img = p.image;
  const min = minAddr(img);
  const codeLength = maxAddr(img) - min - p.dataSize - p.installParamsSize;
  if (codeLength <= 0) throw new Error("dataSize + installParamsSize exceed the image");
  if (!(p.appFlags & 2) && p.deleteFirst) {
    try {
      await sc.deleteApp(p.appName);
      p.log?.(`Deleted previous ${p.appName} (if any)`);
    } catch (e) {
      p.log?.(`Delete skipped: ${(e as Error).message}`);
    }
  }
  let boot = img.bootAddr;
  if (boot > min) boot -= min;
  const createParams = concat([p.apiLevel], u32(codeLength), u32(p.dataSize), u32(p.installParamsSize), u32(p.appFlags), u32((boot | 1) >>> 0));
  await sc.send(concat([0x0b], createParams), "create app (confirm on device, check API level / free space)");
  p.log?.("App slot created");

  const maxChunk = sc.maxMtu - 3 - 1 - SCP_MAC_LENGTH;
  const chunk = maxChunk - (maxChunk % 16);
  const total = img.areas.reduce((n, a) => n + a.data.length, 0);
  let done = 0;
  for (const area of img.areas) {
    await sc.send(concat([0x05], u32(area.start - min)), "select segment");
    if (!area.data.length) continue;
    if (area.data.length > 0x10000) throw new Error("segment larger than 64 KiB");
    for (let off = 0; off < area.data.length; off += chunk) {
      const c = area.data.slice(off, off + chunk);
      await sc.send(concat([0x06], u16(off), c), "load chunk");
      done += c.length;
      p.onProgress?.(done, total);
    }
    await sc.send(Uint8Array.from([0x07]), "flush segment");
    await sc.send(concat([0x08], u16(0), u32(area.data.length), u16(crc16(area.data))), "segment CRC");
  }
  const hash = appHash(p);
  const signature = p.signKey ? secp256k1.sign(hash, p.signKey).toDERRawBytes() : undefined;
  await sc.send(signature ? concat([0x09, signature.length], signature) : Uint8Array.from([0x09]), "commit (confirm on device)");
  return { hash: toHex(hash) };
}

