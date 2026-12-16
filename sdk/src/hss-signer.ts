// Stateful HSS signers: software (`softHssSigner`) and devices that speak the ZKNOX Keycard HSS APDUs
// (`keycardHssSigner` for the Java Card applet keycard-hss, `ledgerHssSigner` for the ZKNOX-HSS Ledger app).
//
// HSS is a stateful scheme: one index (leaf) must never sign two different messages, or anyone can forge.
// Every signer here moves its counter durably BEFORE the signature exists (the Keycard rule, keycard-hss
// ADR-006): a crash can burn an index, never reuse one.
import { assertLen, concatBytes } from "./bytes.js";
import { HSS, HssKey, hssSignatureIndex, hssVerify } from "./hss.js";
import type { LedgerTransport, PQSigner } from "./types.js";

/** Persistent counter of a software HSS key: the next unused signature index (0..1024). */
export interface HssStateStore {
  /** Next unused index. */
  read(): Promise<number>;
  /** Records `next` durably (resolve only once it survives a crash). Called before the signature is computed. */
  write(next: number): Promise<void>;
}

/** In-memory counter: tests only (a restart would reuse indices). */
export function memoryHssStore(next = 0): HssStateStore {
  return {
    async read() {
      return next;
    },
    async write(n: number) {
      next = n;
    },
  };
}

export class HssExhaustedError extends Error {
  constructor() {
    super(`HSS key exhausted: all ${HSS.MAX_SIGNATURES} signatures used, rotate the account key`);
    this.name = "HssExhaustedError";
  }
}

export interface HssSigner extends PQSigner {
  scheme: "hss";
  /** Signatures left (0..1024). */
  remaining(): Promise<number>;
}

/** Serializes the async calls of one signer (two concurrent signHash must not read the same index). */
function serial() {
  let tail: Promise<unknown> = Promise.resolve();
  return <T>(f: () => Promise<T>): Promise<T> => {
    const r = tail.then(f, f);
    tail = r.catch(() => undefined);
    return r;
  };
}

/**
 * Software HSS signer, same key as the Keycard applet in test mode for the same seed (see hss.ts). `store` holds
 * the counter: use `openHssKeystore` (sdk/src/node/hss-keystore.ts) in Node, which keeps seed and counter in one
 * file so that a seed never travels without its counter.
 */
export function softHssSigner(seed: Uint8Array, store: HssStateStore): HssSigner {
  const key = new HssKey(seed);
  const pk = key.publicKey();
  const run = serial();
  return {
    scheme: "hss",
    kind: "software",
    async getPublicKey() {
      return Uint8Array.from(pk);
    },
    remaining: () => run(async () => HSS.MAX_SIGNATURES - (await store.read())),
    signHash: (hash: Uint8Array) =>
      run(async () => {
        assertLen(hash, 32, "hash");
        const q = await store.read();
        if (!Number.isInteger(q) || q < 0) throw new Error(`HSS state: bad counter ${q}`);
        if (q >= HSS.MAX_SIGNATURES) throw new HssExhaustedError();
        await store.write(q + 1); // the index is spent here, before the signature exists
        const sig = key.sign(q, hash);
        if (!hssVerify(pk, hash, sig)) throw new Error("HSS: own signature does not verify");
        return sig;
      }),
  };
}

// ------------------------------------------------------------------------------------------ devices

/** INS of the keycard-hss applet (CLA 0x80); the ZKNOX-HSS Ledger app takes the same INS under CLA 0xE0. */
export const HSS_INS = {
  STATUS: 0x10,
  KEYGEN: 0x20,
  STEP: 0x21,
  PUBKEY: 0x22,
  SIGN: 0x30,
  SIGNATURE: 0x31,
  TREE_SIGNATURE: 0x32,
} as const;

export const HSS_STATE = { EMPTY: 0, KEYGEN: 1, READY: 2, RENEW: 3, EXHAUSTED: 4 } as const;
const STATE_NAME = ["EMPTY", "KEYGEN", "READY", "RENEW", "EXHAUSTED"];

export interface HssDeviceStatus {
  version: number;
  state: number;
  stateName: string;
  /** next signature index */
  q: number;
  jobDone: number;
  jobTotal: number;
  testMode: boolean;
  openSignature: boolean;
  testKey: boolean;
}

export class HssDeviceError extends Error {
  constructor(
    public readonly statusCode: number,
    what: string,
    message = `${what}: status 0x${statusCode.toString(16).padStart(4, "0")}`,
  ) {
    super(message);
    this.name = "HssDeviceError";
  }
}

export interface HssDeviceOptions {
  /** Verify each signature against the device public key before returning it (default true). */
  verify?: boolean;
  /** Progress of a key generation or of the next bottom tree (k / total). */
  onStep?: (done: number, total: number, job: "keygen" | "renew") => void;
  /** Called just before SIGN, when a Ledger shows the review and waits for the user. */
  onConfirmationRequest?: (hash: Uint8Array) => void;
}

export interface HssDeviceSigner extends HssSigner {
  status(): Promise<HssDeviceStatus>;
  /**
   * New key on the device, then runs the whole job (Keycard: 128 STEP, about 80 s). `replace` erases the
   * current key (P2 = A5). `testSeed` (32 bytes): test key, only accepted by a test instance / test build.
   */
  keygen(opts?: { replace?: boolean; testSeed?: Uint8Array }): Promise<Uint8Array>;
  /** Runs a pending job (key generation or next bottom tree) to its end. */
  finishJob(): Promise<void>;
}

const SW_OK = 0x9000;

function makeDeviceSigner(
  t: LedgerTransport,
  kind: "keycard" | "ledger",
  cla: number,
  opts: HssDeviceOptions,
): HssDeviceSigner {
  const verify = opts.verify ?? true;
  const run = serial();
  let pkCache: Uint8Array | undefined;
  let treeSigCache: { t: number; bytes: Uint8Array } | undefined;
  const toWire = (d: Uint8Array): any => {
    const B = (globalThis as any).Buffer;
    return B ? B.from(d) : d;
  };

  async function send(ins: number, p1: number, p2: number, data: Uint8Array | undefined, what: string): Promise<Uint8Array> {
    let r: Uint8Array;
    try {
      r = await t.send(cla, ins, p1, p2, data && data.length ? toWire(data) : undefined, [SW_OK]);
    } catch (e: any) {
      if (typeof e?.statusCode === "number") throw deviceError(e.statusCode, what);
      throw e;
    }
    const b = new Uint8Array(r.buffer, r.byteOffset, r.length);
    if (b.length < 2) throw new Error(`${what}: short response`);
    const sw = (b[b.length - 2] << 8) | b[b.length - 1];
    if (sw !== SW_OK) throw deviceError(sw, what);
    return b.slice(0, b.length - 2);
  }

  function deviceError(sw: number, what: string): Error {
    if (kind === "ledger" && sw === 0x6985) return new HssDeviceError(sw, what, `${what}: rejected by the user on the device (0x6985)`);
    if (kind === "ledger" && sw === 0xb00a)
      return new HssDeviceError(sw, what, `${what}: blind signing is disabled; enable it in the app Settings and retry (0xb00a)`);
    if (kind === "keycard" && sw === 0x6985) return new HssDeviceError(sw, what, `${what}: command not allowed in the card state (0x6985)`);
    if (kind === "ledger" && sw === 0x6986) return new HssDeviceError(sw, what, `${what}: command not allowed in the app state (0x6986)`);
    if (sw === 0x6982) return new HssDeviceError(sw, what, `${what}: test keys need a test instance (0x6982)`);
    return new HssDeviceError(sw, what);
  }

  async function status(): Promise<HssDeviceStatus> {
    const b = await send(HSS_INS.STATUS, 0, 0, undefined, "STATUS");
    if (b.length < 10) throw new Error(`STATUS: ${b.length} bytes`);
    return {
      version: b[0],
      state: b[1],
      stateName: STATE_NAME[b[1]] ?? `?${b[1]}`,
      q: (b[2] << 8) | b[3],
      jobDone: (b[5] << 8) | b[6],
      jobTotal: (b[7] << 8) | b[8],
      testMode: (b[9] & 1) !== 0,
      openSignature: (b[9] & 2) !== 0,
      testKey: (b[9] & 4) !== 0,
    };
  }

  async function finishJob(): Promise<void> {
    for (let guard = 0; guard < 1000; guard++) {
      const s = await status();
      if (s.state !== HSS_STATE.KEYGEN && s.state !== HSS_STATE.RENEW) return;
      const r = await send(HSS_INS.STEP, 0, 0, undefined, "STEP");
      if (r.length < 6) throw new Error(`STEP: ${r.length} bytes`);
      opts.onStep?.((r[1] << 8) | r[2], (r[3] << 8) | r[4], r[0] === 1 ? "keygen" : "renew");
      if (r[5] !== HSS_STATE.KEYGEN && r[5] !== HSS_STATE.RENEW) return;
    }
    throw new Error("HSS device: job does not end");
  }

  async function publicKey(): Promise<Uint8Array> {
    if (pkCache) return pkCache;
    const s = await status();
    if (s.state === HSS_STATE.EMPTY) throw new Error(`HSS ${kind}: no key on the device, run keygen()`);
    if (s.state === HSS_STATE.KEYGEN) await finishJob();
    const pk = await send(HSS_INS.PUBKEY, 0, 0, undefined, "PUBKEY");
    assertLen(pk, HSS.PK_BYTES, "HSS public key");
    pkCache = pk;
    return pk;
  }

  async function readChunks(ins: number, count: number, what: string): Promise<Uint8Array[]> {
    const out: Uint8Array[] = [];
    for (let k = 0; k < count; k++) out.push(await send(ins, k, 0, undefined, `${what} ${k}`));
    return out;
  }

  async function treeSignature(tree: number): Promise<Uint8Array> {
    if (treeSigCache?.t === tree) return treeSigCache.bytes;
    const bytes = concatBytes(...(await readChunks(HSS_INS.TREE_SIGNATURE, 11, "TREE SIGNATURE")));
    assertLen(bytes, HSS.TREE_SIG_BYTES, "HSS tree signature");
    const tf = (bytes[4] << 24) | (bytes[5] << 16) | (bytes[6] << 8) | bytes[7];
    if (tf !== tree) throw new Error(`HSS ${kind}: tree signature of tree ${tf}, expected ${tree}`);
    treeSigCache = { t: tree, bytes };
    return bytes;
  }

  return {
    scheme: "hss",
    kind,
    status: () => run(status),
    finishJob: () => run(finishJob),
    getPublicKey: () => run(async () => Uint8Array.from(await publicKey())),
    remaining: () =>
      run(async () => {
        const s = await status();
        return s.state === HSS_STATE.EMPTY ? 0 : HSS.MAX_SIGNATURES - s.q;
      }),
    keygen: (k = {}) =>
      run(async () => {
        const test = k.testSeed !== undefined;
        if (test) assertLen(k.testSeed!, 32, "test seed");
        pkCache = undefined;
        treeSigCache = undefined;
        await send(HSS_INS.KEYGEN, test ? 1 : 0, k.replace ? 0xa5 : 0, test ? k.testSeed : undefined, "KEYGEN");
        await finishJob();
        return Uint8Array.from(await publicKey());
      }),
    signHash: (hash: Uint8Array) =>
      run(async () => {
        assertLen(hash, 32, "hash");
        const pk = await publicKey();
        let s = await status();
        if (s.state === HSS_STATE.RENEW) {
          await finishJob();
          s = await status();
        }
        if (s.state === HSS_STATE.EXHAUSTED) throw new HssExhaustedError();
        if (s.state !== HSS_STATE.READY) throw new Error(`HSS ${kind}: device state ${s.stateName}`);
        opts.onConfirmationRequest?.(hash);
        // the device spends the index here, before any chain value exists
        const head = await send(HSS_INS.SIGN, 0, 0, hash, "SIGN");
        assertLen(head, HSS.SIG_HEAD_BYTES + 2, "SIGN answer");
        const q = (head[32] << 8) | head[33];
        if (head[3] !== (q & 31)) throw new Error(`HSS ${kind}: leaf ${head[3]} for signature ${q}`);
        const tail = concatBytes(...(await readChunks(HSS_INS.SIGNATURE, 11, "SIGNATURE")));
        assertLen(tail, HSS.SIG_TAIL_BYTES, "HSS signature chains");
        const sig = concatBytes(await treeSignature(q >>> 5), head.subarray(0, 32), tail);
        if (hssSignatureIndex(sig) !== q) throw new Error(`HSS ${kind}: signature index mismatch`);
        if (verify && !hssVerify(pk, hash, sig)) throw new Error(`HSS ${kind}: the device signature does not verify`);
        return sig;
      }),
  };
}

/**
 * The keycard-hss applet (AID F05A4B4E4F5848535301, CLA 0x80), selected beforehand by the caller. `transport`
 * is any object with the `send(cla, ins, p1, p2, data, statusList)` of @ledgerhq/hw-transport: a PC/SC
 * adapter returns `response || SW`.
 */
export function keycardHssSigner(transport: LedgerTransport, opts: HssDeviceOptions = {}): HssDeviceSigner {
  return makeDeviceSigner(transport, "keycard", 0x80, opts);
}

/** The ZKNOX-HSS Ledger app (ledger-hss/): Keycard INS under CLA 0xE0, on-device review at SIGN. */
export function ledgerHssSigner(transport: LedgerTransport, opts: HssDeviceOptions = {}): HssDeviceSigner {
  return makeDeviceSigner(transport, "ledger", 0xe0, opts);
}

/** AID of the keycard-hss applet instance. */
export const KEYCARD_HSS_AID = "F05A4B4E4F5848535301";
