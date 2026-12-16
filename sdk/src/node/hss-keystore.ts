// Node-only HSS keystore: the seed and the counter of a software HSS key in ONE file, so that a seed never exists
// without its counter (copying the seed elsewhere and signing from both copies would reuse indices).
//
//   { "format": "pqh-hss-keystore/1", "publicKey": "0x…", "seed": "0x…", "next": 17 }
//
// Each `write(next)` takes an exclusive lock file (`<file>.lock`, O_EXCL), writes `<file>.tmp`, fsyncs it, renames
// it over the file and fsyncs the directory: after a crash the file holds either the old or the new counter, and
// the signature is only computed once the new counter is on disk. Two processes cannot sign at the same time.
// Not imported by src/index.ts (no Node dependency in the browser bundle).
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { randomBytes } from "node:crypto";
import { bytesToHex, hexToBytes } from "../bytes.js";
import { HSS, HssKey } from "../hss.js";
import { softHssSigner, type HssSigner, type HssStateStore } from "../hss-signer.js";

const FORMAT = "pqh-hss-keystore/1";

interface KeystoreFile {
  format: string;
  publicKey: string;
  seed: string;
  next: number;
}

function readKs(path: string): KeystoreFile {
  const j = JSON.parse(readFileSync(path, "utf8")) as KeystoreFile;
  if (j.format !== FORMAT) throw new Error(`${path}: not a ${FORMAT} file`);
  if (!Number.isInteger(j.next) || j.next < 0 || j.next > HSS.MAX_SIGNATURES) throw new Error(`${path}: bad counter`);
  return j;
}

function atomicWrite(path: string, content: string) {
  const tmp = `${path}.tmp`;
  const fd = openSync(tmp, "w", 0o600);
  try {
    writeSync(fd, content);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, path);
  try {
    const d = openSync(dirname(path), "r");
    fsyncSync(d);
    closeSync(d);
  } catch {
    /* directory fsync is not available everywhere (Windows) */
  }
}

function withLock<T>(path: string, f: () => T): T {
  const lock = `${path}.lock`;
  let fd: number;
  try {
    fd = openSync(lock, "wx");
  } catch (e: any) {
    if (e?.code === "EEXIST")
      throw new Error(`${lock} exists: another process is signing with this HSS key (remove the lock only if none is)`);
    throw e;
  }
  try {
    writeSync(fd, String(process.pid));
    return f();
  } finally {
    closeSync(fd);
    unlinkSync(lock);
  }
}

export interface HssKeystore {
  path: string;
  publicKey: Uint8Array;
  signer: HssSigner;
  store: HssStateStore;
}

/**
 * Opens the keystore at `path`; with `create`, makes a new random key there if the file does not exist. Refuses a
 * file whose public key does not match its seed.
 */
export function openHssKeystore(path: string, opts: { create?: boolean; seed?: Uint8Array } = {}): HssKeystore {
  if (!existsSync(path)) {
    if (!opts.create) throw new Error(`${path}: no HSS keystore (create it with { create: true })`);
    const seed = opts.seed ?? new Uint8Array(randomBytes(HSS.SEED_BYTES));
    const pk = new HssKey(seed).publicKey();
    mkdirSync(dirname(path), { recursive: true });
    withLock(path, () => {
      if (existsSync(path)) throw new Error(`${path} appeared while creating it`);
      atomicWrite(path, `${JSON.stringify({ format: FORMAT, publicKey: bytesToHex(pk), seed: bytesToHex(seed), next: 0 }, null, 2)}\n`);
    });
  }
  const ks = readKs(path);
  const seed = hexToBytes(ks.seed);
  const pk = new HssKey(seed).publicKey();
  if (bytesToHex(pk) !== ks.publicKey.toLowerCase()) throw new Error(`${path}: public key does not match the seed`);
  const store: HssStateStore = {
    async read() {
      return readKs(path).next;
    },
    async write(next: number) {
      withLock(path, () => {
        const cur = readKs(path);
        if (next <= cur.next) throw new Error(`${path}: counter would go back (${cur.next} -> ${next})`);
        atomicWrite(path, `${JSON.stringify({ ...cur, next }, null, 2)}\n`);
      });
    },
  };
  return { path, publicKey: pk, signer: softHssSigner(seed, store), store };
}
