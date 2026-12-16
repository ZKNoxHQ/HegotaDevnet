/**
 * Browser keystore for the STATEFUL software signers (SHRINCS, HSS): the seed and its counter live in ONE IndexedDB
 * record, so a seed never travels without its counter.
 *
 * Safety rules (same as the SDK's Node keystore and the Keycard ADR-006):
 *  - the counter is written, with an IndexedDB transaction of durability "strict" (flushed to disk before it
 *    resolves), BEFORE the signature is computed: a crash can burn an index, never reuse one;
 *  - a write that does not move the counter forward is refused (another tab, or a restored copy, used the key);
 *  - read-check-write runs under a Web Lock named after the key, so two tabs cannot interleave;
 *  - navigator.storage.persist() is requested so that the browser does not evict the database.
 * Clearing the site data, or copying the seed to another device, makes index reuse possible: the UI says so.
 */
import type { HssStateStore, ShrincsStateStore } from "./types";

export type StatefulScheme = "shrincs" | "ethshrincs" | "hss";

export interface StoredKey {
  id: string;
  scheme: StatefulScheme;
  /** hex, no 0x */
  seed: string;
  /** next unused counter; null = unknown (SHRINCS restored without its state: stateless signatures only) */
  next: number | null;
  label: string;
  created: number;
  /**
   * 2 = written by v17 or later. Before v17 the SHA-256 SHRINCS scheme was called "ethshrincs": a record with that
   * scheme and no `v` is a SHRINCS (SHA-256) key, read back as "shrincs" (normalize).
   */
  v?: 2;
}

/** v17 renaming: SHRINCS (SHA-256) was "ethshrincs"; "ethshrincs" is now SHRINCS with Keccak-256. */
export function normalize(k: StoredKey): StoredKey {
  return k.scheme === "ethshrincs" && k.v !== 2 ? { ...k, scheme: "shrincs" } : k;
}

export interface KeyBackend {
  get(id: string): Promise<StoredKey | undefined>;
  put(k: StoredKey): Promise<void>;
  list(): Promise<StoredKey[]>;
  remove(id: string): Promise<void>;
  /** true for a backend that survives a reload */
  durable: boolean;
}

const DB = "pqh-keystore";
const STORE = "keys";

function req<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((ok, ko) => {
    r.onsuccess = () => ok(r.result);
    r.onerror = () => ko(r.error);
  });
}

export function idbBackend(idb: IDBFactory = globalThis.indexedDB): KeyBackend {
  let dbp: Promise<IDBDatabase> | undefined;
  const db = () =>
    (dbp ??= new Promise((ok, ko) => {
      const o = idb.open(DB, 1);
      o.onupgradeneeded = () => o.result.createObjectStore(STORE, { keyPath: "id" });
      o.onsuccess = () => ok(o.result);
      o.onerror = () => ko(o.error);
    }));
  async function tx<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    const t = (await db()).transaction(STORE, mode, { durability: "strict" });
    const r = req(f(t.objectStore(STORE)));
    await new Promise<void>((ok, ko) => {
      t.oncomplete = () => ok();
      t.onerror = () => ko(t.error);
      t.onabort = () => ko(t.error ?? new Error("IndexedDB transaction aborted"));
    });
    return r;
  }
  return {
    durable: true,
    get: async (id) => {
      const k = await tx("readonly", (s) => s.get(id) as IDBRequest<StoredKey | undefined>);
      return k && normalize(k);
    },
    put: async (k) => void (await tx("readwrite", (s) => s.put(k))),
    list: async () => (await tx("readonly", (s) => s.getAll() as IDBRequest<StoredKey[]>)).map(normalize),
    remove: async (id) => void (await tx("readwrite", (s) => s.delete(id))),
  };
}

/** Tests, or browsers without IndexedDB: the UI then refuses stateful software keys. */
export function memoryBackend(): KeyBackend {
  const m = new Map<string, StoredKey>();
  return {
    durable: false,
    get: async (id) => (m.has(id) ? normalize({ ...m.get(id)! }) : undefined),
    put: async (k) => void m.set(k.id, { ...k }),
    list: async () => [...m.values()].map((k) => normalize({ ...k })),
    remove: async (id) => void m.delete(id),
  };
}

export function defaultBackend(): KeyBackend {
  return typeof globalThis.indexedDB !== "undefined" ? idbBackend() : memoryBackend();
}

async function withLock<T>(id: string, f: () => Promise<T>): Promise<T> {
  const locks = (globalThis.navigator as Navigator | undefined)?.locks;
  return locks ? (locks.request(`pqh-key-${id}`, f) as Promise<T>) : f();
}

/** Moves the counter of `id` to `next`, refusing any move that is not strictly forward. */
export async function advanceCounter(b: KeyBackend, id: string, next: number): Promise<void> {
  if (!Number.isInteger(next) || next < 0) throw new Error(`bad counter ${next}`);
  await withLock(id, async () => {
    const k = await b.get(id);
    if (!k) throw new Error("key not found in the browser keystore (deleted in another tab?)");
    if (k.next !== null && next <= k.next) {
      throw new Error(`counter would not move forward (${k.next} -> ${next}): this key was used elsewhere (another tab?). Signature refused.`);
    }
    await b.put({ ...k, next });
  });
}

export function hssStore(b: KeyBackend, id: string): HssStateStore {
  return {
    async read() {
      const k = await b.get(id);
      if (!k || k.next === null) throw new Error("HSS key without a counter");
      return k.next;
    },
    write: (n) => advanceCounter(b, id, n),
  };
}

export function shrincsStore(b: KeyBackend, id: string): ShrincsStateStore {
  return {
    async load() {
      const k = await b.get(id);
      return k?.next ?? undefined;
    },
    save: (n) => advanceCounter(b, id, n),
  };
}

export async function createKey(
  b: KeyBackend,
  p: { scheme: StatefulScheme; seed: Uint8Array; next: number | null; label?: string },
): Promise<StoredKey> {
  const seed = Array.from(p.seed, (x) => x.toString(16).padStart(2, "0")).join("");
  const existing = (await b.list()).find((k) => k.scheme === p.scheme && k.seed === seed);
  if (existing) throw new Error(`this seed is already in the keystore ("${existing.label}"): use that entry, never a second copy`);
  const id = crypto.randomUUID();
  const k: StoredKey = {
    id,
    scheme: p.scheme,
    seed,
    next: p.next,
    label: p.label || `${p.scheme === "hss" ? "HSS" : p.scheme === "ethshrincs" ? "ETHSHRINCS" : "SHRINCS"} key ${new Date().toISOString().slice(0, 16).replace("T", " ")}`,
    created: Date.now(),
    v: 2,
  };
  await b.put(k);
  void (globalThis.navigator as Navigator | undefined)?.storage?.persist?.().catch(() => undefined);
  return k;
}
