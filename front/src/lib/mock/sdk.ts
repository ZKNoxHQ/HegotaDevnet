/**
 * Implémentation factice de @pqh/sdk : mêmes signatures et mêmes tailles que la spec, sans cryptographie.
 * Les « signatures » sont déterministes mais NE SONT PAS vérifiables. Stateful signers (SHRINCS, HSS) do move
 * their counters like the real ones.
 */
import { concat, hexToBytes, keccak256 } from "viem";
import { rawPkSize, shrincsSfSigBytes, SHRINCS_SL_SIG_BYTES, SIZES } from "../sizes";
import type { HssDeviceSigner, HssStateStore, HybridDeviceSigner, PQSigner, Scheme, SdkApi, ShrincsStateStore, ShrincsStructure, SignerKind } from "../types";
import { expand } from "./bytes";

const RAW_SIG: Record<Scheme, number> = { mldsa65: 3_309, falcon1024: 1_280, shrincs: SHRINCS_SL_SIG_BYTES, hss: 5_212, mldsa65p: 3_909, ethshrincs: SHRINCS_SL_SIG_BYTES };

function fakeSigner(scheme: Scheme, kind: SignerKind, seed: Uint8Array, sigLen: () => Promise<number> = async () => RAW_SIG[scheme]): PQSigner {
  const pk = expand(seed, `mock-pk-${scheme}-${kind}`, rawPkSize(scheme, kind));
  return {
    scheme,
    kind,
    async getPublicKey() {
      return pk;
    },
    async signHash(hash) {
      if (hash.length !== 32) throw new Error(`expected 32-byte hash, got ${hash.length}`);
      if (kind === "ledger") await new Promise((r) => setTimeout(r, 300)); // simule la validation sur l'appareil
      return expand(concat([seed, hash]), `mock-sig-${scheme}`, await sigLen());
    },
  };
}

const STRUCT: ShrincsStructure = { shape: 0, depth: 32 };
function leafSelect(s: ShrincsStructure, ctr: number) {
  return ctr >= 0 && ctr <= s.depth ? { index: ctr, height: 255 - Math.min(ctr + 1, s.depth) } : undefined;
}

function mockShrincs(seed: Uint8Array, kind: SignerKind, state: ShrincsStateStore, stateless?: boolean, scheme: "shrincs" | "ethshrincs" = "shrincs") {
  const base = fakeSigner(scheme, kind, seed);
  return {
    ...base,
    structure: STRUCT,
    async signHash(hash: Uint8Array) {
      const ctr = stateless ? undefined : await state.load();
      const pos = ctr === undefined ? undefined : leafSelect(STRUCT, ctr);
      if (pos) await state.save(ctr! + 1);
      const len = pos ? shrincsSfSigBytes(255 - pos.height) : SHRINCS_SL_SIG_BYTES;
      return expand(concat([seed, hash]), `mock-sig-${scheme}`, len);
    },
  };
}

function mockHss(seed: Uint8Array, kind: SignerKind, store: HssStateStore) {
  const base = fakeSigner("hss", kind, seed);
  return {
    ...base,
    remaining: async () => 1024 - (await store.read()),
    async signHash(hash: Uint8Array) {
      const q = await store.read();
      if (q >= 1024) throw new Error("HSS key exhausted");
      await store.write(q + 1);
      return base.signHash(concat([hash.slice(0, 28), new Uint8Array([q >> 24, q >> 16, q >> 8, q])]).slice(0, 32));
    },
  };
}

let ledgerShrincsCtr = 0;
let ledgerHssQ = 0;

export const mockSdk: SdkApi = {
  nobleSigner(scheme, seed) {
    return fakeSigner(scheme, "noble", seed ?? crypto.getRandomValues(new Uint8Array(SIZES[scheme].seed)));
  },
  ledgerEcmlSigner() {
    return fakeSigner("mldsa65", "ledger", new TextEncoder().encode("mock-ledger-ecml"));
  },
  ledgerFalconSigner() {
    return fakeSigner("falcon1024", "ledger", new TextEncoder().encode("mock-ledger-falcon"));
  },
  shrincsSigner(seed, opts) {
    return mockShrincs(seed, "software", opts.state, opts.stateless);
  },
  ethshrincsSigner(seed, opts) {
    return mockShrincs(seed, "software", opts.state, opts.stateless, "ethshrincs");
  },
  ledgerShrincsSigner(_t, opts) {
    const state: ShrincsStateStore = { load: () => ledgerShrincsCtr, save: (n) => void (ledgerShrincsCtr = n) };
    const s = mockShrincs(new TextEncoder().encode(`mock-ledger-shrincs-${opts.slot ?? 0}`), "ledger", state, opts.stateless);
    return {
      ...s,
      info: async () => ({
        ready: true, shape: 0, depth: 32, exhausted: ledgerShrincsCtr > 32, nextCounter: ledgerShrincsCtr, capacity: 33,
        publicKey: await s.getPublicKey(), fingerprint: "00112233aabbccdd",
      }),
    };
  },
  shrincsLeafSelect: leafSelect,
  shrincsSfSigBytes,
  softHssSigner(seed, store) {
    return mockHss(seed, "software", store);
  },
  ledgerHssSigner(): HssDeviceSigner {
    const store: HssStateStore = { read: async () => ledgerHssQ, write: async (n) => void (ledgerHssQ = n) };
    const s = mockHss(new TextEncoder().encode("mock-ledger-hss"), "ledger", store);
    return {
      ...s,
      status: async () => ({ state: 2, stateName: "READY", q: ledgerHssQ, jobDone: 0, jobTotal: 0, testKey: false }),
      keygen: async () => s.getPublicKey(),
      finishJob: async () => {},
    };
  },
  ledgerHybridSigner(_t, scheme, opts = {}): HybridDeviceSigner {
    const sh = scheme === "shrincs" || scheme === "ethshrincs";
    const stateful = sh || scheme === "hss";
    const base: PQSigner =
      sh
        ? mockShrincs(new TextEncoder().encode(`mock-hybrid-${scheme}-${opts.path ?? ""}`), "ledger", { load: () => ledgerShrincsCtr, save: (n) => void (ledgerShrincsCtr = n) }, opts.stateless, scheme)
        : scheme === "hss"
          ? mockHss(new TextEncoder().encode("mock-hybrid-hss"), "ledger", { read: async () => ledgerHssQ, write: async (n) => void (ledgerHssQ = n) })
          : fakeSigner(scheme, "ledger", new TextEncoder().encode(`mock-hybrid-${scheme === "mldsa65p" ? "mldsa65" : scheme}`));
    const capacity = scheme === "hss" ? 1024 : sh ? 33 : 0;
    const next = () => (scheme === "hss" ? ledgerHssQ : sh ? ledgerShrincsCtr : 0);
    return {
      ...base,
      scheme,
      info: async () => ({ keyState: 1, flags: stateful ? 1 : 0, exhausted: capacity > 0 && next() >= capacity, next: next(), capacity, done: 0, total: 0, pkLen: 0, sigMax: 0 }),
      remaining: async () => (stateful ? Math.max(0, capacity - next()) : Infinity),
    };
  },
  mnemonicToBip39Seed(m) {
    return expand(new TextEncoder().encode(m.trim().split(/\s+/).join(" ")), "mock-bip39", 64);
  },
  hybridSoftSeed(bip39, scheme, path = "") {
    // the mock keys do not depend on the derivation label: only on the seed and the path
    return expand(concat([bip39, new TextEncoder().encode(`${scheme === "mldsa65p" ? "mldsa65" : scheme}|${path}`)]), "mock-hs-seed", SIZES[scheme].seed);
  },
  async hybridSoftSigner(bip39, scheme, opts = {}) {
    return fakeSigner(scheme, "noble", mockSdk.hybridSoftSeed!(bip39, scheme, opts.path));
  },
  mldsa65WirePk(rawPk) {
    return concat([new Uint8Array([0x81]), expand(rawPk, "mock-wire", 14_000)]);
  },
  mldsa65Wire4xPk(rawPk) {
    return concat([new Uint8Array([0x81]), expand(rawPk, "mock-wire4x", 13_500)]);
  },
  async mldsa65pCompile(rawPk, layout) {
    const [n, size] = layout === "G3" ? [2, 43_930] : [4, 21_914];
    return { layout, programs: Array.from({ length: n }, (_, i) => expand(rawPk, `mock-slab-${i}`, size)), tr: expand(rawPk, "mock-tr", 64) };
  },
  mldsa65pRoot(c, children) {
    return concat([c.programs[0], ...children.map((a) => hexToBytes(a as `0x${string}`)), c.tr]);
  },
  toVerifierPk(scheme, rawPk) {
    if (scheme === "shrincs" || scheme === "ethshrincs" || scheme === "hss") return Uint8Array.from(rawPk);
    return expand(rawPk, `mock-vpk-${scheme}`, SIZES[scheme].verifierPk);
  },
  toVerifierSig(scheme, rawSig) {
    if (scheme === "shrincs" || scheme === "ethshrincs" || scheme === "hss") return Uint8Array.from(rawSig);
    return expand(rawSig, `mock-vsig-${scheme}`, SIZES[scheme].verifierSig);
  },
  pkHash(verifierPk) {
    return keccak256(verifierPk);
  },
};
