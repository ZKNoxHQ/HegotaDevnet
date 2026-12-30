// Software copy of the HybridSigner key derivation (github.com/ZKNoxHQ/HybridSigner, doc/APDU.md "Key derivation"):
// the SAME seed phrase and path give the SAME PQ key in the browser as on the Ledger, so a software account can
// later be signed by the device (and the other way round).
//
//   bip39Seed = PBKDF2-HMAC-SHA512(NFKD(mnemonic), "mnemonic" || passphrase, 2048, 64)   (BIP-39)
//   node      = SLIP-10 ed25519 mode, every path component hardened, HMAC key = per-scheme label:
//               "ML-DSA-65 seed", "Falcon-1024 seed", "SHRINCS seed" (SHRINCS and ETHSHRINCS)
//   ML-DSA-65  : xi = node.key (FIPS 204 KeyGen_internal), as ecml-signer
//   Falcon-1024: fndsa_keygen_seeded(node.key) (c-fn-dsa-alt, run here as WebAssembly: noble's keygen expands
//                the seed differently); signing by the same WebAssembly module (device code)
//   SHRINCS    : seed48 = SHA-256(L || 0 || key || chain) || SHA-256(L || 1 || key || chain)[0:16],
//                L = "ZKNOX-SHRINCS" (SHRINCS) or "ZKNOX-ETHSHRINCS" (ETHSHRINCS); tree unbalanced depth 32
//   HSS        : random key per device on the Ledger, not derivable: no software equivalent.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { hmac } from "@noble/hashes/hmac.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { assertLen, concatBytes } from "./bytes.js";
import { falconEncodeNistPk, falconEncodeSig } from "./falcon1024.js";
import { HS_DEFAULT_PATH } from "./ledger/hybrid.js";
import { shrincsSigner, type ShrincsSignerOptions } from "./shrincs.js";
import { ethshrincsSigner } from "./ethshrincs.js";
import { withMldsa65Hint } from "./mldsa65hint.js";
import type { PQSigner, Scheme } from "./types.js";
import { FALCON_WASM_B64 } from "./vendor/falcon-wasm.js";

/** Schemes whose HybridSigner key derives from the seed phrase (HSS is a random device key). */
export type DerivableScheme = Exclude<Scheme, "hss">;

/** HMAC key of the SLIP-10 master node, per scheme (HybridSigner src/signers/pq_*.c). */
export const HS_SEED_LABEL: Record<DerivableScheme, string> = {
  mldsa65: "ML-DSA-65 seed",
  mldsa65p: "ML-DSA-65 seed",
  falcon1024: "Falcon-1024 seed",
  shrincs: "SHRINCS seed",
  ethshrincs: "SHRINCS seed",
};

const utf8 = (s: string) => new TextEncoder().encode(s);

/** BIP-39 seed of a mnemonic (no word-list check here: the front validates the phrase). */
export function mnemonicToBip39Seed(mnemonic: string, passphrase = ""): Uint8Array {
  const m = mnemonic.normalize("NFKD").trim().split(/\s+/).join(" ");
  return pbkdf2(sha512, utf8(m), utf8(`mnemonic${passphrase}`.normalize("NFKD")), { c: 2048, dkLen: 64 });
}

/** Path components, hardened as the device does (SLIP-10 ed25519 mode only defines hardened children). */
export function hybridPathIndexes(path: string): number[] {
  const parts = path.trim().replace(/^m\//, "").split("/");
  if (parts.length === 0 || parts.length > 10) throw new Error(`bad derivation path: ${path}`);
  return parts.map((seg) => {
    const body = seg.endsWith("'") || seg.endsWith("h") ? seg.slice(0, -1) : seg;
    if (!/^\d+$/.test(body) || Number(body) >= 0x80000000) throw new Error(`bad path segment: ${seg}`);
    return (Number(body) | 0x80000000) >>> 0;
  });
}

/** SLIP-10 ed25519-mode node with a custom HMAC key (os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10, label)). */
export function hybridSlip10(bip39Seed: Uint8Array, label: string, path: string): { key: Uint8Array; chain: Uint8Array } {
  let I = hmac(sha512, utf8(label), bip39Seed);
  for (const i of hybridPathIndexes(path)) {
    const idx = new Uint8Array(4);
    new DataView(idx.buffer).setUint32(0, i);
    I = hmac(sha512, I.subarray(32), concatBytes(Uint8Array.of(0), I.subarray(0, 32), idx));
  }
  return { key: I.slice(0, 32), chain: I.slice(32) };
}

/**
 * Key seed of the scheme as HybridSigner computes it: 32 B for ML-DSA-65 (xi) and Falcon-1024 (fndsa seed),
 * 48 B for SHRINCS / ETHSHRINCS. `path` defaults to HS_DEFAULT_PATH (the Ledger app defaults).
 */
export function hybridSoftSeed(bip39Seed: Uint8Array, scheme: DerivableScheme, path = HS_DEFAULT_PATH[scheme]): Uint8Array {
  const { key, chain } = hybridSlip10(bip39Seed, HS_SEED_LABEL[scheme], path);
  if (scheme !== "shrincs" && scheme !== "ethshrincs") return key;
  const L = utf8(scheme === "ethshrincs" ? "ZKNOX-ETHSHRINCS" : "ZKNOX-SHRINCS");
  const h0 = sha256(concatBytes(L, Uint8Array.of(0), key, chain));
  const h1 = sha256(concatBytes(L, Uint8Array.of(1), key, chain));
  return concatBytes(h0, h1.subarray(0, 16));
}

interface FalconWasm {
  memory: WebAssembly.Memory;
  hs_seed_ptr(): number;
  hs_fgf_ptr(): number;
  hs_hash_ptr(): number;
  hs_rnd_ptr(): number;
  hs_out_ptr(): number;
  hs_falcon1024_keygen(): number;
  hs_falcon1024_sign(): number;
}
let falconWasm: Promise<FalconWasm> | undefined;

function b64(s: string): Uint8Array {
  if (typeof atob === "function") return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  return new Uint8Array((globalThis as any).Buffer.from(s, "base64"));
}

function loadFalconWasm(): Promise<FalconWasm> {
  falconWasm ??= WebAssembly.compile(b64(FALCON_WASM_B64) as BufferSource)
    .then((m) => WebAssembly.instantiate(m, {}))
    .then((i) => i.exports as unknown as FalconWasm);
  return falconWasm;
}

const FN = 1024;

/**
 * HybridSigner Falcon-1024 keygen from its 32-byte seed (WebAssembly build of the device code). Returns the raw
 * secret key fgF (f | g | F as int8, 3072 B), the device raw public key (h as 1024 x u16 LE, 2048 B, what the
 * Ledger answers) and the NIST public key (1793 B).
 */
export async function hybridFalconKeygen(seed32: Uint8Array): Promise<{ fgF: Uint8Array; ledgerPk: Uint8Array; publicKey: Uint8Array }> {
  assertLen(seed32, 32, "Falcon-1024 HybridSigner seed");
  const e = await loadFalconWasm();
  const mem = () => new Uint8Array(e.memory.buffer);
  mem().set(seed32, e.hs_seed_ptr());
  if (e.hs_falcon1024_keygen() !== 1) throw new Error("Falcon-1024 keygen failed");
  const at = e.hs_out_ptr();
  const fgF = mem().slice(at, at + 3 * FN);
  const ledgerPk = mem().slice(at + 3 * FN, at + 5 * FN);
  mem().fill(0, at, at + 5 * FN);
  const dv = new DataView(ledgerPk.buffer);
  const h = Array.from({ length: FN }, (_, i) => dv.getUint16(2 * i, true));
  return { fgF, ledgerPk, publicKey: falconEncodeNistPk(h) };
}

/**
 * Falcon-1024 Round 3 signature of a 32-byte hash with the device signer (WebAssembly): 0x3A || salt || comp(s2),
 * as every pq-hegota Falcon signer returns. `rnd` = 40 bytes of randomness (salt and sampler seed), random by default.
 */
export async function hybridFalconSign(fgF: Uint8Array, hash: Uint8Array, rnd?: Uint8Array, maxAttempts = 3): Promise<Uint8Array> {
  assertLen(fgF, 3 * FN, "Falcon-1024 fgF");
  assertLen(hash, 32, "hash");
  const e = await loadFalconWasm();
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const r = rnd && attempt === 0 ? rnd : globalThis.crypto.getRandomValues(new Uint8Array(40));
    assertLen(r, 40, "Falcon rnd");
    const mem = () => new Uint8Array(e.memory.buffer);
    mem().set(fgF, e.hs_fgf_ptr());
    mem().set(hash, e.hs_hash_ptr());
    mem().set(r, e.hs_rnd_ptr());
    const n = e.hs_falcon1024_sign();
    const at = e.hs_out_ptr();
    const raw = mem().slice(at, at + 40 + 2 * FN);
    mem().fill(0, at, at + 40 + 2 * FN);
    if (n !== 40 + 2 * FN) throw new Error("Falcon-1024 signing failed");
    const dv = new DataView(raw.buffer);
    const s2 = Array.from({ length: FN }, (_, i) => dv.getInt16(40 + 2 * i, true));
    const sig = falconEncodeSig(raw.slice(0, 40), s2);
    if (sig) return sig; // else s2 does not fit the compressed format (vanishingly rare): new nonce
  }
  throw new Error("Falcon-1024: signature does not compress");
}

export interface HybridSoftOptions extends Pick<ShrincsSignerOptions, "state" | "stateless" | "onSign"> {
  /** derivation path (default HS_DEFAULT_PATH[scheme], the Ledger app defaults) */
  path?: string;
  /** deterministic signatures (tests) */
  deterministic?: boolean;
}

/**
 * Software signer whose key is the HybridSigner key of `bip39Seed` on `path`: same public key, so same pkHash and
 * same PQ account, as `ledgerHybridSigner(transport, scheme, { path })` on a Ledger restored with that seed phrase.
 * SHRINCS / ETHSHRINCS: tree unbalanced depth 32 (as the device); keep the counter in `state`, and never sign
 * the same key on the device AND in software with stateful signatures (two counters = reused one-time keys).
 */
export async function hybridSoftSigner(bip39Seed: Uint8Array, scheme: DerivableScheme, o: HybridSoftOptions = {}): Promise<PQSigner> {
  const seed = hybridSoftSeed(bip39Seed, scheme, o.path ?? HS_DEFAULT_PATH[scheme]);
  if (scheme === "shrincs") return shrincsSigner(seed, { state: o.state, stateless: o.stateless, onSign: o.onSign, shape: 0, depth: 32 });
  if (scheme === "ethshrincs") return ethshrincsSigner(seed, { state: o.state, stateless: o.stateless, onSign: o.onSign, shape: 0, depth: 32 });
  if (scheme === "mldsa65" || scheme === "mldsa65p") {
    const { publicKey, secretKey } = ml_dsa65.keygen(seed);
    const signer: PQSigner = {
      scheme,
      kind: "noble",
      async getPublicKey() {
        return Uint8Array.from(publicKey);
      },
      async signHash(hash: Uint8Array) {
        assertLen(hash, 32, "hash");
        return ml_dsa65.sign(hash, secretKey, { context: new Uint8Array(0), ...(o.deterministic ? { extraEntropy: false as const } : {}) });
      },
    };
    return scheme === "mldsa65p" ? withMldsa65Hint(signer) : signer;
  }
  const { fgF, publicKey } = await hybridFalconKeygen(seed);
  return {
    scheme,
    kind: "noble",
    async getPublicKey() {
      return Uint8Array.from(publicKey); // NIST 1793 B (same verifier key as the Ledger's 2048 B raw form)
    },
    async signHash(hash: Uint8Array) {
      assertLen(hash, 32, "hash");
      return hybridFalconSign(fgF, hash, o.deterministic ? new Uint8Array(40) : undefined);
    },
  };
}
