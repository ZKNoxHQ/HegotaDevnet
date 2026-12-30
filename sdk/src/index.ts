import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex } from "./bytes.js";
import { falconVerifierPk, falconVerifierSig } from "./falcon1024.js";
import { mldsa65VerifierPk, mldsa65VerifierSig } from "./mldsa65.js";
import { MLDSA65P_SIG_BYTES } from "./mldsa65hint.js";
import { hssVerifierPk, hssVerifierSig } from "./hss.js";
import type { Scheme } from "./types.js";

export type { LedgerTransport, PQSigner, Scheme } from "./types.js";
export { nobleSigner, NOBLE_SEED_BYTES, type NobleSignerOptions } from "./noble.js";
export {
  hybridSoftSigner,
  hybridSoftSeed,
  hybridSlip10,
  hybridPathIndexes,
  hybridFalconKeygen,
  hybridFalconSign,
  mnemonicToBip39Seed,
  HS_SEED_LABEL,
  type DerivableScheme,
  type HybridSoftOptions,
} from "./hybrid-soft.js";
export {
  ledgerHybridSigner,
  hybridAppName,
  hybridListSigners,
  HS_INS,
  HS_PQ_ID,
  HS_DEFAULT_PATH,
  HS_KEY_STATE,
  HS_FLAGS,
  HS_SW_NO_KEY,
  HS_SW_EXHAUSTED,
  HS_SW_SIGNER_UNAVAILABLE,
  HS_SW_STATE,
  type HybridSignerOptions,
  type HybridDeviceSigner,
  type HybridInfo,
} from "./ledger/hybrid.js";
/** Legacy single-scheme apps (ecml-signer, ZKNOX-HW-FALCON, ledger-shrincs, ledger-hss): superseded by HybridSigner. */
export { ledgerEcmlSigner, packDerivationPath, ECML_DEFAULT_PATH, ECML_INS, type EcmlSignerOptions } from "./ledger/ecml.js";
export { ledgerFalconSigner, FALCON_INS, FALCON_SIGN_P1, type FalconSignerOptions } from "./ledger/falcon.js";
export {
  SHRINCS,
  SHRINCS_SHA256,
  SHRINCS_KECCAK,
  type ShrincsHash,
  shrincsKeygen,
  shrincsSignStateful,
  shrincsSignStateless,
  shrincsVerify,
  shrincsSigner,
  shrincsCapacity,
  shrincsLeafSelect,
  shrincsLeafDepth,
  shrincsSfSigBytes,
  memoryShrincsState,
  type ShrincsSecretKey,
  type ShrincsStateStore,
  type ShrincsSignerOptions,
  type ShrincsStructure,
} from "./shrincs.js";
export { ethshrincsSigner, ethshrincsVerify, ethshrincsKeygen, nobleEthshrincs } from "./ethshrincs.js";
export {
  ledgerShrincsSigner,
  shrincsLedgerInfo,
  shrincsLedgerSeed,
  SHRINCS_INS,
  type ShrincsLedgerInfo,
  type ShrincsLedgerOptions,
} from "./ledger/shrincs.js";
export {
  LedgerStatusError,
  LedgerUserRejectedError,
  LedgerBlindSigningDisabledError,
  SW_USER_REJECTED,
  SW_BLIND_SIGNING_DISABLED,
} from "./ledger/apdu.js";
export { bytesToHex, hexToBytes, concatBytes } from "./bytes.js";
export { HSS, HssKey, hssVerify, lmsVerify, hssSignatureIndex, hssVerifierPk, hssVerifierSig } from "./hss.js";
export {
  softHssSigner,
  memoryHssStore,
  keycardHssSigner,
  ledgerHssSigner,
  HssExhaustedError,
  HssDeviceError,
  HSS_INS,
  HSS_STATE,
  KEYCARD_HSS_AID,
  type HssSigner,
  type HssStateStore,
  type HssDeviceSigner,
  type HssDeviceStatus,
  type HssDeviceOptions,
} from "./hss-signer.js";
export { MLDSA65, mldsa65VerifierPk } from "./mldsa65.js";
export { mldsa65WirePk, mldsa65Wire4xPk, MLDSA65_WIRE_DEFAULT_BLOCKS, MLDSA65_WIRE_MAX_BLOCKS, MLDSA65_WIRE4X_DEFAULT, type Mldsa65Wire4xTransport } from "./mldsa65wire.js";
export { mldsa65Hint, mldsa65pHintedSig, withMldsa65Hint, MLDSA65_HINT_BYTES, MLDSA65P_SIG_BYTES } from "./mldsa65hint.js";
export { mldsa65pCompile, mldsa65pRoot, MLDSA65P_LAYOUTS, type Mldsa65pLayout, type Mldsa65pPrograms } from "./mldsa65slab.js";
export {
  FALCON1024,
  falconDecodeNistPk,
  falconEncodeNistPk,
  falconDecodeLedgerPk,
  falconRawPkToH,
  falconSubringKey,
  falconPackKey,
  falconCompact,
  falconDecodeSig,
  falconEncodeSig,
} from "./falcon1024.js";

/** mldsa65p: 0 = variable, 20 x n bytes (addresses of the key-data contracts, 1 <= n <= 8). */
export const VERIFIER_PK_BYTES: Record<Scheme, number> = { mldsa65: 38112, falcon1024: 2048, shrincs: 48, hss: 52, mldsa65p: 0, ethshrincs: 48 };
/** SHRINCS signatures have a variable length: this is the maximum (stateless, 5777 B). */
export const VERIFIER_SIG_BYTES: Record<Scheme, number> = { mldsa65: 3309, falcon1024: 2088, shrincs: 5777, hss: 5212, mldsa65p: 3909, ethshrincs: 5777 };

/**
 * Raw signer public key -> `pk` of the on-chain verifier (SPEC §1).
 * ML-DSA-65: 1952 B -> 38,112 B (publicKeyToBlob65). Falcon-1024: NIST 1793 B or Ledger 2048 B (uint16 LE)
 * -> ntth subring form packed in 64 words (2048 B).
 */
export function toVerifierPk(scheme: Scheme, rawPk: Uint8Array): Uint8Array {
  if (scheme === "mldsa65") return mldsa65VerifierPk(rawPk);
  if (scheme === "falcon1024") return falconVerifierPk(rawPk);
  if (scheme === "shrincs" || scheme === "ethshrincs") {
    if (rawPk.length !== 48) throw new Error(`${scheme} public key: ${rawPk.length} bytes, expected 48`);
    return Uint8Array.from(rawPk); // the SHRINCS verifiers takes the 48-byte key as is
  }
  if (scheme === "hss") return hssVerifierPk(rawPk); // raw RFC 8554 key (52 B, Keycard set)
  if (scheme === "mldsa65p")
    throw new Error(
      "mldsa65p: verifierPk = addresses of the deposited key data (frametx depositKeyData / mldsa65pVerifierPk); the key data is mldsa65pKeyData(rawPk)",
    );
  throw new Error(`unknown scheme ${scheme as string}`);
}

/**
 * Raw signature -> `sig` of the on-chain verifier (SPEC §1).
 * ML-DSA-65: 3309 B unchanged. ML-DSA-65p: 3909 B unchanged (its signers append the hint). Falcon-1024: Round 3 signature 0x3A || salt || comp(s2) (unpadded or
 * padded 1280 B) -> salt(40) || s2 mod q compacted in 64 words (2088 B). SHRINCS: unchanged.
 */
export function toVerifierSig(scheme: Scheme, rawSig: Uint8Array): Uint8Array {
  if (scheme === "mldsa65") return mldsa65VerifierSig(rawSig);
  if (scheme === "mldsa65p") {
    if (rawSig.length !== MLDSA65P_SIG_BYTES)
      throw new Error(`mldsa65p signature: ${rawSig.length} bytes, expected ${MLDSA65P_SIG_BYTES} (signature || hint: use a signer of scheme mldsa65p, or mldsa65pHintedSig)`);
    return Uint8Array.from(rawSig);
  }
  if (scheme === "falcon1024") return falconVerifierSig(rawSig);
  if (scheme === "shrincs" || scheme === "ethshrincs") return Uint8Array.from(rawSig); // raw SHRINCS / ETHSHRINCS signature
  if (scheme === "hss") return hssVerifierSig(rawSig); // raw RFC 8554 signature (5212 B, Keycard set)
  throw new Error(`unknown scheme ${scheme as string}`);
}

/** ML-DSA-65p: the 38,112 bytes to deposit on chain (the scheme-1 verifierPk, publicKeyToBlob65). */
export function mldsa65pKeyData(rawPk: Uint8Array): Uint8Array {
  return mldsa65VerifierPk(rawPk);
}

/** keccak256(verifierPk). */
export function pkHash(verifierPk: Uint8Array): `0x${string}` {
  return bytesToHex(keccak_256(verifierPk));
}
