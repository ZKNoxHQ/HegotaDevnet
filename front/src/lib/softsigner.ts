/**
 * Software signer of a stateful key kept in the browser keystore (SHRINCS, ETHSHRINCS, HSS): the PQ signer and the
 * helpers that read its counter. Shared by the signer step and Quick start.
 */
import { hexToBytes } from "viem";
import { hssStore, shrincsStore, type KeyBackend, type StoredKey } from "./keystore";
import type { SignerInfo } from "./flows";
import { isShrincsFamily, shrincsSfSigBytes, SHRINCS_SL_SIG_BYTES, SIZES } from "./sizes";
import type { Backend, PQSigner } from "./types";

export const HSS_MAX = 1024;

export function keystoreSigner(
  backend: Backend,
  ks: KeyBackend,
  key: StoredKey,
): { signer: PQSigner; extras: Pick<SignerInfo, "nextSigLength" | "stateNote"> } {
  const s = hexToBytes(`0x${key.seed}`);
  if (isShrincsFamily(key.scheme)) {
    const make = key.scheme === "ethshrincs" ? backend.sdk.ethshrincsSigner : backend.sdk.shrincsSigner;
    if (!make) throw new Error(`this @pqh/sdk build has no ${key.scheme}Signer`);
    const store = shrincsStore(ks, key.id);
    const sh = make(s, { state: store });
    return {
      signer: sh,
      extras: {
        nextSigLength: async () => {
          const ctr = await store.load();
          const pos = ctr === undefined ? undefined : backend.sdk.shrincsLeafSelect?.(sh.structure, ctr);
          return pos ? shrincsSfSigBytes(255 - pos.height) : SHRINCS_SL_SIG_BYTES;
        },
        stateNote: async () => {
          const ctr = await store.load();
          const cap = sh.structure.shape === 0 ? sh.structure.depth + 1 : 2 ** sh.structure.depth;
          return ctr === undefined
            ? "counter unknown: stateless signatures only"
            : `${Math.min(ctr, cap)} of ${cap} stateful signatures used${ctr >= cap ? " (stateless from now on)" : ""}`;
        },
      },
    };
  }
  if (!backend.sdk.softHssSigner) throw new Error("this @pqh/sdk build has no softHssSigner");
  const h = backend.sdk.softHssSigner(s, hssStore(ks, key.id));
  return { signer: h, extras: { stateNote: async () => `${HSS_MAX - (await h.remaining())} of ${HSS_MAX} signatures used` } };
}

export const keyLabel = (k: StoredKey) => `${SIZES[k.scheme].label} · ${k.label}`;
