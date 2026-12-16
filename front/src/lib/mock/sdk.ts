/**
 * Implémentation factice de @pqh/sdk : mêmes signatures et mêmes tailles que la spec, sans cryptographie.
 * Les « signatures » sont déterministes mais NE SONT PAS vérifiables.
 */
import { concat, keccak256 } from "viem";
import { rawPkSize, SIZES } from "../sizes";
import type { PQSigner, Scheme, SdkApi, SignerKind } from "../types";
import { expand } from "./bytes";

const RAW_SIG: Record<Scheme, number> = { mldsa65: 3_309, falcon1024: 1_280 };

function fakeSigner(scheme: Scheme, kind: SignerKind, seed: Uint8Array): PQSigner {
  const pk = expand(seed, `mock-pk-${scheme}-${kind}`, rawPkSize(scheme, kind));
  return {
    scheme,
    kind,
    async getPublicKey() {
      return pk;
    },
    async signHash(hash) {
      if (hash.length !== 32) throw new Error(`hash de 32 octets attendu, reçu ${hash.length}`);
      if (kind === "ledger") await new Promise((r) => setTimeout(r, 300)); // simule la validation sur l'appareil
      return expand(concat([seed, hash]), `mock-sig-${scheme}`, RAW_SIG[scheme]);
    },
  };
}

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
  toVerifierPk(scheme, rawPk) {
    return expand(rawPk, `mock-vpk-${scheme}`, SIZES[scheme].verifierPk);
  },
  toVerifierSig(scheme, rawSig) {
    return expand(rawSig, `mock-vsig-${scheme}`, SIZES[scheme].verifierSig);
  },
  pkHash(verifierPk) {
    return keccak256(verifierPk);
  },
};
