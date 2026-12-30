/**
 * Branchement sur les vrais packages du workspace (@pqh/sdk, @pqh/frametx), adaptés aux interfaces de la
 * spec (types.ts). Écarts gérés ici :
 *  - @pqh/frametx prend verifierPk et la preuve en Hex (la spec : octets) ;
 *  - ses frais sont { maxPriorityFeePerGas, baseFeePerGas | maxFee } où maxFee est un budget total en wei.
 * Si un package manque, vite.config.ts l'aliase vers missing.ts et backend.ts force le mode mock.
 */
import * as sdk from "@pqh/sdk";
import * as frametx from "@pqh/frametx";
import { bytesToHex } from "viem";
import type { FrameTxApi, SdkApi } from "./types";

const REQUIRED_SDK = ["nobleSigner", "ledgerHybridSigner", "toVerifierPk", "toVerifierSig", "pkHash"];
const REQUIRED_FRAMETX = ["buildPqFrameTx", "attachProof", "computeSigHash", "computeTxHash", "serialize"];

type AnyFn = (...a: unknown[]) => unknown;

function missing(mod: Record<string, unknown>, names: string[]): string[] {
  return names.filter((n) => typeof mod[n] !== "function");
}

export function loadReal(): { sdk: SdkApi; frametx: FrameTxApi; problems: string[] } {
  const s = sdk as unknown as Record<string, AnyFn>;
  const f = frametx as unknown as Record<string, AnyFn>;
  const problems = [
    ...missing(s, REQUIRED_SDK).map((n) => `@pqh/sdk.${n}`),
    ...missing(f, REQUIRED_FRAMETX).map((n) => `@pqh/frametx.${n}`),
  ];
  const hex = (b: Uint8Array | string) => (typeof b === "string" ? b : bytesToHex(b));
  const api: FrameTxApi = {
    buildPqFrameTx: (p) =>
      f.buildPqFrameTx({
        ...p,
        verifierPk: hex(p.verifierPk),
        fees: { maxPriorityFeePerGas: p.fees.maxPriorityFeePerGas, baseFeePerGas: p.fees.baseFeePerGas },
      }),
    attachProof: (tx, proof) => f.attachProof(tx, hex(proof)),
    computeSigHash: (tx) => f.computeSigHash(tx) as `0x${string}`,
    computeTxHash: (tx) => f.computeTxHash(tx) as `0x${string}`,
    serialize: (tx) => f.serialize(tx) as `0x${string}`,
    buildSponsoredPqFrameTx:
      typeof f.buildSponsoredPqFrameTx === "function"
        ? (p) =>
            f.buildSponsoredPqFrameTx({
              ...p,
              verifierPk: hex(p.verifierPk),
              verifierSig: hex(p.verifierSig),
              fees: { maxPriorityFeePerGas: p.fees.maxPriorityFeePerGas, baseFeePerGas: p.fees.baseFeePerGas },
            })
        : undefined,
    signSponsoredFrameTx:
      typeof f.signSponsoredFrameTx === "function"
        ? (tx, key) => f.signSponsoredFrameTx(tx, key) as Promise<{ tx: unknown; sigHash: `0x${string}` }>
        : undefined,
    buildGasKeyFrameTx:
      typeof f.buildGasKeyFrameTx === "function"
        ? (p) =>
            f.buildGasKeyFrameTx({
              ...p,
              verifierPk: hex(p.verifierPk),
              verifierSig: hex(p.verifierSig),
              fees: { maxPriorityFeePerGas: p.fees.maxPriorityFeePerGas, baseFeePerGas: p.fees.baseFeePerGas },
            })
        : undefined,
    signGasKeyFrameTx:
      typeof f.signGasKeyFrameTx === "function"
        ? (tx, key) => f.signGasKeyFrameTx(tx, key) as Promise<{ tx: unknown; sigHash: `0x${string}` }>
        : undefined,
    publicMempoolRejection:
      typeof f.publicMempoolRejection === "function" ? (tx) => f.publicMempoolRejection(tx) as string | undefined : undefined,
    buildOnboardFrameTx: typeof f.buildOnboardFrameTx === "function" ? (p) => f.buildOnboardFrameTx(p) : undefined,
    signOnboardFrameTx:
      typeof f.signOnboardFrameTx === "function"
        ? (tx, key) => f.signOnboardFrameTx(tx, key) as Promise<{ tx: unknown; sigHash: `0x${string}` }>
        : undefined,
    validationPrefixGas:
      typeof f.validationPrefixGas === "function"
        ? (tx) => f.validationPrefixGas(tx) as { execution: bigint; state: bigint }
        : undefined,
  };
  return { sdk: s as unknown as SdkApi, frametx: api, problems };
}
