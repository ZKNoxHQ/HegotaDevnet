/**
 * Intégration avec les vrais packages (@pqh/sdk, @pqh/frametx) via l'adaptateur real.ts : signer noble réel,
 * construction, signature et sérialisation d'une frame tx. Sauté si les packages ne sont pas chargeables.
 */
import { hexToBytes } from "viem";
import { describe, expect, it } from "vitest";
import { loadBackend } from "../lib/backend";
import { describeSigner, toHexAny } from "../lib/flows";
import { SIZES } from "../lib/sizes";
import type { Scheme } from "../lib/types";

const backend = await loadBackend();

describe.skipIf(backend.mock)(`vrais packages (${backend.mockReason ?? "chargés"})`, () => {
  for (const scheme of ["mldsa65", "falcon1024"] as Scheme[]) {
    it(`${SIZES[scheme].label} : frame tx signée de bout en bout`, async () => {
      const seed = new Uint8Array(SIZES[scheme].seed).fill(7);
      const info = await describeSigner(backend, backend.sdk.nobleSigner(scheme, seed));
      expect(info.verifierPk.length).toBe(SIZES[scheme].verifierPk);
      const tx = backend.frametx.buildPqFrameTx({
        chainId: 1n,
        sender: "0x00000000000000000000000000000000000000e5",
        nonce: 0n,
        fees: { maxFeePerGas: 2n * 10n ** 9n, maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 10n ** 9n },
        proofVerifier: "0x00000000000000000000000000000000000000a2",
        verifierPk: info.verifierPk,
        sigLength: SIZES[scheme].verifierSig,
        calls: [{ to: "0x00000000000000000000000000000000000000c3", value: 1n, data: "0x" }],
      });
      const sigHash = toHexAny(backend.frametx.computeSigHash(tx));
      const raw = await info.signer.signHash(hexToBytes(sigHash));
      const sig = backend.sdk.toVerifierSig(scheme, raw);
      expect(sig.length).toBe(SIZES[scheme].verifierSig);
      const proof = new Uint8Array([...info.verifierPk, ...sig]);
      const signed = backend.frametx.attachProof(tx, proof) ?? tx;
      expect(toHexAny(backend.frametx.computeSigHash(signed))).toBe(sigHash);
      const rawTx = toHexAny(backend.frametx.serialize(signed));
      expect(rawTx.startsWith("0x06")).toBe(true);
      expect((rawTx.length - 2) / 2).toBeGreaterThan(proof.length);
      expect(backend.frametx.validationPrefixGas?.(signed).execution).toBeGreaterThan(100_000n);
    }, 60_000);
  }
});
