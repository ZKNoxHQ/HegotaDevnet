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
  it("seed phrase: the software keys are the HybridSigner Ledger keys (yellow x 12 vectors)", async () => {
    const { phraseSigner } = await import("../lib/pqphrase");
    const vectors = (await import("../../../sdk/vectors/cross_vectors.json")).default as { falcon1024: { signer: string; pkHash: string }[] };
    const yellow = Array(12).fill("yellow").join(" ");
    const falcon = await describeSigner(backend, await phraseSigner(backend, "falcon1024", yellow));
    expect(falcon.pkHash).toBe(vectors.falcon1024.find((v) => v.signer === "ledger-falcon-hostsim")!.pkHash);
    const ml = await describeSigner(backend, await phraseSigner(backend, "mldsa65", yellow));
    const ml2 = await describeSigner(backend, await phraseSigner(backend, "mldsa65", yellow, "m/44'/60'/0'/0/0"));
    expect(ml.pkHash).toBe(ml2.pkHash);
  });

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

  it("ML-DSA-65p: compiled key, same addresses as @pqh/frametx (G3 and X2); ML-DSA-65 has a wire key", async () => {
    const { planSlabKey } = await import("@pqh/frametx");
    const registry = "0x00000000000000000000000000000000000000e1" as const;
    const signer = backend.sdk.nobleSigner("mldsa65p", new Uint8Array(32).fill(3));
    for (const [layout, n] of [["G3", 2], ["X2", 4]] as const) {
      const info = await describeSigner(backend, signer, {}, { slabRegistry: registry, mldsa65pLayout: layout });
      expect(info.keyData!.contracts).toHaveLength(n);
      expect(info.verifierPk.length).toBe(20);
      const c = await backend.sdk.mldsa65pCompile!(info.rawPk, layout);
      const plan = planSlabKey(registry, c.programs.map((p) => toHexAny(p)), (ch) => toHexAny(backend.sdk.mldsa65pRoot!(c, ch)));
      expect(info.keyData!.contracts.map((x) => x.address)).toEqual(plan.addresses);
      expect(toHexAny(info.verifierPk)).toBe(plan.verifierPk);
    }
    expect(backend.sdk.toVerifierSig("mldsa65p", await signer.signHash(new Uint8Array(32).fill(1))).length).toBe(3_909);
    const ml = await describeSigner(backend, backend.sdk.nobleSigner("mldsa65", new Uint8Array(32).fill(3)));
    expect(ml.wirePk![0]).toBe(0x81);
    expect(ml.wirePk!.length).toBeLessThan(23_000);
    expect(ml.wire4xPk![0]).toBe(0x81);
    expect(ml.wire4xPk!.length).toBeLessThan(ml.wirePk!.length);
  });

  it("8141 sponsored: real frametx builds and sponsor-signs, prefix 50,000 <= MAX_VERIFY_GAS", async () => {
    const scheme: Scheme = "falcon1024";
    const info = await describeSigner(backend, backend.sdk.nobleSigner(scheme, new Uint8Array(SIZES[scheme].seed).fill(9)));
    const build = backend.frametx.buildSponsoredPqFrameTx!;
    const tx = build({
      chainId: 1n,
      sender: "0x00000000000000000000000000000000000000e5",
      nonce: 1n,
      sponsor: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      fees: { maxFeePerGas: 2n * 10n ** 9n, maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 10n ** 9n },
      calls: [{ to: "0x00000000000000000000000000000000000000c3", value: 1n, data: "0x" }],
      relayNonce: 0n,
      deadline: 1n << 40n,
      verifierPk: info.verifierPk,
      verifierSig: new Uint8Array(SIZES[scheme].verifierSig),
    });
    expect(backend.frametx.validationPrefixGas?.(tx).execution).toBe(50_000n);
    // anvil #1 key (public test key): its address is the sponsor above
    const { tx: signed, sigHash } = await backend.frametx.signSponsoredFrameTx!(tx, "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
    expect(toHexAny(backend.frametx.computeSigHash(signed))).toBe(sigHash);
    expect(toHexAny(backend.frametx.serialize(signed)).startsWith("0x06")).toBe(true);
  }, 60_000);

  it("8141 gas key: real frametx, prefix 24,000, admissible in the devnet-1 public mempool, cap enforced", async () => {
    const info = await describeSigner(backend, backend.sdk.nobleSigner("falcon1024", new Uint8Array(48).fill(9)));
    const p = {
      chainId: 1n,
      sender: "0x00000000000000000000000000000000000000e5" as const,
      nonce: 1n,
      gasKey: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" as const,
      maxFeePerTx: 5n * 10n ** 16n,
      fees: { maxFeePerGas: 2n * 10n ** 9n, maxPriorityFeePerGas: 10n ** 9n, baseFeePerGas: 10n ** 9n },
      calls: [{ to: "0x00000000000000000000000000000000000000c3" as const, value: 1n, data: "0x" as const }],
      relayNonce: 0n,
      deadline: 1n << 40n,
      verifierPk: info.verifierPk,
      verifierSig: new Uint8Array(SIZES.falcon1024.verifierSig),
    };
    const tx = backend.frametx.buildGasKeyFrameTx!(p);
    expect(backend.frametx.validationPrefixGas?.(tx).execution).toBe(24_000n);
    expect(backend.frametx.publicMempoolRejection!(tx)).toBeUndefined();
    const { tx: signed, sigHash } = await backend.frametx.signGasKeyFrameTx!(tx, "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
    expect(toHexAny(backend.frametx.computeSigHash(signed))).toBe(sigHash);
    expect(() => backend.frametx.buildGasKeyFrameTx!({ ...p, maxFeePerTx: 1n })).toThrow(/maxFeePerTx/);
    // the devnet-0 sponsored shape is recognized as refused
    const { gasKey, maxFeePerTx: _cap, ...rest } = p;
    expect(backend.frametx.publicMempoolRejection!(backend.frametx.buildSponsoredPqFrameTx!({ ...rest, sponsor: gasKey }))).toMatch(/execution and payment/);
  }, 60_000);
});
