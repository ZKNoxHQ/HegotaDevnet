/**
 * Implémentation factice de @pqh/frametx. L'encodage N'EST PAS celui d'EIP-8141 : il sert uniquement à
 * faire tourner l'UI (tailles réalistes, hash stables, preuve élidée dans le sig hash).
 */
import { bytesToHex, concat, encodeAbiParameters, keccak256, toBytes, type Hex } from "viem";
import type { BuildPqFrameTxParams, FrameTxApi } from "../types";

interface MockFrameTx {
  params: BuildPqFrameTxParams;
  proof: Uint8Array;
}

function body(tx: MockFrameTx, elide: boolean): Hex {
  const p = tx.params;
  const head = encodeAbiParameters(
    [
      { type: "uint256" }, { type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" },
      { type: "address" }, { type: "bytes32" }, { type: "uint256" },
      { type: "tuple[]", components: [{ name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" }] },
    ],
    [p.chainId, p.sender, p.nonce, p.fees.maxFeePerGas, p.fees.maxPriorityFeePerGas, p.proofVerifier,
      keccak256(p.verifierPk), BigInt(tx.proof.length), p.calls],
  );
  return elide ? head : concat([head, bytesToHex(tx.proof)]);
}

export const mockFrametx: FrameTxApi = {
  buildPqFrameTx(params) {
    const tx: MockFrameTx = { params, proof: new Uint8Array(params.verifierPk.length + params.sigLength) };
    return tx;
  },
  attachProof(tx, proof) {
    const t = tx as MockFrameTx;
    if (proof.length !== t.proof.length) throw new Error(`preuve de ${t.proof.length} octets attendue, reçu ${proof.length}`);
    return { ...t, proof };
  },
  computeSigHash(tx) {
    return keccak256(concat([toBytes("mock-sighash"), body(tx as MockFrameTx, true)]));
  },
  serialize(tx) {
    return concat(["0x06", body(tx as MockFrameTx, false)]);
  },
  computeTxHash(tx) {
    return keccak256(this.serialize(tx));
  },
};
