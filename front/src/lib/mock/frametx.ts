/**
 * Implémentation factice de @pqh/frametx. L'encodage N'EST PAS celui d'EIP-8141 : il sert uniquement à
 * faire tourner l'UI (tailles réalistes, hash stables, preuve élidée dans le sig hash).
 */
import { bytesToHex, concat, encodeAbiParameters, keccak256, toBytes, toHex, type Hex } from "viem";
import type { BuildGasKeyFrameTxParams, BuildOnboardFrameTxParams, BuildPqFrameTxParams, BuildSponsoredPqFrameTxParams, FrameTxApi } from "../types";

/** Mock marker of a sponsored tx: 0x06 ‖ 5b0b50 ‖ sponsor (20 B) ‖ account (20 B) ‖ … (read by mock/chain.ts). */
export const MOCK_SPONSORED_MARKER = "5b0b50";

interface MockSponsoredTx {
  sponsored: BuildSponsoredPqFrameTxParams;
  proof: Uint8Array; // 65-byte secp256k1 proof
}

function sponsoredBody(tx: MockSponsoredTx, elide: boolean): Hex {
  const p = tx.sponsored;
  const head = encodeAbiParameters(
    [{ type: "uint256" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }],
    [p.chainId, p.nonce, p.relayNonce, p.deadline, keccak256(p.verifierPk), keccak256(p.verifierSig)],
  );
  const core = concat([`0x${MOCK_SPONSORED_MARKER}`, p.sponsor, p.sender, head]);
  return elide ? core : concat([core, bytesToHex(tx.proof)]);
}
const isSponsored = (tx: unknown): tx is MockSponsoredTx => !!(tx as MockSponsoredTx).sponsored;

/** Mock marker of a gas-key tx: 0x06 ‖ 6a5e00 ‖ gas key (20 B) ‖ account (20 B) ‖ … (read by mock/chain.ts). */
export const MOCK_GAS_KEY_MARKER = "6a5e00";
interface MockGasKeyTx {
  gas: BuildGasKeyFrameTxParams;
  proof: Uint8Array;
}
const isGasKey = (tx: unknown): tx is MockGasKeyTx => !!(tx as MockGasKeyTx).gas;
function gasKeyBody(tx: MockGasKeyTx, elide: boolean): Hex {
  const p = tx.gas;
  const head = encodeAbiParameters(
    [{ type: "uint256" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }],
    [p.chainId, p.nonce, p.relayNonce, p.deadline, keccak256(p.verifierPk), keccak256(p.verifierSig)],
  );
  const core = concat([`0x${MOCK_GAS_KEY_MARKER}`, p.gasKey, p.sender, head]);
  return elide ? core : concat([core, bytesToHex(tx.proof)]);
}

/** Mock onboarding tx: 0x06 ‖ 0b0a4d ‖ account ‖ implementation ‖ scheme id (1 B) ‖ pkHash ‖ relayVerifier ‖ gas key (20 B, zero if none) ‖ cap (12 B) ‖ proof (65 B). */
interface MockOnboardTx {
  onboard: BuildOnboardFrameTxParams;
  proof: Uint8Array;
}
const isOnboard = (tx: unknown): tx is MockOnboardTx => !!(tx as MockOnboardTx).onboard;
const MOCK_SCHEME_ID: Record<string, number> = { mldsa65: 1, falcon1024: 2, shrincs: 3, hss: 4, mldsa65p: 5, ethshrincs: 6 };
function onboardBody(tx: MockOnboardTx, elide: boolean): Hex {
  const o = tx.onboard;
  return concat(["0x0b0a4d", o.account, o.implementation, toHex(MOCK_SCHEME_ID[o.scheme] ?? 0, { size: 1 }), o.pkHash, o.relayVerifier, o.gasKey?.key ?? `0x${"00".repeat(20)}`, toHex(o.gasKey?.maxFeePerTx ?? 0n, { size: 12 }), elide ? "0x" : toHex(tx.proof)]);
}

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
    if (proof.length !== t.proof.length) throw new Error(`expected proof of ${t.proof.length} bytes, got ${proof.length}`);
    return { ...t, proof };
  },
  computeSigHash(tx) {
    if (isOnboard(tx)) return keccak256(concat([toBytes("mock-sighash"), onboardBody(tx, true)]));
    if (isGasKey(tx)) return keccak256(concat([toBytes("mock-sighash"), gasKeyBody(tx, true)]));
    if (isSponsored(tx)) return keccak256(concat([toBytes("mock-sighash"), sponsoredBody(tx, true)]));
    return keccak256(concat([toBytes("mock-sighash"), body(tx as MockFrameTx, true)]));
  },
  serialize(tx) {
    if (isOnboard(tx)) return concat(["0x06", onboardBody(tx, false)]);
    if (isGasKey(tx)) return concat(["0x06", gasKeyBody(tx, false)]);
    if (isSponsored(tx)) return concat(["0x06", sponsoredBody(tx, false)]);
    return concat(["0x06", body(tx as MockFrameTx, false)]);
  },
  validationPrefixGas(tx) {
    if (isOnboard(tx)) return { execution: 14_000n, state: 0n };
    if (isGasKey(tx)) return { execution: 24_000n, state: 0n };
    if (isSponsored(tx)) return { execution: 50_000n, state: 0n };
    const p = (tx as MockFrameTx).params;
    // SHRINCS stateful (48-byte key, short signature): PROOF ~70k + VERIFY, under MAX_VERIFY_GAS
    if (p.verifierPk.length === 48 && p.sigLength < 5_777) return { execution: 88_000n + 400n * BigInt((p.sigLength - 548) / 16), state: 0n };
    return { execution: 1_290_517n, state: 0n };
  },
  buildOnboardFrameTx(onboard) {
    const tx: MockOnboardTx = { onboard, proof: new Uint8Array(65) };
    return tx;
  },
  async signOnboardFrameTx(tx, key) {
    const t = tx as MockOnboardTx;
    const sigHash = mockFrametx.computeSigHash(t) as Hex;
    const proof = keccak256(concat([key, sigHash]), "bytes"); // NOT a signature: mock only
    return { tx: { ...t, proof: new Uint8Array([0, ...proof, ...proof]) }, sigHash };
  },
  buildGasKeyFrameTx(gas) {
    const tx: MockGasKeyTx = { gas, proof: new Uint8Array(65) };
    return tx;
  },
  async signGasKeyFrameTx(tx, key) {
    const t = tx as MockGasKeyTx;
    const sigHash = mockFrametx.computeSigHash(t) as Hex;
    const proof = keccak256(concat([key, sigHash]), "bytes"); // NOT a signature: mock only
    return { tx: { ...t, proof: new Uint8Array([0, ...proof, ...proof]) }, sigHash };
  },
  publicMempoolRejection(tx) {
    return isGasKey(tx) || isOnboard(tx) ? undefined : "not a gas-key transaction";
  },
  buildSponsoredPqFrameTx(sponsored) {
    const tx: MockSponsoredTx = { sponsored, proof: new Uint8Array(65) };
    return tx;
  },
  async signSponsoredFrameTx(tx, key) {
    const t = tx as MockSponsoredTx;
    const sigHash = mockFrametx.computeSigHash(t) as Hex;
    const proof = keccak256(concat([key, sigHash]), "bytes"); // NOT a signature: mock only
    return { tx: { ...t, proof: new Uint8Array([0, ...proof, ...proof]) }, sigHash };
  },
  computeTxHash(tx) {
    return keccak256(this.serialize(tx));
  },
};
