/**
 * Parcours métier, indépendants de React. Chaque étape est rapportée par `onStep` pour l'affichage.
 */
import { bytesToHex, concat, formatGwei, hexToBytes, isAddress, isHex, type Address, type Hex } from "viem";
import type { AppConfig } from "../config";
import { explorerTx } from "../config";
import {
  delegationOf,
  encodeDisableEcdsa,
  encodeExecuteRelayed,
  encodeInitialize,
  encodePQAccountDeploy,
  relayedDigest,
} from "./account";
import { evmAddressSync, type Chain, type EvmSigner, type RawReceipt } from "./chain";
import { MAX_VERIFY_GAS, rawPkSize, SIZES } from "./sizes";
import type { Backend, Call, PQSigner, Scheme, StepFn } from "./types";

export interface SignerInfo {
  signer: PQSigner;
  scheme: Scheme;
  kind: PQSigner["kind"];
  rawPk: Uint8Array;
  verifierPk: Uint8Array;
  pkHash: Hex;
}

export type AccountRoute = "8141" | "7702";
export interface AccountInfo {
  address: Address;
  route: AccountRoute;
  /** Pour la route 7702 : la clé ECDSA de l'EOA (tant qu'elle n'est pas désactivée). */
  eoa?: EvmSigner;
}

export const toHexAny = (v: Hex | Uint8Array): Hex => (typeof v === "string" ? v : bytesToHex(v));
const fmtBytes = (n: number) => `${n.toLocaleString("fr-FR")} octets`;
const short = (h: string, n = 18) => (h.length > 2 * n + 3 ? `${h.slice(0, n)}…${h.slice(-n + 2)}` : h);

export async function describeSigner(backend: Backend, signer: PQSigner): Promise<SignerInfo> {
  const rawPk = await signer.getPublicKey();
  const expectRaw = rawPkSize(signer.scheme, signer.kind);
  if (rawPk.length !== expectRaw) {
    throw new Error(`clé brute de ${rawPk.length} octets, ${expectRaw} attendus pour ${SIZES[signer.scheme].label} (${signer.kind})`);
  }
  const verifierPk = backend.sdk.toVerifierPk(signer.scheme, rawPk);
  if (verifierPk.length !== SIZES[signer.scheme].verifierPk) {
    throw new Error(`verifierPk de ${verifierPk.length} octets, ${SIZES[signer.scheme].verifierPk} attendus`);
  }
  return { signer, scheme: signer.scheme, kind: signer.kind, rawPk, verifierPk, pkHash: backend.sdk.pkHash(verifierPk) };
}

/** Signe un hash de 32 octets et renvoie la signature au format vérifieur, avec contrôle de taille. */
export async function signForVerifier(backend: Backend, info: SignerInfo, hash: Hex, onStep: StepFn) {
  onStep({ label: "Hash à signer", value: hash, kind: "hash" });
  if (info.kind === "ledger") onStep({ label: "Ledger", value: "Validez la signature sur l'appareil…", kind: "info" });
  const raw = await info.signer.signHash(hexToBytes(hash));
  const verifierSig = backend.sdk.toVerifierSig(info.scheme, raw);
  const expect = SIZES[info.scheme].verifierSig;
  if (verifierSig.length !== expect) throw new Error(`verifierSig de ${verifierSig.length} octets, ${expect} attendus`);
  onStep({ label: "Signature", value: `brute ${fmtBytes(raw.length)}, format vérifieur ${fmtBytes(verifierSig.length)}`, kind: "info" });
  return verifierSig;
}

function needAddress(v: string, what: string): Address {
  if (!isAddress(v)) throw new Error(`${what} manquante ou invalide : renseignez-la dans « Réseau et compte »`);
  return v;
}

export function initParams(cfg: AppConfig, info: SignerInfo) {
  const v = cfg.verifiers[info.scheme];
  return {
    schemeId: cfg.schemeIds[info.scheme],
    pkHash: info.pkHash,
    relayVerifier: needAddress(v.relayVerifier, `Adresse du vérifieur ERC-7913 ${SIZES[info.scheme].label}`),
    // Sans vérifieur PROOF (ni saisi ni dans deployments/<chainid>.json) : adresse nulle acceptée, la route 8141 sera
    // alors inutilisable pour ce compte (relayer seulement).
    proofVerifier: (isAddress(v.proofVerifier) ? v.proofVerifier : "0x0000000000000000000000000000000000000000") as Address,
  };
}

function receiptSteps(cfg: AppConfig, r: RawReceipt, onStep: StepFn) {
  const ok = r.status === undefined ? undefined : BigInt(r.status) === 1n;
  onStep({
    label: "Reçu",
    value: `bloc ${r.blockNumber ? BigInt(r.blockNumber) : "?"}${ok === undefined ? "" : ok ? ", succès" : ", ÉCHEC"}`,
    kind: ok === false ? "error" : "ok",
  });
  if (r.gasUsed) {
    const price = r.effectiveGasPrice ? ` à ${formatGwei(BigInt(r.effectiveGasPrice))} gwei` : "";
    onStep({ label: "Gas utilisé", value: `${BigInt(r.gasUsed).toLocaleString("fr-FR")}${price}`, kind: "info" });
  }
  if (r.payer) onStep({ label: "Payeur", value: r.payer, kind: "info" });
  const names = ["PROOF", "VERIFY", "SENDER"];
  r.frameReceipts?.forEach((f, i) => {
    const st = BigInt(f.status);
    const status = st === 1n ? "succès" : st === 2n ? "sautée (batch atomique)" : "échec";
    const gas = [
      f.gasUsed && `total ${BigInt(f.gasUsed).toLocaleString("fr-FR")}`,
      f.executionGasUsed && `exécution ${BigInt(f.executionGasUsed).toLocaleString("fr-FR")}`,
      f.stateGasUsed && `état ${BigInt(f.stateGasUsed).toLocaleString("fr-FR")}`,
    ].filter(Boolean).join(", ");
    onStep({ label: `Frame ${i} (${names[i] ?? "?"})`, value: `${status} ; gas ${gas || "?"}`, kind: st === 1n ? "ok" : "error" });
  });
  onStep({ label: "Explorateur", value: explorerTx(cfg, r.transactionHash), kind: "link", href: explorerTx(cfg, r.transactionHash) });
  onStep({ label: "Reçu brut", value: JSON.stringify(r, null, 2), kind: "json" });
}

async function sendAndWait(chain: Chain, cfg: AppConfig, signer: EvmSigner, req: Parameters<Chain["sendEvmTx"]>[1], onStep: StepFn) {
  const hash = await chain.sendEvmTx(signer, req);
  onStep({ label: "Hash de la transaction", value: hash, kind: "hash" });
  onStep({ label: "Attente du reçu", value: "…", kind: "info" });
  const r = await chain.waitForReceipt(hash);
  receiptSteps(cfg, r, onStep);
  if (r.status !== undefined && BigInt(r.status) !== 1n) throw new Error(`transaction ${hash} revert`);
  return r;
}

/**
 * Route (a) : compte 8141 dédié = `new PQAccount(frameOps, scheme, pkHash, relayVerifier, proofVerifier)`,
 * frameOps lu sur l'implémentation configurée ; payé par une clé ECDSA ordinaire (`funder`).
 */
export async function deployAccount8141(p: {
  chain: Chain; cfg: AppConfig; info: SignerInfo; funder: EvmSigner; bytecode: Hex | null; fund?: bigint; onStep: StepFn;
}): Promise<AccountInfo> {
  const impl = needAddress(p.cfg.pqAccountImpl, "Adresse de l'implémentation PQAccount");
  if (!p.bytecode) throw new Error("bytecode PQAccount absent : compilez contracts/ (forge build) puis relancez le front");
  const frameOps = await p.chain.readFrameOps(impl);
  p.onStep({ label: "frameOps (lu sur l'implémentation)", value: frameOps, kind: "info" });
  const init = initParams(p.cfg, p.info);
  p.onStep({ label: "Constructeur", value: `scheme ${init.schemeId}, pkHash ${short(init.pkHash)}, relayVerifier ${init.relayVerifier}, proofVerifier ${init.proofVerifier}`, kind: "info" });
  p.onStep({ label: "Déployeur", value: evmAddressSync(p.funder), kind: "info" });
  const r = await sendAndWait(p.chain, p.cfg, p.funder, { data: encodePQAccountDeploy(p.bytecode, frameOps, init), value: p.fund }, p.onStep);
  const address = r.contractAddress;
  if (!address) throw new Error("pas d'adresse de contrat dans le reçu");
  const st = await p.chain.readAccountState(address);
  const ok = st.pkHash?.toLowerCase() === p.info.pkHash.toLowerCase();
  p.onStep({ label: "Compte 8141", value: `${address}${ok ? " (pkHash vérifié on-chain)" : " : pkHash on-chain différent ou illisible"}`, kind: ok ? "ok" : "warn" });
  return { address, route: "8141" };
}

/** Route (b) : délégation 7702 de l'EOA vers PQAccount, avec initialize dans la même tx type 4. */
export async function delegate7702(p: { chain: Chain; cfg: AppConfig; info: SignerInfo; eoa: EvmSigner; onStep: StepFn }): Promise<AccountInfo> {
  const impl = needAddress(p.cfg.pqAccountImpl, "Adresse de l'implémentation PQAccount");
  const address = evmAddressSync(p.eoa);
  const init = encodeInitialize(initParams(p.cfg, p.info));
  p.onStep({ label: "EOA", value: address, kind: "info" });
  p.onStep({ label: "Autorisation 7702", value: `délégation vers ${impl} (executor = self, nonce = nonce de la tx + 1)`, kind: "info" });
  p.onStep({ label: "initialize()", value: short(init, 40), kind: "info" });
  await sendAndWait(p.chain, p.cfg, p.eoa, { to: address, data: init, delegateTo: impl }, p.onStep);
  const code = await p.chain.getCode(address);
  const d = delegationOf(code);
  p.onStep({
    label: "Délégation on-chain",
    value: d ? `0xef0100 → ${d}` : `code inattendu : ${short(code)}`,
    kind: d && d.toLowerCase() === impl.toLowerCase() ? "ok" : "warn",
  });
  return { address, route: "7702", eoa: p.eoa };
}

/** EIP-7851 : dernière signature ECDSA de l'EOA, qui appelle disableEcdsa() sur elle-même. */
export async function disableEcdsa(p: { chain: Chain; cfg: AppConfig; account: AccountInfo; onStep: StepFn }) {
  if (p.account.route !== "7702" || !p.account.eoa) throw new Error("désactivation ECDSA : compte 7702 avec sa clé ECDSA requis");
  p.onStep({ label: "disableEcdsa()", value: `${p.account.address} → SETSELFDELEGATE (0xA7)`, kind: "warn" });
  await sendAndWait(p.chain, p.cfg, p.account.eoa, { to: p.account.address, data: encodeDisableEcdsa() }, p.onStep);
  const code = await p.chain.getCode(p.account.address);
  p.onStep({ label: "Code après désactivation", value: short(code, 30), kind: "info" });
}

export function parseCall(to: string, value: bigint, data: string): Call {
  if (!isAddress(to)) throw new Error("destinataire invalide");
  const d = data.trim() === "" ? "0x" : data.trim();
  if (!isHex(d) || d.length % 2 !== 0) throw new Error("data : hex pair attendu (0x…)");
  if (value < 0n) throw new Error("valeur négative");
  return { to, value, data: d };
}

/** Route frame tx 8141 : PROOF + VERIFY + SENDER, signée PQ, envoyée par eth_sendRawTransaction. */
export async function sendFrameTx(p: {
  backend: Backend; chain: Chain; cfg: AppConfig; chainId: number; info: SignerInfo; account: AccountInfo; calls: Call[]; onStep: StepFn;
}) {
  const { backend, chain, info, onStep } = p;
  const proofVerifier = needAddress(p.cfg.verifiers[info.scheme].proofVerifier, `Adresse du vérifieur PROOF ${SIZES[info.scheme].label}`);
  const [nonce, fees] = await Promise.all([chain.getNonce(p.account.address), chain.getFees()]);
  onStep({
    label: "Nonce / frais",
    value: `nonce ${nonce}, base fee ${formatGwei(fees.baseFeePerGas)} gwei, tip ${formatGwei(fees.maxPriorityFeePerGas)} gwei`,
    kind: "info",
  });
  const sigLength = SIZES[info.scheme].verifierSig;
  const built = backend.frametx.buildPqFrameTx({
    chainId: BigInt(p.chainId), sender: p.account.address, nonce, fees, proofVerifier,
    verifierPk: info.verifierPk, sigLength, calls: p.calls,
  });
  onStep({ label: "Frames", value: `PROOF(${proofVerifier}) · VERIFY(${p.account.address}, verify()) · SENDER(execute, ${p.calls.length} appel(s))`, kind: "info" });
  const prefix = backend.frametx.validationPrefixGas?.(built);
  if (prefix) {
    onStep({
      label: "Gas du préfixe de validation",
      value: `${prefix.execution.toLocaleString("fr-FR")} (limites PROOF + VERIFY) contre MAX_VERIFY_GAS = ${MAX_VERIFY_GAS.toLocaleString("fr-FR")}`,
      kind: prefix.execution > MAX_VERIFY_GAS ? "warn" : "info",
    });
  }
  const sigHash = toHexAny(backend.frametx.computeSigHash(built));
  const verifierSig = await signForVerifier(backend, info, sigHash, onStep);
  const proof = concat([info.verifierPk, verifierSig]);
  onStep({ label: "Preuve", value: `verifierPk ‖ verifierSig = ${fmtBytes(proof.length)}`, kind: "info" });
  const tx = backend.frametx.attachProof(built, proof) ?? built;
  const raw = toHexAny(backend.frametx.serialize(tx));
  const size = (raw.length - 2) / 2;
  onStep({ label: "Tx encodée (type 0x06)", value: `${fmtBytes(size)} : ${short(raw, 40)}`, kind: "info" });
  const txHash = toHexAny(backend.frametx.computeTxHash(tx));
  onStep({ label: "Hash calculé", value: txHash, kind: "hash" });
  onStep({
    label: "Mempool",
    value: `La vérification PQ du préfixe de validation dépasse MAX_VERIFY_GAS = ${MAX_VERIFY_GAS.toLocaleString("fr-FR")} : la RPC publique peut refuser la tx.`,
    kind: "warn",
  });
  const sent = await chain.sendRawTransaction(raw);
  onStep({ label: "Hash renvoyé par la RPC", value: sent, kind: sent.toLowerCase() === txHash.toLowerCase() ? "hash" : "warn" });
  onStep({ label: "Attente du reçu", value: "…", kind: "info" });
  const r = await chain.waitForReceipt(sent);
  receiptSteps(p.cfg, r, onStep);
  return r;
}

/** Route relayer : executeRelayed(calls, nonce, deadline, verifierPk, verifierSig) envoyé par une clé ECDSA tierce. */
export async function sendRelayed(p: {
  backend: Backend; chain: Chain; cfg: AppConfig; chainId: number; info: SignerInfo; account: AccountInfo; calls: Call[];
  relayer: EvmSigner; nonce?: bigint; deadlineSec?: number; onStep: StepFn;
}) {
  const { chain, onStep } = p;
  let nonce = p.nonce;
  if (nonce === undefined) {
    const read = await chain.readRelayNonce(p.account.address);
    if (read === null) throw new Error("relayNonce() illisible : saisissez le nonce relayer à la main");
    nonce = read;
  }
  const deadline = BigInt(Math.floor(Date.now() / 1000) + (p.deadlineSec ?? 3600));
  onStep({ label: "Nonce relayer / échéance", value: `${nonce} / ${new Date(Number(deadline) * 1000).toLocaleString("fr-FR")}`, kind: "info" });
  const digest = relayedDigest({ chainId: p.chainId, account: p.account.address, calls: p.calls, nonce, deadline });
  const verifierSig = await signForVerifier(p.backend, p.info, digest, onStep);
  const data = encodeExecuteRelayed(p.calls, nonce, deadline, bytesToHex(p.info.verifierPk), bytesToHex(verifierSig));
  onStep({ label: "Calldata executeRelayed", value: `${fmtBytes((data.length - 2) / 2)} : ${short(data, 30)}`, kind: "info" });
  onStep({ label: "Relayer", value: evmAddressSync(p.relayer), kind: "info" });
  return sendAndWait(chain, p.cfg, p.relayer, { to: p.account.address, data }, onStep);
}
